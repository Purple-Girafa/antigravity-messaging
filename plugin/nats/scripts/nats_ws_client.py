#!/usr/bin/env python3
"""Pure Python 3 stdlib RFC 6455 WebSocket + NATS wire protocol client.

Connects to a configured wss:// NATS endpoint over verified TLS with an OIDC
JWT passed strictly in CONNECT.auth_token (never static pass), sends 30s
PING keepalives (to keep WebSockets alive behind proxies), and supports
PUB, HPUB, SUB, MSG, HMSG, and request/reply over _INBOX.<agent>.*.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Mapping

DEFAULT_NATS_URL = ""
ALLOWED_NATS_HOSTS: frozenset[str] = frozenset()
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PING_INTERVAL_S = 30.0
MAX_WS_FRAME_BYTES = 4 * 1024 * 1024
CLIENT_VERSION = "0.1.4"


def allowed_nats_hosts(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Parse allowed WSS NATS hosts from NATS_ALLOWED_HOSTS or ALLOWED_NATS_HOSTS."""
    e = env if env is not None else os.environ
    raw = (e.get("NATS_ALLOWED_HOSTS") or e.get("ALLOWED_NATS_HOSTS") or "").strip()
    if not raw:
        return ALLOWED_NATS_HOSTS
    return frozenset(h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip())


class NatsWsError(Exception):
    """Safe-to-log NATS WebSocket transport error."""


@dataclass(frozen=True)
class NatsMessage:
    subject: str
    sid: str
    reply: str | None
    data: bytes
    headers: dict[str, str]


def default_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def require_nats_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_ws: bool = False,
    env: Mapping[str, str] | None = None,
) -> urllib.parse.SplitResult:
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("nats url is required (set NATS_URL)")
    hosts = allowed_hosts if allowed_hosts is not None else allowed_nats_hosts(env)
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme == "wss" and parts.hostname:
        host = parts.hostname.lower().rstrip(".")
        if host in hosts:
            return parts
        raise ValueError(f"nats url host '{host}' is not allowed")
    if allow_loopback_ws and parts.scheme == "ws" and parts.hostname:
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return parts
        except ValueError:
            pass
    raise ValueError("nats url must use wss to an allowed host")


def _encode_ws_client_frame(payload: bytes, opcode: int = 0x2) -> bytes:
    mask = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _read_exact(sock: socket.socket, n: int, rx_buf: bytearray) -> bytes:
    while len(rx_buf) < n:
        chunk = sock.recv(max(4096, n - len(rx_buf)))
        if not chunk:
            raise EOFError("socket closed")
        rx_buf.extend(chunk)
    out = bytes(rx_buf[:n])
    del rx_buf[:n]
    return out


def _read_ws_raw_frame(
    sock: socket.socket,
    rx_buf: bytearray,
    *,
    max_payload_bytes: int = MAX_WS_FRAME_BYTES,
) -> tuple[bool, int, bytes]:
    b1, b2 = _read_exact(sock, 2, rx_buf)
    fin = (b1 & 0x80) != 0
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _read_exact(sock, 2, rx_buf))[0]
    elif length == 127:
        length = struct.unpack("!Q", _read_exact(sock, 8, rx_buf))[0]
    if opcode >= 0x8:
        if not fin:
            raise NatsWsError("ws_fragmented_control_frame")
        if length > 125:
            raise NatsWsError(f"ws_control_frame_too_large:{length}")
    else:
        if length > MAX_WS_FRAME_BYTES:
            raise NatsWsError(f"ws_frame_too_large:{length}")
        if length > max_payload_bytes:
            raise NatsWsError(f"ws_message_too_large:{length}")
    mask = _read_exact(sock, 4, rx_buf) if masked else b""
    data = bytearray(_read_exact(sock, length, rx_buf))
    if masked:
        for i in range(length):
            data[i] ^= mask[i % 4]
    return fin, opcode, bytes(data)


def _validate_text_frame(opcode: int, payload: bytes) -> None:
    if opcode == 0x1:
        try:
            payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NatsWsError("ws_invalid_utf8") from exc


def _read_ws_server_frame(
    sock: socket.socket,
    rx_buf: bytearray,
    *,
    on_ping: Callable[[bytes], None] | None = None,
    max_message_bytes: int = MAX_WS_FRAME_BYTES,
) -> tuple[int, bytes]:
    """Read one complete RFC 6455 message, reassembling fragmented continuation frames."""
    fin, opcode, data = _read_ws_raw_frame(
        sock, rx_buf, max_payload_bytes=max_message_bytes
    )
    if opcode == 0x0:
        raise NatsWsError("ws_unexpected_continuation")
    if opcode >= 0x8 or fin:
        _validate_text_frame(opcode, data)
        return opcode, data

    if opcode not in (0x1, 0x2):
        raise NatsWsError(f"ws_unsupported_fragment_opcode:{opcode}")

    assembled = bytearray(data)
    while True:
        remaining = max_message_bytes - len(assembled)
        c_fin, c_op, c_data = _read_ws_raw_frame(
            sock, rx_buf, max_payload_bytes=remaining
        )
        if c_op == 0x8:
            return 0x8, c_data
        if c_op == 0x9:
            if on_ping is not None:
                on_ping(c_data)
            continue
        if c_op == 0xA:
            continue
        if c_op != 0x0:
            raise NatsWsError(f"ws_interleaved_data_frame:{c_op}")
        assembled.extend(c_data)
        if c_fin:
            payload = bytes(assembled)
            _validate_text_frame(opcode, payload)
            return opcode, payload


def _parse_nats_headers(raw: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    lines = raw.decode("utf-8", errors="replace").split("\r\n")
    if lines:
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) >= 2 and status_parts[0].startswith("NATS/"):
            out["Status"] = status_parts[1].strip()
            if len(status_parts) == 3:
                out["Description"] = status_parts[2].strip()
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


class NatsWsClient:
    """Thread-safe NATS over RFC 6455 WebSocket client (pure stdlib)."""

    def __init__(
        self,
        *,
        url: str = DEFAULT_NATS_URL,
        agent_name: str,
        token_provider: Callable[[], str],
        ssl_context: ssl.SSLContext | None = None,
        allowed_hosts: frozenset[str] | None = None,
        allow_loopback_ws: bool = False,
        ping_interval_s: float = PING_INTERVAL_S,
        auto_reconnect: bool = True,
        initial_backoff_s: float = 1.0,
        max_backoff_s: float = 60.0,
        wait_fn: Callable[[float], bool] | None = None,
    ):
        self._parsed = require_nats_url(
            url,
            allowed_hosts=allowed_hosts,
            allow_loopback_ws=allow_loopback_ws,
        )
        self.url = url
        self.agent_name = agent_name
        self._token_provider = token_provider
        self._ssl_ctx = ssl_context or default_tls_context()
        self._ping_interval_s = ping_interval_s
        self._auto_reconnect = auto_reconnect
        self._initial_backoff_s = initial_backoff_s
        self._max_backoff_s = max_backoff_s
        self._wait_fn = wait_fn

        self._sock: socket.socket | None = None
        self._rx_buf = bytearray()
        self._write_lock = threading.Lock()
        self._sub_lock = threading.Lock()
        self._subs: dict[str, tuple[str, Callable[[NatsMessage], None]]] = {}
        self._next_sid = 1
        self._inbox_prefix = f"_INBOX.{agent_name}"
        self._inbox_ready = False
        self._pending_replies: dict[str, tuple[threading.Event, list[NatsMessage]]] = {}
        self._stop = threading.Event()
        self._connected = threading.Event()
        self._pong_event = threading.Event()
        self._server_info: dict = {}
        self._reader: threading.Thread | None = None
        self._pinger: threading.Thread | None = None
        self.state = "disconnected"
        self.reconnect_count = 0
        self.last_server_error: str | None = None
        self.error_count = 0

    @property
    def is_connected(self) -> bool:
        return self._connected.is_set() and self._sock is not None

    def _send_nats(self, wire: bytes) -> None:
        with self._write_lock:
            if self._sock is None:
                raise NatsWsError("nats_not_connected")
            self._sock.sendall(_encode_ws_client_frame(wire, opcode=0x2))

    def _ws_handshake(self, sock: socket.socket) -> bytes:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = self._parsed.hostname or ""
        if self._parsed.port and self._parsed.port not in (80, 443):
            host_hdr = f"{host_hdr}:{self._parsed.port}"
        path = self._parsed.path or "/"
        if self._parsed.query:
            path = f"{path}?{self._parsed.query}"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)

        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(4096)
            if not chunk:
                raise NatsWsError("ws_handshake_eof")
            raw += chunk
            if len(raw) > 16384:
                raise NatsWsError("ws_handshake_header_too_large")
        head_raw, leftover = raw.split(b"\r\n\r\n", 1)
        head_text = head_raw.decode("iso-8859-1")
        lines = head_text.split("\r\n")
        status_parts = lines[0].split(" ", 2) if lines else []
        if (
            len(status_parts) < 2
            or not status_parts[0].startswith("HTTP/1.")
            or status_parts[1] != "101"
        ):
            raise NatsWsError("ws_handshake_rejected")
        expected = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        got = ""
        for line in lines[1:]:
            if line.lower().startswith("sec-websocket-accept:"):
                got = line.split(":", 1)[1].strip()
        if got != expected:
            raise NatsWsError("ws_handshake_accept_mismatch")
        return leftover

    def _dial_once(self, timeout: float = 10.0) -> None:
        token = self._token_provider()
        host = self._parsed.hostname or ""
        port = self._parsed.port or (443 if self._parsed.scheme == "wss" else 80)
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if self._parsed.scheme == "wss":
            sock: socket.socket = self._ssl_ctx.wrap_socket(
                raw_sock, server_hostname=host
            )
        else:
            sock = raw_sock

        try:
            sock.settimeout(timeout)
            leftover = self._ws_handshake(sock)
            self._rx_buf = bytearray(leftover)
            self._sock = sock
            self._pong_event.clear()

            def _reply_ping(payload: bytes) -> None:
                with self._write_lock:
                    sock.sendall(_encode_ws_client_frame(payload, opcode=0xA))

            # Read initial INFO frame (with connect timeout still active).
            op, data = _read_ws_server_frame(sock, self._rx_buf, on_ping=_reply_ping)
            if op not in (0x1, 0x2) or not data.startswith(b"INFO "):
                raise NatsWsError("nats_missing_info")
            info_line = data.split(b"\r\n", 1)[0]
            self._server_info = json.loads(info_line[5:].decode("utf-8"))

            connect_opts = {
                "verbose": False,
                "pedantic": False,
                "tls_required": False,
                "auth_token": token,
                "name": f"antigravity-nats/{self.agent_name}",
                "lang": "python",
                "version": CLIENT_VERSION,
                "protocol": 1,
                "headers": True,
                "no_responders": True,
            }
            self._send_nats(
                f"CONNECT {json.dumps(connect_opts, separators=(',', ':'))}\r\nPING\r\n".encode(
                    "utf-8"
                )
            )

            # Wait for PONG (login accepted) before leaving _dial_once so a
            # rejected login raises and never resets reconnect backoff.
            buf = b""
            while not self._pong_event.is_set():
                op2, data2 = _read_ws_server_frame(
                    sock, self._rx_buf, on_ping=_reply_ping
                )
                if op2 == 0x8:
                    raise NatsWsError("nats_connect_closed_before_pong")
                if op2 == 0x9:
                    with self._write_lock:
                        sock.sendall(_encode_ws_client_frame(data2, opcode=0xA))
                    continue
                if op2 not in (0x1, 0x2):
                    continue
                buf += data2
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    text = line.decode("utf-8", errors="replace")
                    if text == "PONG":
                        self._pong_event.set()
                        break
                    if text.startswith("-ERR"):
                        err_msg = text[4:].strip().strip("'\"") or "server_error"
                        self.last_server_error = err_msg
                        self.error_count += 1
                        raise NatsWsError(f"nats_connect_err:{err_msg}")
                    if text == "PING":
                        self._send_nats(b"PONG\r\n")

            sock.settimeout(None)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            self._sock = None
            raise

    def connect(self, timeout: float = 10.0) -> None:
        self._stop.clear()
        self._dial_once(timeout=timeout)
        try:
            self.state = "connected"
            self._connected.set()
            self._reader = threading.Thread(target=self._read_loop, daemon=True)
            self._reader.start()
            self._pinger = threading.Thread(target=self._ping_loop, daemon=True)
            self._pinger.start()
        except Exception:
            self.close()
            raise

    def _resubscribe_all(self) -> None:
        with self._sub_lock:
            items = [(sid, subj) for sid, (subj, _cb) in self._subs.items()]
        for sid, subj in items:
            self._send_nats(f"SUB {subj} {sid}\r\n".encode("utf-8"))

    def subscribe(
        self,
        subject: str,
        callback: Callable[[NatsMessage], None],
        *,
        max_msgs: int | None = None,
    ) -> str:
        with self._sub_lock:
            sid = str(self._next_sid)
            self._next_sid += 1
            self._subs[sid] = (subject, callback)
        wire = f"SUB {subject} {sid}\r\n"
        if max_msgs is not None:
            wire += f"UNSUB {sid} {int(max_msgs)}\r\n"
        self._send_nats(wire.encode("utf-8"))
        return sid

    def unsubscribe(self, sid: str, *, max_msgs: int | None = None) -> None:
        with self._sub_lock:
            if max_msgs is None:
                self._subs.pop(sid, None)
        cmd = (
            f"UNSUB {sid} {int(max_msgs)}\r\n"
            if max_msgs is not None
            else f"UNSUB {sid}\r\n"
        )
        self._send_nats(cmd.encode("utf-8"))

    def publish(
        self,
        subject: str,
        payload: bytes,
        *,
        reply: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        if headers:
            hdr_lines = ["NATS/1.0"] + [f"{k}: {v}" for k, v in headers.items()]
            hdr_bytes = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("utf-8")
            total = len(hdr_bytes) + len(payload)
            cmd = (
                f"HPUB {subject} {reply} {len(hdr_bytes)} {total}\r\n"
                if reply
                else f"HPUB {subject} {len(hdr_bytes)} {total}\r\n"
            )
            self._send_nats(cmd.encode("utf-8") + hdr_bytes + payload + b"\r\n")
            return
        cmd = (
            f"PUB {subject} {reply} {len(payload)}\r\n"
            if reply
            else f"PUB {subject} {len(payload)}\r\n"
        )
        self._send_nats(cmd.encode("utf-8") + payload + b"\r\n")

    def _ensure_inbox_sub(self) -> None:
        with self._sub_lock:
            if self._inbox_ready:
                return
            self._inbox_ready = True
        self.subscribe(f"{self._inbox_prefix}.>", self._on_inbox_msg)

    def _on_inbox_msg(self, msg: NatsMessage) -> None:
        with self._sub_lock:
            slot = self._pending_replies.pop(msg.subject, None)
        if slot is not None:
            ev, holder = slot
            holder.append(msg)
            ev.set()

    def request(
        self,
        subject: str,
        payload: bytes,
        *,
        timeout: float = 5.0,
        headers: dict[str, str] | None = None,
    ) -> NatsMessage:
        self._ensure_inbox_sub()
        inbox = f"{self._inbox_prefix}.{secrets.token_hex(8)}"
        ev = threading.Event()
        holder: list[NatsMessage] = []
        with self._sub_lock:
            self._pending_replies[inbox] = (ev, holder)
        try:
            self.publish(subject, payload, reply=inbox, headers=headers)
            if not ev.wait(timeout=timeout):
                raise NatsWsError("nats_request_timeout")
            return holder[0]
        finally:
            with self._sub_lock:
                self._pending_replies.pop(inbox, None)

    def _ping_loop(self) -> None:
        while not self._stop.wait(self._ping_interval_s):
            if not self.is_connected:
                continue
            try:
                self._send_nats(b"PING\r\n")
            except Exception:
                continue

    def _dispatch_msg(self, msg: NatsMessage) -> None:
        with self._sub_lock:
            entry = self._subs.get(msg.sid)
        if entry is not None:
            try:
                entry[1](msg)
            except Exception:
                pass

    def _wait_backoff(self, delay: float) -> bool:
        if self._wait_fn is not None:
            return bool(self._wait_fn(delay)) or self._stop.is_set()
        return self._stop.wait(delay)

    def _read_loop(self) -> None:
        backoff_s = self._initial_backoff_s
        while not self._stop.is_set():
            buf = b""

            def _reply_ping(payload: bytes) -> None:
                with self._write_lock:
                    if self._sock:
                        self._sock.sendall(_encode_ws_client_frame(payload, opcode=0xA))

            close_code: int | None = None
            while not self._stop.is_set() and self._sock is not None:
                try:
                    op, data = _read_ws_server_frame(
                        self._sock, self._rx_buf, on_ping=_reply_ping
                    )
                except NatsWsError as exc:
                    if str(exc) == "ws_invalid_utf8":
                        close_code = 1007
                    break
                except Exception:
                    break
                if op == 0x8:
                    break
                if op == 0x9:
                    _reply_ping(data)
                    continue
                if op not in (0x1, 0x2):
                    continue
                buf += data
                buf = self._consume_nats_buffer(buf)

            will_stop = self._stop.is_set() or not self._auto_reconnect
            with self._write_lock:
                if self._sock is not None:
                    if close_code is not None:
                        try:
                            self._sock.sendall(
                                _encode_ws_client_frame(
                                    struct.pack("!H", close_code), opcode=0x8
                                )
                            )
                        except OSError:
                            pass
                    try:
                        self._sock.close()
                    except OSError:
                        pass
                    self._sock = None
            self.state = "disconnected" if will_stop else "reconnecting"
            self._connected.clear()
            if will_stop:
                break

            if self._wait_backoff(backoff_s):
                break
            try:
                self._dial_once(timeout=10.0)
                self._resubscribe_all()
                self.reconnect_count += 1
                self.state = "connected"
                self._connected.set()
                backoff_s = self._initial_backoff_s
            except Exception as exc:
                self.last_server_error = f"reconnect_failed:{type(exc).__name__}"
                backoff_s = min(self._max_backoff_s, backoff_s * 2.0)

    def _consume_nats_buffer(self, buf: bytes) -> bytes:
        while b"\r\n" in buf:
            line, rest = buf.split(b"\r\n", 1)
            text = line.decode("utf-8", errors="replace")
            if text == "PING":
                try:
                    self._send_nats(b"PONG\r\n")
                except Exception:
                    pass
                buf = rest
            elif text == "PONG":
                self._pong_event.set()
                buf = rest
            elif text.startswith("-ERR"):
                err_msg = text[4:].strip().strip("'\"")
                self.last_server_error = err_msg or "server_error"
                self.error_count += 1
                print(
                    f"[agy-nats-ws] server -ERR: {self.last_server_error}",
                    file=sys.stderr,
                    flush=True,
                )
                buf = rest
            elif text.startswith("MSG "):
                try:
                    parts = text.split()
                    subj, sid = parts[1], parts[2]
                    reply = parts[3] if len(parts) == 5 else None
                    nbytes = int(parts[-1])
                except (ValueError, IndexError):
                    buf = rest
                    continue
                if len(rest) < nbytes + 2:
                    break
                payload = rest[:nbytes]
                buf = rest[nbytes + 2 :]
                self._dispatch_msg(NatsMessage(subj, sid, reply, payload, {}))
            elif text.startswith("HMSG "):
                try:
                    parts = text.split()
                    subj, sid = parts[1], parts[2]
                    if len(parts) == 6:
                        reply, hdr_len, total_len = (
                            parts[3],
                            int(parts[4]),
                            int(parts[5]),
                        )
                    else:
                        reply, hdr_len, total_len = None, int(parts[3]), int(parts[4])
                except (ValueError, IndexError):
                    buf = rest
                    continue
                if len(rest) < total_len + 2:
                    break
                hdr_raw = rest[:hdr_len]
                payload = rest[hdr_len:total_len]
                buf = rest[total_len + 2 :]
                self._dispatch_msg(
                    NatsMessage(subj, sid, reply, payload, _parse_nats_headers(hdr_raw))
                )
            elif text.startswith(("+OK", "INFO ")):
                buf = rest
            else:
                buf = rest
        return buf

    def close(self) -> None:
        self._stop.set()
        self._connected.clear()
        with self._write_lock:
            if self._sock is not None:
                try:
                    self._sock.sendall(_encode_ws_client_frame(b"", opcode=0x8))
                except Exception:
                    pass
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
