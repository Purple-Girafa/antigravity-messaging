#!/usr/bin/env python3
"""Unit tests for pure-stdlib RFC 6455 WebSocket + NATS wire protocol client."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import ssl
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "nats" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import nats_ws_client as nwc  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_send_server_frame(
    sock: socket.socket, data: bytes, opcode: int = 0x2, *, fin: bool = True
) -> None:
    header = bytearray([(0x80 if fin else 0x00) | opcode])
    n = len(data)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    sock.sendall(bytes(header) + data)


def _ws_recv_client_frame(sock: socket.socket) -> tuple[int, bytes]:
    def read_exact(k: int) -> bytes:
        buf = bytearray()
        while len(buf) < k:
            chunk = sock.recv(k - len(buf))
            if not chunk:
                raise EOFError("eof")
            buf.extend(chunk)
        return bytes(buf)

    b1, b2 = read_exact(2)
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", read_exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", read_exact(8))[0]
    mask = read_exact(4) if masked else b""
    payload = bytearray(read_exact(length))
    if masked:
        for i in range(length):
            payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)


class MockNatsWsServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.url = f"ws://127.0.0.1:{self.port}/"
        self.connect_payload: dict | None = None
        self.published: list[tuple[str, str | None, bytes]] = []
        self.subs: dict[str, str] = {}
        self.bad_status_next = False
        self.bad_accept_next = False
        self.send_err_on_pub = False
        self.reject_login_after_connect = False
        self.drop_after_first_pong = False
        self.connect_tokens: list[str] = []
        self.ping_count_per_conn: list[int] = []
        self.pub_handler = None
        self._stop = threading.Event()
        self._conn: socket.socket | None = None
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            if self._conn:
                self._conn.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def push_msg(self, subject: str, payload: bytes, sid: str = "1") -> None:
        assert self._conn is not None
        wire = f"MSG {subject} {sid} {len(payload)}\r\n".encode() + payload + b"\r\n"
        _ws_send_server_frame(self._conn, wire)

    def push_fragmented_msg(
        self,
        subject: str,
        payload: bytes,
        sid: str = "1",
        *,
        interleave_ping: bytes | None = None,
    ) -> None:
        assert self._conn is not None
        wire = f"MSG {subject} {sid} {len(payload)}\r\n".encode() + payload + b"\r\n"
        cut1 = max(1, len(wire) // 3)
        cut2 = max(cut1 + 1, (2 * len(wire)) // 3)
        _ws_send_server_frame(self._conn, wire[:cut1], opcode=0x2, fin=False)
        if interleave_ping is not None:
            _ws_send_server_frame(self._conn, interleave_ping, opcode=0x9, fin=True)
        _ws_send_server_frame(self._conn, wire[cut1:cut2], opcode=0x0, fin=False)
        _ws_send_server_frame(self._conn, wire[cut2:], opcode=0x0, fin=True)

    def _serve(self) -> None:
        conn_num = 0
        while not self._stop.is_set():
            try:
                self.sock.settimeout(0.5)
                try:
                    conn, _ = self.sock.accept()
                except socket.timeout:
                    continue
                conn_num += 1
                self._conn = conn
                self.ping_count_per_conn.append(0)
                conn.settimeout(2.0)
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    req += chunk
                if b"\r\n\r\n" not in req:
                    conn.close()
                    continue
                key = ""
                for line in req.decode("iso-8859-1").splitlines():
                    if line.lower().startswith("sec-websocket-key:"):
                        key = line.split(":", 1)[1].strip()
                accept = base64.b64encode(
                    hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                if self.bad_status_next:
                    conn.sendall(
                        (
                            "HTTP/1.1 200 OK 101 fake\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    conn.close()
                    return
                if self.bad_accept_next:
                    conn.sendall(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\n"
                        b"Connection: Upgrade\r\n"
                        b"Sec-WebSocket-Accept: wrong-accept-key\r\n\r\n"
                    )
                    conn.close()
                    return
                # Coalesce HTTP 101 and initial INFO WebSocket frame in a single TCP write
                # to prove _ws_handshake preserves leftover bytes (Linux TCP coalescing).
                info_payload = (
                    b'INFO {"server_id":"MOCK","version":"2.10.0","headers":true}\r\n'
                )
                ws_info = bytes([0x82, len(info_payload)]) + info_payload
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                    + ws_info
                )
                buf = b""
                while not self._stop.is_set():
                    try:
                        op, data = _ws_recv_client_frame(conn)
                    except (EOFError, OSError, socket.timeout):
                        break
                    if op == 0x8:
                        break
                    buf += data
                    dropped = False
                    while b"\r\n" in buf:
                        line, rest = buf.split(b"\r\n", 1)
                        text = line.decode("utf-8", errors="replace")
                        if text.startswith("CONNECT "):
                            self.connect_payload = json.loads(text[8:])
                            self.connect_tokens.append(
                                str(self.connect_payload.get("auth_token") or "")
                            )
                            buf = rest
                            if self.reject_login_after_connect:
                                _ws_send_server_frame(
                                    conn, b"-ERR 'Authorization Violation'\r\n"
                                )
                                dropped = True
                                break
                        elif text == "PING":
                            self.ping_count_per_conn[-1] += 1
                            _ws_send_server_frame(conn, b"PONG\r\n")
                            buf = rest
                            if self.drop_after_first_pong and conn_num == 1:
                                dropped = True
                                break
                        elif text.startswith("SUB "):
                            parts = text.split()
                            self.subs[parts[1]] = parts[-1]
                            buf = rest
                        elif text.startswith("UNSUB "):
                            buf = rest
                        elif text.startswith("PUB "):
                            parts = text.split()
                            subj = parts[1]
                            reply = parts[2] if len(parts) == 4 else None
                            nbytes = int(parts[-1])
                            if len(rest) < nbytes + 2:
                                break
                            body = rest[:nbytes]
                            buf = rest[nbytes + 2 :]
                            self.published.append((subj, reply, body))
                            if self.pub_handler is not None:
                                self.pub_handler(self, subj, reply, body)
                            if self.send_err_on_pub:
                                _ws_send_server_frame(
                                    conn,
                                    b"-ERR 'Permissions Violation for Publish'\r\n",
                                )
                            if reply and subj.endswith(".echo"):
                                for sub_pat, sid in self.subs.items():
                                    if sub_pat.startswith("_INBOX."):
                                        self.push_msg(
                                            reply, b'{"ok":true,"echo":1}', sid
                                        )
                                        break
                        else:
                            buf = rest
                    if dropped:
                        break
                try:
                    conn.close()
                except OSError:
                    pass
            except OSError:
                break


class NatsWsClientTests(unittest.TestCase):
    def test_url_allowlist_and_tls_enforcement(self):
        # Empty allowlist fails closed for remote WSS hosts.
        with self.assertRaises(ValueError):
            nwc.require_nats_url("wss://nats.example.com")
        nwc.require_nats_url(
            "wss://nats.example.com",
            allowed_hosts=frozenset({"nats.example.com"}),
        )
        nwc.require_nats_url(
            "wss://nats.example.com",
            env={"NATS_ALLOWED_HOSTS": "nats.example.com"},
        )
        with self.assertRaises(ValueError):
            nwc.require_nats_url("ws://127.0.0.1:4222")
        nwc.require_nats_url("ws://127.0.0.1:4222", allow_loopback_ws=True)
        with self.assertRaises(ValueError):
            nwc.require_nats_url(
                "wss://evil.example",
                allowed_hosts=frozenset({"nats.example.com"}),
            )
        ctx = nwc.default_tls_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_connect_auth_token_pub_sub_and_request_reply(self):
        srv = MockNatsWsServer()
        received: list[tuple[str, bytes]] = []
        try:
            client = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=lambda: "header.payload.sig",
                allow_loopback_ws=True,
            )
            client.connect(timeout=3.0)
            self.assertIsNotNone(srv.connect_payload)
            assert srv.connect_payload is not None
            self.assertEqual(
                srv.connect_payload.get("auth_token"), "header.payload.sig"
            )
            self.assertNotIn("pass", srv.connect_payload)

            client.subscribe(
                "agents.*.dm.test-agent.>",
                lambda msg: received.append((msg.subject, msg.data)),
            )
            client.publish("agents.test-agent.dm.peer.hello", b'{"text":"hi"}')
            time.sleep(0.1)
            self.assertEqual(len(srv.published), 1)
            self.assertEqual(srv.published[0][0], "agents.test-agent.dm.peer.hello")

            sid = srv.subs.get("agents.*.dm.test-agent.>", "1")
            srv.push_msg("agents.peer.dm.test-agent.note", b'{"text":"pong"}', sid=sid)
            deadline = time.monotonic() + 2.0
            while not received and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0][0], "agents.peer.dm.test-agent.note")

            reply = client.request("agents.test-agent.dm.peer.echo", b"{}", timeout=2.0)
            self.assertEqual(
                json.loads(reply.data.decode("utf-8")), {"ok": True, "echo": 1}
            )
            client.close()
        finally:
            srv.close()

    def test_handshake_rejects_non_101_and_bad_accept_key(self):
        srv1 = MockNatsWsServer()
        srv1.bad_status_next = True
        try:
            c1 = nwc.NatsWsClient(
                url=srv1.url,
                agent_name="test-agent",
                token_provider=lambda: "h.p.s",
                allow_loopback_ws=True,
            )
            with self.assertRaises(nwc.NatsWsError) as ctx1:
                c1.connect(timeout=2.0)
            self.assertIn("rejected", str(ctx1.exception))
        finally:
            srv1.close()

        srv2 = MockNatsWsServer()
        srv2.bad_accept_next = True
        try:
            c2 = nwc.NatsWsClient(
                url=srv2.url,
                agent_name="test-agent",
                token_provider=lambda: "h.p.s",
                allow_loopback_ws=True,
            )
            with self.assertRaises(nwc.NatsWsError) as ctx2:
                c2.connect(timeout=2.0)
            self.assertIn("accept", str(ctx2.exception))
        finally:
            srv2.close()

    def test_server_err_recorded_and_surfaced(self):
        srv = MockNatsWsServer()
        srv.send_err_on_pub = True
        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=lambda: "h.p.s",
                allow_loopback_ws=True,
            )
            c.connect(timeout=2.0)
            c.publish("agents.test-agent.status", b"{}")
            deadline = time.monotonic() + 2.0
            while c.last_server_error is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIsNotNone(c.last_server_error)
            self.assertIn("Permissions Violation", c.last_server_error or "")
            c.close()
        finally:
            srv.close()

    def test_reconnect_grows_backoff_on_rejected_login_and_mints_fresh_token(self):
        srv = MockNatsWsServer()
        srv.drop_after_first_pong = True
        token_seq = [0]
        sleeps: list[float] = []

        def mint_token() -> str:
            token_seq[0] += 1
            return f"tok-{token_seq[0]}"

        def fake_wait(delay: float) -> bool:
            srv.reject_login_after_connect = True
            sleeps.append(delay)
            # Stop once we have observed 3 growing backoff sleeps.
            return len(sleeps) >= 4

        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=mint_token,
                allow_loopback_ws=True,
                initial_backoff_s=1.0,
                max_backoff_s=60.0,
                wait_fn=fake_wait,
            )
            c.connect(timeout=2.0)
            deadline = time.monotonic() + 3.0
            while len(sleeps) < 4 and time.monotonic() < deadline:
                time.sleep(0.02)
            c.close()

            # Backoff MUST strictly grow (1.0 -> 2.0 -> 4.0) when login is rejected!
            self.assertGreaterEqual(len(sleeps), 3)
            self.assertEqual(sleeps[:3], [1.0, 2.0, 4.0])
            # Every reconnect attempt minted a fresh token.
            self.assertGreaterEqual(len(srv.connect_tokens), 3)
            self.assertEqual(len(set(srv.connect_tokens)), len(srv.connect_tokens))
        finally:
            srv.close()

    def test_keepalive_pinger_survives_reconnect_and_mints_fresh_token(self):
        srv = MockNatsWsServer()
        srv.drop_after_first_pong = True
        token_seq = [0]

        def mint_token() -> str:
            token_seq[0] += 1
            return f"tok-{token_seq[0]}"

        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=mint_token,
                allow_loopback_ws=True,
                ping_interval_s=0.08,
                initial_backoff_s=0.05,
            )
            c.connect(timeout=2.0)
            deadline = time.monotonic() + 3.0
            while (
                c.reconnect_count < 1
                or len(srv.ping_count_per_conn) < 2
                or srv.ping_count_per_conn[1] < 2
            ) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertGreaterEqual(c.reconnect_count, 1)
            self.assertEqual(srv.connect_tokens[:2], ["tok-1", "tok-2"])
            # Second connection saw both initial CONNECT PING + keepalive PING from pinger!
            self.assertGreaterEqual(srv.ping_count_per_conn[1], 2)
            c.close()
        finally:
            srv.close()

    def test_fragmented_continuation_frames_and_interleaved_ping_reassemble(self):
        srv = MockNatsWsServer()
        received: list[bytes] = []
        done = threading.Event()
        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=lambda: "tok-frag",
                allow_loopback_ws=True,
                auto_reconnect=False,
            )
            c.connect(timeout=2.0)

            def on_msg(msg: nwc.NatsMessage) -> None:
                received.append(msg.data)
                done.set()

            sid = c.subscribe("agents.test-agent.ping", on_msg)
            time.sleep(0.05)
            payload = b'{"v":1,"text":"fragmented-payload-0123456789"}'
            srv.push_fragmented_msg(
                "agents.test-agent.ping",
                payload,
                sid=sid,
                interleave_ping=b"hb",
            )
            self.assertTrue(done.wait(timeout=2.0))
            self.assertEqual(received, [payload])
            c.close()
        finally:
            srv.close()

    def test_fragmented_message_enforces_total_max_size_cap(self):
        s_client, s_server = socket.socketpair()
        try:
            _ws_send_server_frame(s_server, b"a" * 60, opcode=0x2, fin=False)
            _ws_send_server_frame(s_server, b"b" * 60, opcode=0x0, fin=True)
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray(), max_message_bytes=100)
            self.assertIn("ws_message_too_large", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

    def test_unexpected_continuation_and_interleaved_data_and_bad_control_rejected(
        self,
    ):
        cases = [
            (
                "ws_unexpected_continuation",
                lambda s: _ws_send_server_frame(s, b"orphan", opcode=0x0, fin=True),
            ),
            (
                "ws_interleaved_data_frame",
                lambda s: (
                    _ws_send_server_frame(s, b"part1", opcode=0x2, fin=False),
                    _ws_send_server_frame(s, b"oops", opcode=0x2, fin=True),
                ),
            ),
            (
                "ws_fragmented_control_frame",
                lambda s: _ws_send_server_frame(s, b"p", opcode=0x9, fin=False),
            ),
            (
                "ws_control_frame_too_large",
                lambda s: _ws_send_server_frame(s, b"x" * 126, opcode=0x9, fin=True),
            ),
        ]
        for expected_err, send_fn in cases:
            s_client, s_server = socket.socketpair()
            try:
                send_fn(s_server)
                with self.assertRaises(nwc.NatsWsError) as ctx:
                    nwc._read_ws_server_frame(s_client, bytearray())
                self.assertIn(expected_err, str(ctx.exception))
            finally:
                s_client.close()
                s_server.close()

    def test_interleaved_ping_during_fragmentation_invokes_on_ping_callback(self):
        s_client, s_server = socket.socketpair()
        pings: list[bytes] = []
        try:
            _ws_send_server_frame(s_server, b"hello ", opcode=0x2, fin=False)
            _ws_send_server_frame(s_server, b"ping-1", opcode=0x9, fin=True)
            _ws_send_server_frame(s_server, b"world", opcode=0x0, fin=True)
            op, data = nwc._read_ws_server_frame(
                s_client, bytearray(), on_ping=pings.append
            )
            self.assertEqual(op, 0x2)
            self.assertEqual(data, b"hello world")
            self.assertEqual(pings, [b"ping-1"])
        finally:
            s_client.close()
            s_server.close()

    def test_text_frame_strict_utf8_rejects_invalid_and_allows_split_multibyte(self):
        # Single invalid UTF-8 text frame rejected.
        s_client, s_server = socket.socketpair()
        try:
            _ws_send_server_frame(s_server, b"\xff\xfe", opcode=0x1, fin=True)
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray())
            self.assertIn("ws_invalid_utf8", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

        # Fragmented invalid UTF-8 text frame rejected.
        s_client, s_server = socket.socketpair()
        try:
            _ws_send_server_frame(s_server, b"ok-", opcode=0x1, fin=False)
            _ws_send_server_frame(s_server, b"\x80\x81", opcode=0x0, fin=True)
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray())
            self.assertIn("ws_invalid_utf8", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

        # Valid 3-byte UTF-8 sequence split across continuation frames succeeds.
        s_client, s_server = socket.socketpair()
        try:
            euro = "€".encode("utf-8")
            _ws_send_server_frame(s_server, euro[:1], opcode=0x1, fin=False)
            _ws_send_server_frame(s_server, euro[1:], opcode=0x0, fin=True)
            op, data = nwc._read_ws_server_frame(s_client, bytearray())
            self.assertEqual(op, 0x1)
            self.assertEqual(data.decode("utf-8"), "€")
        finally:
            s_client.close()
            s_server.close()

        # Truncated multi-byte UTF-8 sequence at message end is rejected.
        s_client, s_server = socket.socketpair()
        try:
            euro = "€".encode("utf-8")
            _ws_send_server_frame(s_server, euro[:1], opcode=0x1, fin=False)
            _ws_send_server_frame(s_server, euro[1:2], opcode=0x0, fin=True)
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray())
            self.assertIn("ws_invalid_utf8", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

    def test_invalid_utf8_text_frame_closes_live_client_connection(self):
        srv = MockNatsWsServer()
        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=lambda: "tok-utf8",
                allow_loopback_ws=True,
                auto_reconnect=False,
            )
            c.connect(timeout=2.0)
            assert srv._conn is not None
            _ws_send_server_frame(srv._conn, b"MSG a 1 1\r\n\xff\r\n", opcode=0x1)
            deadline = time.monotonic() + 2.0
            while c.is_connected and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(c.is_connected)
            self.assertEqual(c.state, "disconnected")
            self.assertIsNone(c._sock)
            c.close()
        finally:
            srv.close()

    def test_per_frame_and_budget_caps_reject_before_reading_payload(self):
        def header_only(length: int, opcode: int, fin: bool) -> bytes:
            hdr = bytearray([(0x80 if fin else 0x00) | opcode])
            if length < 126:
                hdr.append(length)
            elif length < 65536:
                hdr.append(126)
                hdr.extend(struct.pack("!H", length))
            else:
                hdr.append(127)
                hdr.extend(struct.pack("!Q", length))
            return bytes(hdr)

        # 1) Per-frame cap (> MAX_WS_FRAME_BYTES) rejects header-only without payload.
        s_client, s_server = socket.socketpair()
        try:
            s_client.settimeout(0.5)
            s_server.sendall(header_only(nwc.MAX_WS_FRAME_BYTES + 1, 0x2, True))
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_raw_frame(s_client, bytearray())
            self.assertIn("ws_frame_too_large", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

        # 2) First-fragment cap (> max_message_bytes) rejects header-only without payload.
        s_client, s_server = socket.socketpair()
        try:
            s_client.settimeout(0.5)
            s_server.sendall(header_only(101, 0x2, False))
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray(), max_message_bytes=100)
            self.assertIn("ws_message_too_large", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

        # 3) Continuation frame exceeding remaining budget rejects BEFORE reading payload.
        s_client, s_server = socket.socketpair()
        try:
            s_client.settimeout(0.5)
            _ws_send_server_frame(s_server, b"a" * 60, opcode=0x2, fin=False)
            # Send ONLY the header claiming 41 bytes (60 + 41 > 100); no payload follows!
            s_server.sendall(header_only(41, 0x0, True))
            with self.assertRaises(nwc.NatsWsError) as ctx:
                nwc._read_ws_server_frame(s_client, bytearray(), max_message_bytes=100)
            self.assertIn("ws_message_too_large", str(ctx.exception))
        finally:
            s_client.close()
            s_server.close()

    def test_close_frame_mid_fragmented_message_aborts_and_disconnects(self):
        # Unit level: interleaved Close (0x8) aborts reassembly and returns (0x8, body).
        # Bounded socket timeout guarantees removing the guard fails fast instead of hanging.
        s_client, s_server = socket.socketpair()
        try:
            s_client.settimeout(0.5)
            _ws_send_server_frame(s_server, b"partial", opcode=0x2, fin=False)
            _ws_send_server_frame(s_server, b"\x03\xe8bye", opcode=0x8, fin=True)
            op, data = nwc._read_ws_server_frame(s_client, bytearray())
            self.assertEqual(op, 0x8)
            self.assertEqual(data, b"\x03\xe8bye")
        finally:
            s_client.close()
            s_server.close()

        # Client level: Close mid-fragment disconnects cleanly and closes socket.
        srv = MockNatsWsServer()
        try:
            c = nwc.NatsWsClient(
                url=srv.url,
                agent_name="test-agent",
                token_provider=lambda: "tok-close",
                allow_loopback_ws=True,
                auto_reconnect=False,
            )
            c.connect(timeout=2.0)
            assert srv._conn is not None
            _ws_send_server_frame(srv._conn, b"MSG a 1 ", opcode=0x2, fin=False)
            _ws_send_server_frame(srv._conn, b"\x03\xe8", opcode=0x8, fin=True)
            deadline = time.monotonic() + 2.0
            while c.is_connected and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(c.is_connected)
            self.assertEqual(c.state, "disconnected")
            self.assertIsNone(c._sock)
            c.close()
        finally:
            srv.close()

    def test_parse_nats_headers_extracts_status_503_and_headers(self):
        hdrs_503 = nwc._parse_nats_headers(b"NATS/1.0 503 No Responders\r\n\r\n")
        self.assertEqual(hdrs_503.get("Status"), "503")
        self.assertEqual(hdrs_503.get("Description"), "No Responders")
        hdrs_enc = nwc._parse_nats_headers(b"NATS/1.0\r\nencrypted: xkv1\r\n\r\n")
        self.assertEqual(hdrs_enc.get("encrypted"), "xkv1")
        self.assertNotIn("Status", hdrs_enc)


if __name__ == "__main__":
    unittest.main()
