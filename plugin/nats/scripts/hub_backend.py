#!/usr/bin/env python3
"""Shared Unix socket hub backend for antigravity-messaging."""

from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import threading
from pathlib import Path
from typing import Any, Mapping

import inbox_store as istore
import nats_tools_spec as spec
from herdr_waker import HerdrWaker

DEFAULT_HUB_STATE_DIR = Path.home() / ".claude" / "channels" / "nats"
MAX_SUPPORTED_HUB_PROTO = 7


def _log(msg: str) -> None:
    print(f"[agy-nats] {msg}", file=sys.stderr, flush=True)


def extract_authenticated_sender(subject: str) -> str:
    """Derive sender ONLY from ACL-enforced NATS subject `agents.<peer>.>`."""
    parts = (subject or "").split(".")
    if len(parts) >= 2 and parts[0] == "agents" and parts[1]:
        return parts[1]
    return "unknown"


class SharedHubBackend:
    """Client attaching to an existing Claude-channels Unix hub socket."""

    mode = "hub"

    def __init__(
        self,
        sock_path: Path,
        handle: str,
        store: istore.InboxStore,
        env: Mapping[str, str] | None = None,
    ):
        e = env if env is not None else os.environ
        self.sock_path = sock_path
        self.requested_handle = handle
        self.granted_handle = handle
        self.store = store
        self.agent_name = e.get("NATS_AGENT_NAME", "agent")
        self.host_label = e.get("NATS_HOST_LABEL", socket.gethostname())
        self.hub_proto = 0
        self._sock: socket.socket | None = None
        self._wlock = threading.Lock()
        self._pending: dict[str, tuple[threading.Event, list[dict[str, Any]]]] = {}
        self._stop = threading.Event()
        self._waker: HerdrWaker | None = None

    def connect(self, waker: HerdrWaker | None = None) -> None:
        self._waker = waker
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(str(self.sock_path))
        s.settimeout(None)
        self._sock = s
        threading.Thread(target=self._read_loop, daemon=True).start()

        probe = self._rpc({"cmd": "proto_probe"}, timeout=3.0)
        self.hub_proto = int(probe.get("proto", 0))
        negotiated = min(MAX_SUPPORTED_HUB_PROTO, self.hub_proto)
        hello = self._rpc(
            {
                "cmd": "hello",
                "runtime": "antigravity",
                "handle": self.requested_handle,
                "proto": negotiated,
                "session_nonce": secrets.token_hex(8),
            },
            timeout=5.0,
        )
        self.granted_handle = str(hello.get("handle") or self.requested_handle)
        if hello.get("agent_name"):
            self.agent_name = str(hello["agent_name"])
        if hello.get("host_label"):
            self.host_label = str(hello["host_label"])
        _log(f"attached to shared hub as {self.address()} (hub_proto={self.hub_proto})")

    def address(self) -> str:
        return f"{self.agent_name}/{self.host_label}/{self.granted_handle}"

    def _rpc(self, req: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
        req_id = f"r-{secrets.token_hex(6)}"
        req = dict(req)
        req["id"] = req_id
        ev = threading.Event()
        holder: list[dict[str, Any]] = []
        self._pending[req_id] = (ev, holder)
        try:
            with self._wlock:
                assert self._sock is not None
                self._sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
            if not ev.wait(timeout=timeout):
                raise RuntimeError("hub_rpc_timeout")
            resp = holder[0]
            if resp.get("ok") is False:
                raise RuntimeError(str(resp.get("error") or "hub_rpc_error"))
            return resp
        finally:
            self._pending.pop(req_id, None)

    def _read_loop(self) -> None:
        buf = b""
        while not self._stop.is_set() and self._sock is not None:
            try:
                chunk = self._sock.recv(65536)
                if not chunk:
                    break
            except OSError:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except Exception:
                    continue
                if isinstance(msg, dict) and msg.get("id") in self._pending:
                    ev, holder = self._pending[msg["id"]]
                    holder.append(msg)
                    ev.set()
                elif isinstance(msg, dict) and msg.get("event") == "channel":
                    try:
                        self._on_channel(msg)
                    except Exception as exc:
                        _log(f"channel handler error: {type(exc).__name__}")

    def _on_channel(self, msg: dict[str, Any]) -> None:
        entry = dict(msg)
        subj = str(entry.get("subject") or "")
        if subj.startswith("agents."):
            claimed = entry.get("from")
            auth_sender = extract_authenticated_sender(subj)
            if claimed and claimed != auth_sender:
                entry["claimed_from"] = claimed
            entry["from"] = auth_sender
        self.store.append(entry)
        kind = str(entry.get("kind") or "dm")
        if self._waker is not None and kind.lower() != "broadcast":
            self._waker.notify_inbound()

    def status(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "connected": self._sock is not None,
            "address": self.address(),
            "hub_proto": self.hub_proto,
            "unread_inbox": self.store.unread_count(),
        }

    def e2e_status(self) -> dict[str, Any]:
        return self._rpc({"cmd": "e2e_status"})

    def directory(self) -> dict[str, Any]:
        return self._rpc({"cmd": "directory"})

    def publish(self, subject: str, payload: str) -> dict[str, Any]:
        subj = spec.validate_publish_subject(subject, self.agent_name)
        return self._rpc({"cmd": "publish", "subject": subj, "payload": payload})

    def request(self, subject: str, payload: str, timeout_s: float) -> dict[str, Any]:
        subj = spec.validate_publish_subject(subject, self.agent_name)
        return self._rpc(
            {
                "cmd": "request",
                "subject": subj,
                "payload": payload,
                "timeout_ms": int(timeout_s * 1000),
            },
            timeout=timeout_s + 2.0,
        )

    def send_session(self, to: str, text: str) -> dict[str, Any]:
        return self._rpc({"cmd": "send_session", "to": to, "text": text})

    def reply(self, args: dict[str, Any]) -> dict[str, Any]:
        return self._rpc({"cmd": "reply", **args})

    def close(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
