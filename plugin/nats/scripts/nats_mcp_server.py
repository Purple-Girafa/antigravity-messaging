#!/usr/bin/env python3
"""Dual-mode MCP stdio server for antigravity-messaging.

Transport modes (`NATS_TRANSPORT_MODE=auto|hub|standalone`, default `auto`):
- `hub`: attach to an existing shared Unix socket (`hub.sock`, proto 0..7)
  without opening a second NATS connection.
- `standalone`: connect directly to a configured `wss://` NATS endpoint
  (`NATS_URL` + `NATS_ALLOWED_HOSTS`) with OIDC `client_credentials`
  (`client_id=nats-bus`). Enforces `xkv1` E2E encryption on DMs and allows
  heartbeat, sealed liveness ping/pong, and non-DM publishes under
  `agents.<self>.`.
- `auto`: prefer `hub` if `${NATS_STATE_DIR:-~/.claude/channels/nats}/hub.sock`
  is reachable, otherwise connect `standalone`.
"""

from __future__ import annotations

import json
import os
import queue
import re
import secrets
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import authentik_nats_auth as ana
import inbox_store as istore
import nats_tools_spec as spec
import nats_ws_client as nwc
import xkv1_core as xc
import xkv1_directory as xdir
from herdr_waker import HerdrWaker
from hub_backend import (
    DEFAULT_HUB_STATE_DIR,
    MAX_SUPPORTED_HUB_PROTO,
    SharedHubBackend,
    extract_authenticated_sender,
)

HEARTBEAT_INTERVAL_S = 60.0
INBOX_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SESSION_PATH_RE = re.compile(
    r"^[a-z0-9][a-z0-9._-]{0,62}/[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,64}$"
)
_ = MAX_SUPPORTED_HUB_PROTO


def log(msg: str) -> None:
    print(f"[agy-nats] {msg}", file=sys.stderr, flush=True)


def is_safe_inbox_reply(subject: str | None) -> bool:
    """Allow replies ONLY to literal `_INBOX.<token>...` subjects (no wildcards)."""
    s = (subject or "").strip()
    if not s.startswith("_INBOX."):
        return False
    tokens = s.split(".")
    if len(tokens) < 2:
        return False
    for tok in tokens[1:]:
        if tok in ("*", ">") or not INBOX_TOKEN_RE.match(tok):
            return False
    return True


def _is_dm_subject(subject: str) -> bool:
    parts = subject.split(".")
    return len(parts) >= 3 and parts[0] == "agents" and parts[2] == "dm"


def _dm_peer_from_subject(subject: str, self_user: str) -> str | None:
    parts = subject.split(".")
    if (
        len(parts) >= 5
        and parts[0] == "agents"
        and parts[1] == self_user
        and parts[2] == "dm"
        and parts[3]
        and all(parts[4:])
    ):
        return parts[3]
    return None


def _parse_non_negative_int(raw: str | None) -> int:
    if raw is None or not raw.strip():
        return 0
    try:
        val = int(raw.strip())
        return val if val >= 0 else 0
    except ValueError:
        return 0


class StandaloneWsBackend:
    """Direct wss:// NATS backend with OIDC auth + xkv1 E2E.

    Refuses plaintext DM send/receive unconditionally. DMs activate only when
    PyNaCl, a valid 0600 SX... curve seed, a verified signed key directory, and
    own_key_published all hold.
    """

    mode = "standalone_wss"

    def __init__(
        self,
        handle: str,
        store: istore.InboxStore,
        env: Mapping[str, str] | None = None,
        *,
        ws_client: Any | None = None,
        now_fn: Any | None = None,
    ):
        e = env if env is not None else os.environ
        self.granted_handle = handle
        self.store = store
        self.url = e.get("NATS_URL", nwc.DEFAULT_NATS_URL)
        self.host_label = e.get("NATS_HOST_LABEL", socket.gethostname())
        self.creds = ana.load_credentials(env=e) if ws_client is None else None
        self.agent_name = e.get(
            "NATS_AGENT_NAME",
            self.creds.username if self.creds is not None else "agent",
        )
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._peers: dict[str, float] = {}
        self._stop = threading.Event()
        self._waker: HerdrWaker | None = None
        if ws_client is not None:
            self._client = ws_client
        else:
            assert self.creds is not None
            self._client = nwc.NatsWsClient(
                url=self.url,
                agent_name=self.agent_name,
                token_provider=lambda: ana.mint_nats_jwt(self.creds, env=e),
                allowed_hosts=nwc.allowed_nats_hosts(e),
            )

        self._e2e_warnings: list[str] = []
        self._material, mat_warns = xc.load_seal_material(
            e.get("NATS_E2E_SEED_FILE"), e.get("NATS_E2E_KID")
        )
        self._e2e_warnings.extend(mat_warns)
        signers, sig_warns = xdir.parse_pinned_signers(
            e.get("NATS_E2E_DIRECTORY_SIGNERS")
        )
        self._e2e_warnings.extend(sig_warns)
        cache_override = e.get("NATS_E2E_CACHE_FILE")
        cache_path = (
            Path(os.path.expanduser(cache_override))
            if cache_override
            else store.state_dir / "agent-keys.last-good.json"
        )
        dir_cfg = xdir.SignedDirectoryConfig(
            signers=signers,
            min_seq=_parse_non_negative_int(e.get("NATS_E2E_DIRECTORY_MIN_SEQ")),
            cache_file=cache_path,
        )
        self._dir_runtime = xdir.SignedDirectoryRuntime(
            dir_cfg,
            envelope_fetcher=lambda: xdir.fetch_signed_envelope(
                self._client, self.agent_name
            ),
        )
        if xc.PYNACL_AVAILABLE and signers:
            self._dir_runtime.load_cache()
        self._replay_cache = xc.ReplayCache()
        self._pending_requests = xc.PendingRequestCache()
        self._dm_queue: queue.Queue[nwc.NatsMessage | None] = queue.Queue(maxsize=256)
        self._dm_worker: threading.Thread | None = None
        self._e2e_stats: dict[str, Any] = {
            "outbound_sealed": 0,
            "inbound_opened": 0,
            "inbound_rejected": 0,
            "ignored_other_session": 0,
            "pong_sealed": 0,
            "inbound_dropped_queue_full": 0,
            "reject_reasons": {},
        }

    def address(self) -> str:
        return f"{self.agent_name}/{self.host_label}/{self.granted_handle}"

    def _now(self) -> datetime:
        fn = getattr(self, "_now_fn", None)
        return fn() if fn is not None else datetime.now(timezone.utc)

    def _e2e_ready_state(self, now: datetime | None = None) -> tuple[bool, str]:
        if not xc.PYNACL_AVAILABLE:
            return False, "missing_pynacl"
        material = getattr(self, "_material", None)
        if material is None:
            return False, "no_seal_material"
        dir_rt = getattr(self, "_dir_runtime", None)
        if dir_rt is None or not dir_rt.cfg.signers:
            return False, "no_pinned_signer"
        if not dir_rt.usable():
            return False, "directory_unavailable_or_stale"
        ts = now or self._now()
        if not xc.own_key_published(material, dir_rt.directory, self.agent_name, ts):
            return False, "own_key_not_published"
        return True, "active"

    def connect(self, waker: HerdrWaker | None = None) -> None:
        self._waker = waker
        self._client.connect(timeout=10.0)
        self._client.subscribe("agents.*.heartbeat", self._on_heartbeat)
        if xc.PYNACL_AVAILABLE and self._material is not None:
            try:
                self._dir_runtime.refresh()
            except Exception as exc:
                log(f"initial xkv1 directory refresh deferred: {type(exc).__name__}")
            self._dm_worker = threading.Thread(target=self._dm_worker_loop, daemon=True)
            self._dm_worker.start()
            self._client.subscribe(
                f"agents.*.dm.{self.agent_name}.>", self._on_inbound_dm
            )
            threading.Thread(target=self._dir_refresh_loop, daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()
        ready, reason = self._e2e_ready_state()
        log(
            f"connected standalone to {self.url} as {self.address()} "
            f"(e2e={'active' if ready else reason})"
        )

    def _dm_worker_loop(self) -> None:
        """Process inbound DMs and pings off the WebSocket reader thread."""
        while True:
            msg = self._dm_queue.get()
            try:
                if msg is None:
                    return
                if msg.subject.endswith(".ping"):
                    self._process_ping(msg)
                else:
                    self._process_inbound_dm(msg)
            except Exception as exc:
                log(f"inbound dm worker error: {type(exc).__name__}")
            finally:
                self._dm_queue.task_done()

    def _dir_refresh_loop(self) -> None:
        delay = float(self._dir_runtime.cfg.refresh_s)
        while not self._stop.wait(delay):
            if not self._client.is_connected:
                delay = 60.0
                continue
            try:
                self._dir_runtime.refresh()
                delay = float(self._dir_runtime.cfg.refresh_s)
            except Exception:
                delay = min(300.0, float(self._dir_runtime.cfg.refresh_s))

    def _heartbeat_loop(self) -> None:
        subj = f"agents.{self.agent_name}.heartbeat"
        while not self._stop.wait(HEARTBEAT_INTERVAL_S):
            if not self._client.is_connected:
                continue
            payload: dict[str, Any] = {
                "agent": self.agent_name,
                "host": self.host_label,
                "session": self.granted_handle,
                "runtime": "antigravity",
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            ready, _ = self._e2e_ready_state()
            if ready and self._material is not None:
                st = self._dir_runtime.status()
                payload["e2e_kids"] = [self._material.kid]
                payload["e2e_dir_digest"] = st["digest"]
                payload["e2e_dir_age_s"] = st["age_s"]
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            try:
                self._client.publish(subj, body)
            except Exception:
                pass

    def _on_heartbeat(self, msg: nwc.NatsMessage) -> None:
        sender = extract_authenticated_sender(msg.subject)
        if sender != "unknown":
            self._peers[sender] = time.time()

    def _process_ping(self, msg: nwc.NatsMessage) -> None:
        """Answer sealed xkv1 pings with an xkv1-sealed FORM P pong (never plaintext)."""
        if not msg.subject.endswith(".ping") or not is_safe_inbox_reply(msg.reply):
            return
        now = self._now()
        ready, _ = self._e2e_ready_state(now)
        if not ready or self._material is None:
            self._record_reject("not_ready")
            return
        sender = extract_authenticated_sender(msg.subject)
        if sender == "unknown":
            self._record_reject("wrong_party")
            return
        try:
            frame = json.loads(msg.data.decode("utf-8"))
        except Exception:
            self._record_reject("bad_box")
            return
        try:
            plain = xc.open_dm_frame(
                frame,
                subject=msg.subject,
                sender=sender,
                self_user=self.agent_name,
                material=self._material,
                directory=self._dir_runtime.directory,
                seen=self._replay_cache,
                now=now,
                pending=self._pending_requests,
            )
        except xc.E2EReject as exc:
            self._record_reject(exc.reason)
            return
        body = plain.get("body")
        corr = (
            body.get("correlation_id")
            if isinstance(body, Mapping)
            and isinstance(body.get("correlation_id"), str)
            and body.get("correlation_id")
            else None
        )
        # Always bind FORM P pong in_reply_to to the ping's own msg_id (matches
        # claude-channels-plugin-nats so peers with correlation_id accept the pong).
        in_reply_to = plain["msg_id"]
        pong_body: dict[str, Any] = {
            "type": "pong",
            "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if corr is not None:
            pong_body["correlation_id"] = corr
        assert msg.reply is not None
        try:
            sealed_pong = xc.seal_pong(
                pong_body,
                self_user=self.agent_name,
                peer=sender,
                inbox=msg.reply,
                in_reply_to=in_reply_to,
                material=self._material,
                directory=self._dir_runtime.directory,
                now=now,
            )
            self._client.publish(
                msg.reply,
                json.dumps(sealed_pong, separators=(",", ":")).encode("utf-8"),
                headers={xc.ENCRYPTED_HEADER: xc.ENCRYPTED_XKV1},
            )
            self._e2e_stats["pong_sealed"] += 1
        except Exception:
            self._record_reject("pong_seal_failed")

    def _record_reject(self, reason: str) -> None:
        self._e2e_stats["inbound_rejected"] += 1
        reasons = self._e2e_stats["reject_reasons"]
        reasons[reason] = reasons.get(reason, 0) + 1

    def _is_addressed_to_other_session(self, body: Any) -> bool:
        if not isinstance(body, Mapping):
            return False
        to_path = body.get("to_path")
        if not isinstance(to_path, str) or not to_path.strip():
            return False
        target = to_path.strip()
        allowed = {
            self.address(),
            self.agent_name,
            f"{self.agent_name}/{self.host_label}",
        }
        return target not in allowed

    def _on_inbound_dm(self, msg: nwc.NatsMessage) -> None:
        """Non-blocking reader-thread callback: hand off to the DM worker thread."""
        if self._dm_worker is None or not self._dm_worker.is_alive():
            if msg.subject.endswith(".ping"):
                self._process_ping(msg)
            else:
                self._process_inbound_dm(msg)
            return
        try:
            self._dm_queue.put_nowait(msg)
        except queue.Full:
            self._e2e_stats["inbound_dropped_queue_full"] += 1

    def _process_inbound_dm(self, msg: nwc.NatsMessage) -> None:
        if msg.subject.endswith(".ping"):
            return
        now = self._now_fn()
        ready, _ = self._e2e_ready_state(now)
        if not ready or self._material is None:
            self._record_reject("not_ready")
            return
        sender = extract_authenticated_sender(msg.subject)
        if sender == "unknown":
            self._record_reject("wrong_party")
            return
        try:
            frame = json.loads(msg.data.decode("utf-8"))
        except Exception:
            self._record_reject("bad_box")
            return
        try:
            plain = xc.open_dm_frame(
                frame,
                subject=msg.subject,
                sender=sender,
                self_user=self.agent_name,
                material=self._material,
                directory=self._dir_runtime.directory,
                seen=self._replay_cache,
                now=now,
                pending=self._pending_requests,
            )
        except xc.E2EReject as exc:
            self._record_reject(exc.reason)
            return

        body = plain.get("body")
        if self._is_addressed_to_other_session(body):
            self._e2e_stats["ignored_other_session"] += 1
            return

        kind = "session" if msg.subject.endswith(".session") else "dm"
        entry: dict[str, Any] = {
            "kind": kind,
            "subject": msg.subject,
            "from": sender,
            "to": self.address(),
            "msg_id": plain["msg_id"],
            "ts": plain["ts"],
            "encrypted": True,
            "payload": body,
        }
        if isinstance(body, Mapping):
            fp = body.get("from_path")
            if (
                isinstance(fp, str)
                and fp.startswith(f"{sender}/")
                and SESSION_PATH_RE.fullmatch(fp)
            ):
                entry["from"] = fp
        self.store.append(entry)
        self._e2e_stats["inbound_opened"] += 1
        if self._waker is not None:
            self._waker.notify_inbound()

    def _seal_and_publish_dm(
        self,
        subj: str,
        peer: str,
        body: dict[str, Any],
        *,
        in_reply_to: str | None = None,
    ) -> dict[str, Any]:
        now = self._now()
        ready, reason = self._e2e_ready_state(now)
        if not ready or self._material is None:
            raise ValueError(f"standalone_dm_refused_e2e_not_ready:{reason}")
        if "enc" in body:
            raise ValueError("refusing caller-supplied 'enc' field in DM payload")
        frame = xc.seal_dm(
            body,
            self_user=self.agent_name,
            peer=peer,
            subject=subj,
            material=self._material,
            directory=self._dir_runtime.directory,
            now=now,
            in_reply_to=in_reply_to,
        )
        wire = json.dumps(frame, separators=(",", ":")).encode("utf-8")
        self._client.publish(
            subj,
            wire,
            headers={xc.ENCRYPTED_HEADER: xc.ENCRYPTED_XKV1},
        )
        self._e2e_stats["outbound_sealed"] += 1
        return {
            "published": True,
            "subject": subj,
            "encrypted": xc.ENCRYPTED_XKV1,
            "last_server_error": self._client.last_server_error,
        }

    def status(self) -> dict[str, Any]:
        ready, reason = self._e2e_ready_state()
        return {
            "mode": self.mode,
            "url": self.url,
            "connected": self._client.is_connected,
            "state": self._client.state,
            "reconnect_count": self._client.reconnect_count,
            "last_server_error": self._client.last_server_error,
            "error_count": self._client.error_count,
            "address": self.address(),
            "dm_enabled": ready,
            "e2e_state": reason,
            "unread_inbox": self.store.unread_count(),
        }

    def e2e_status(self) -> dict[str, Any]:
        ready, reason = self._e2e_ready_state()
        return {
            "mode": self.mode,
            "e2e_status": "xkv1_active" if ready else f"disabled_{reason}",
            "dm_enabled": ready,
            "dm_refused_until_e2e": not ready,
            "pynacl_available": xc.PYNACL_AVAILABLE,
            "kid": self._material.kid if self._material is not None else None,
            "directory": self._dir_runtime.status(),
            "stats": dict(self._e2e_stats),
            "warnings": list(self._e2e_warnings),
        }

    def directory(self) -> dict[str, Any]:
        now = time.time()
        return {
            "self": self.address(),
            "peers_seen": [
                {"agent": k, "last_seen_s_ago": round(now - v, 1)}
                for k, v in sorted(self._peers.items())
            ],
            "e2e_directory": self._dir_runtime.directory.summary(),
        }

    def publish(self, subject: str, payload: str) -> dict[str, Any]:
        subj = spec.validate_publish_subject(subject, self.agent_name)
        if _is_dm_subject(subj):
            peer = _dm_peer_from_subject(subj, self.agent_name)
            if peer is None:
                raise ValueError("invalid DM subject grammar")
            try:
                parsed = json.loads(payload)
                body = parsed if isinstance(parsed, dict) else {"text": payload}
            except Exception:
                body = {"text": payload}
            return self._seal_and_publish_dm(subj, peer, body)
        self._client.publish(subj, payload.encode("utf-8"))
        return {
            "published": True,
            "subject": subj,
            "last_server_error": self._client.last_server_error,
        }

    def request(self, subject: str, payload: str, timeout_s: float) -> dict[str, Any]:
        subj = spec.validate_publish_subject(subject, self.agent_name)
        if _is_dm_subject(subj):
            raise ValueError(
                "standalone_dm_request_unsupported: use nats_publish/nats_send_session for xkv1 DMs"
            )
        rep = self._client.request(subj, payload.encode("utf-8"), timeout=timeout_s)
        return {
            "subject": rep.subject,
            "data": rep.data.decode("utf-8", errors="replace"),
        }

    def send_session(self, to: str, text: str) -> dict[str, Any]:
        target = (to or "").strip()
        peer = target.split("/", 1)[0]
        if not peer:
            raise ValueError("missing recipient in send_session")
        subj = spec.validate_publish_subject(
            f"agents.{self.agent_name}.dm.{peer}.session", self.agent_name
        )
        now = self._now()
        body = {
            "v": 1,
            "type": "dm",
            "msg_id": f"msg-{self.host_label}-{secrets.token_hex(8)}",
            "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "from": self.agent_name,
            "to": peer,
            "from_path": self.address(),
            "to_path": target,
            "text": text,
        }
        return self._seal_and_publish_dm(subj, peer, body)

    def reply(self, args: dict[str, Any]) -> dict[str, Any]:
        text = str(args.get("text") or "")
        in_reply_to = args.get("in_reply_to")
        if in_reply_to is not None:
            in_reply_to = str(in_reply_to)
        to_addr = str(args.get("to") or "").strip()
        peer = str(args.get("peer") or "").strip()
        now = self._now()
        if to_addr:
            target_peer = to_addr.split("/", 1)[0]
            subj = spec.validate_publish_subject(
                f"agents.{self.agent_name}.dm.{target_peer}.session", self.agent_name
            )
            body: dict[str, Any] = {
                "v": 1,
                "type": "dm",
                "msg_id": f"msg-{self.host_label}-{secrets.token_hex(8)}",
                "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "from": self.agent_name,
                "to": target_peer,
                "from_path": self.address(),
                "to_path": to_addr,
                "text": text,
            }
            if in_reply_to:
                body["in_reply_to"] = in_reply_to
            return self._seal_and_publish_dm(
                subj, target_peer, body, in_reply_to=in_reply_to
            )
        if peer:
            subj = spec.validate_publish_subject(
                f"agents.{self.agent_name}.dm.{peer}.reply", self.agent_name
            )
            body = {
                "v": 1,
                "type": "dm",
                "msg_id": f"msg-{self.host_label}-{secrets.token_hex(8)}",
                "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "from": self.agent_name,
                "to": peer,
                "from_path": self.address(),
                "text": text,
            }
            if in_reply_to:
                body["in_reply_to"] = in_reply_to
            return self._seal_and_publish_dm(subj, peer, body, in_reply_to=in_reply_to)
        raise ValueError("nats_reply requires 'to' or 'peer'")

    def close(self) -> None:
        self._stop.set()
        try:
            self._dm_queue.put_nowait(None)
        except queue.Full:
            pass
        if self._dm_worker is not None and self._dm_worker.is_alive():
            self._dm_worker.join(timeout=2.0)
        self._client.close()


def select_backend(
    handle: str, store: istore.InboxStore, env: Mapping[str, str] | None = None
):
    e = env if env is not None else os.environ
    mode = (e.get("NATS_TRANSPORT_MODE") or "auto").strip().lower()
    hub_dir = Path(
        os.path.expanduser(e.get("NATS_STATE_DIR") or str(DEFAULT_HUB_STATE_DIR))
    )
    hub_sock = hub_dir / "hub.sock"
    if mode == "hub":
        return SharedHubBackend(hub_sock, handle, store, env=e)
    if mode == "standalone":
        return StandaloneWsBackend(handle, store, env=e)
    if hub_sock.exists():
        return SharedHubBackend(hub_sock, handle, store, env=e)
    return StandaloneWsBackend(handle, store, env=e)


def handle_tool_call(
    backend, store: istore.InboxStore, name: str, args: dict[str, Any]
) -> str:
    if name in spec.BLOCKED_TOOLS:
        raise ValueError(f"tool '{name}' is blocked by policy")
    if name == "nats_status":
        return json.dumps(backend.status(), indent=2)
    if name == "nats_e2e_status":
        return json.dumps(backend.e2e_status(), indent=2)
    if name == "nats_directory":
        return json.dumps(backend.directory(), indent=2)
    if name == "nats_publish":
        return json.dumps(backend.publish(str(args["subject"]), str(args["payload"])))
    if name == "nats_request":
        return json.dumps(
            backend.request(
                str(args["subject"]),
                str(args["payload"]),
                float(args.get("timeout_s", 5.0)),
            )
        )
    if name == "nats_send_session":
        return json.dumps(backend.send_session(str(args["to"]), str(args["text"])))
    if name == "nats_reply":
        return json.dumps(backend.reply(args))
    if name == "nats_inbox_read":
        msgs, dropped = store.pop_all()
        if not msgs and not dropped:
            return "No unread NATS messages."
        return istore.format_untrusted_injection(msgs, dropped=dropped)
    raise ValueError(f"unknown tool '{name}'")


def main(
    *,
    stdin=None,
    stdout=None,
    env: Mapping[str, str] | None = None,
) -> int:
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    e = env if env is not None else os.environ
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout

    handle = istore.sanitize_handle(e.get("NATS_SESSION_NAME") or "antigravity")
    state_dir = Path(
        os.path.expanduser(e.get("AGY_NATS_STATE_DIR") or str(istore.DEFAULT_STATE_DIR))
    )
    store = istore.InboxStore(state_dir=state_dir, handle=handle)
    backend = select_backend(handle, store, env=e)
    term_id = (e.get("HC_TERMINAL_ID") or "").strip()
    waker = HerdrWaker(store, terminal_id=term_id) if term_id else None
    if waker is not None:
        waker.start()

    try:
        backend.connect(waker=waker)
        if term_id:
            istore.write_terminal_handle(state_dir, term_id, backend.granted_handle)
    except Exception as exc:
        log(f"startup connect warning: {type(exc).__name__}: {exc}")

    try:
        for raw in in_stream:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            mid = msg.get("id")
            method = msg.get("method")
            if method == "initialize":
                resp = {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": "antigravity-messaging",
                            "version": "0.1.4",
                        },
                    },
                }
            elif method == "tools/list":
                resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": spec.TOOLS}}
            elif method == "tools/call":
                params = msg.get("params") or {}
                try:
                    text = handle_tool_call(
                        backend,
                        store,
                        str(params.get("name") or ""),
                        params.get("arguments") or {},
                    )
                    resp = {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {"content": [{"type": "text", "text": text}]},
                    }
                except Exception as exc:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"Error: {exc}"}],
                        },
                    }
            elif mid is not None:
                resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
            else:
                continue
            out_stream.write(json.dumps(resp, separators=(",", ":")) + "\n")
            out_stream.flush()
    finally:
        if waker is not None:
            waker.stop()
        backend.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
