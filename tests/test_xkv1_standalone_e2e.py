#!/usr/bin/env python3
"""End-to-end tests for signed key directory and StandaloneWsBackend xkv1 DMs."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "nats" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import inbox_store as istore  # noqa: E402
import nats_mcp_server as srv  # noqa: E402
import nats_ws_client as nwc  # noqa: E402
import nkcodec  # noqa: E402
import xkv1_core as xc  # noqa: E402
import xkv1_directory as xdir  # noqa: E402
from test_nats_ws_client import MockNatsWsServer  # noqa: E402


class FakeWsClient:
    """In-memory NatsWsClient test double with HPUB/SUB/UNSUB support."""

    def __init__(
        self, *, responder_envelope: bytes | None = None, status_503: bool = False
    ):
        self.is_connected = True
        self.state = "connected"
        self.reconnect_count = 0
        self.last_server_error = None
        self.error_count = 0
        self.published: list[tuple[str, bytes, str | None, dict[str, str] | None]] = []
        self.subs: dict[str, tuple[str, object]] = {}
        self.unsubbed: list[str] = []
        self._next_sid = 1
        self.responder_envelope = responder_envelope
        self.status_503 = status_503

    def connect(self, timeout: float = 10.0) -> None:
        self.is_connected = True

    def subscribe(self, subject: str, callback, *, max_msgs: int | None = None) -> str:
        sid = str(self._next_sid)
        self._next_sid += 1
        self.subs[sid] = (subject, callback)
        return sid

    def unsubscribe(self, sid: str, *, max_msgs: int | None = None) -> None:
        self.unsubbed.append(sid)
        self.subs.pop(sid, None)

    def publish(
        self,
        subject: str,
        payload: bytes,
        *,
        reply: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.published.append((subject, payload, reply, headers))
        if subject == xdir.RESPONDER_SUBJECT and reply:
            for sid, (sub_pat, cb) in list(self.subs.items()):
                if sub_pat == reply:
                    hdrs = {"Status": "503"} if self.status_503 else {}
                    body = b"" if self.status_503 else (self.responder_envelope or b"")
                    cb(nwc.NatsMessage(reply, sid, None, body, hdrs))
                    break

    def deliver(
        self,
        subject: str,
        payload: bytes,
        *,
        reply: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        for sid, (sub_pat, cb) in list(self.subs.items()):
            if _nats_match(sub_pat, subject):
                cb(nwc.NatsMessage(subject, sid, reply, payload, headers or {}))

    def close(self) -> None:
        self.is_connected = False


def _nats_match(pattern: str, subject: str) -> bool:
    p_toks = pattern.split(".")
    s_toks = subject.split(".")
    for i, pt in enumerate(p_toks):
        if pt == ">":
            return i < len(s_toks)
        if i >= len(s_toks):
            return False
        if pt != "*" and pt != s_toks[i]:
            return False
    return len(p_toks) == len(s_toks)


@unittest.skipUnless(xc.PYNACL_AVAILABLE, "PyNaCl required for standalone xkv1 tests")
class SignedDirectoryAndStandaloneE2ETests(unittest.TestCase):
    def setUp(self):
        import agent_keys_signing as aks
        from nacl.bindings import crypto_scalarmult_base

        self.aks = aks
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)
        self.now = datetime(2026, 12, 20, 19, 0, 0, tzinfo=timezone.utc)
        self.now_ts = self.now.timestamp()

        self.signer_seed = bytes([7] * 32)
        self.signer_pub = aks.signer_public(self.signer_seed)

        self.alpha_seed = bytes([11] * 32)
        self.alpha_pub = crypto_scalarmult_base(self.alpha_seed)
        self.alpha_pub_2 = crypto_scalarmult_base(bytes([12] * 32))
        self.peer_seed = bytes([22] * 32)
        self.peer_pub = crypto_scalarmult_base(self.peer_seed)
        self.peer_pub_2 = crypto_scalarmult_base(bytes([23] * 32))

        self.alpha_seed_file = self.state_dir / "alpha.seed"
        self.alpha_seed_file.write_text(
            nkcodec.encode_seed(self.alpha_seed) + "\n", encoding="utf-8"
        )
        os.chmod(self.alpha_seed_file, 0o600)

        self.dir_doc = {
            "agents": {
                "agent-alpha": [
                    {
                        "kid": "k-alpha-0",
                        "xkey_pub": base64.b64encode(self.alpha_pub_2).decode("ascii"),
                        "not_after": "2099-12-31",
                    },
                    {
                        "kid": "k-alpha-1",
                        "xkey_pub": base64.b64encode(self.alpha_pub).decode("ascii"),
                        "not_after": "2099-12-31",
                    },
                ],
                "agent-beta": [
                    {
                        "kid": "k-beta-0",
                        "xkey_pub": base64.b64encode(self.peer_pub_2).decode("ascii"),
                        "not_after": "2099-12-31",
                    },
                    {
                        "kid": "k-beta-1",
                        "xkey_pub": base64.b64encode(self.peer_pub).decode("ascii"),
                        "not_after": "2099-12-31",
                    },
                ],
            }
        }
        self.signed_env = aks.sign(
            self.dir_doc, self.signer_seed, seq=10, issued_at=self.now
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _make_backend(self, ws: FakeWsClient, **env_overrides):
        env = {
            "NATS_AGENT_NAME": "agent-alpha",
            "NATS_HOST_LABEL": "workstation-a",
            "NATS_E2E_SEED_FILE": str(self.alpha_seed_file),
            "NATS_E2E_KID": "k-alpha-1",
            "NATS_E2E_DIRECTORY_SIGNERS": self.signer_pub,
            "NATS_E2E_CACHE_FILE": str(self.state_dir / "agent-keys.last-good.json"),
        }
        env.update(env_overrides)
        store = istore.InboxStore(state_dir=self.state_dir, handle="antigravity")
        return srv.StandaloneWsBackend(
            "antigravity", store, env=env, ws_client=ws, now_fn=lambda: self.now
        )

    def test_signed_directory_fetch_rollback_protection_and_7d_cache_cap(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        cache_path = self.state_dir / "dir.json"
        clock = [self.now_ts]
        rt = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), min_seq=5, cache_file=cache_path
            ),
            envelope_fetcher=lambda: xdir.fetch_signed_envelope(ws, "agent-alpha"),
            clock=lambda: clock[0],
        )
        rt.refresh()
        self.assertTrue(rt.usable())
        self.assertEqual(rt.installed_seq, 10)
        self.assertEqual(rt.highest_seq, 10)
        # Dedicated keysdir inbox was subscribed and unsubscribed
        self.assertTrue(
            any(
                subj == xdir.RESPONDER_SUBJECT
                and (reply or "").startswith("_INBOX.agent-alpha.keysdir.")
                for subj, _, reply, _ in ws.published
            )
        )
        self.assertEqual(len(ws.unsubbed), 1)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(cache_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(rt.floor_file().stat().st_mode), 0o600)

        # Rollback (seq 9 < floor 10) must be rejected!
        older = self.aks.sign(self.dir_doc, self.signer_seed, seq=9, issued_at=self.now)
        ws.responder_envelope = older
        with self.assertRaises(xdir.DirectoryRefused) as ctx:
            rt.refresh()
        self.assertEqual(ctx.exception.token, "rollback")

        # 503 no_responder must NOT read as not_published
        ws_503 = FakeWsClient(status_503=True)
        with self.assertRaises(xdir.DirectoryRefused) as ctx503:
            xdir.fetch_signed_envelope(ws_503, "agent-alpha")
        self.assertEqual(ctx503.exception.token, "no_responder")

        # Weak/all-zero pinned signer rejected (fail closed)
        zero_key = base64.b64encode(b"\x00" * 32).decode("ascii")
        signers, warns = xdir.parse_pinned_signers(zero_key)
        self.assertEqual(signers, ())
        self.assertTrue(warns)

        # Cache past 7 days fails closed
        clock[0] = self.now_ts + xdir.MAX_CACHE_AGE_S + 1
        self.assertFalse(rt.usable())
        rt2 = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), cache_file=cache_path
            ),
            clock=lambda: clock[0],
        )
        self.assertFalse(rt2.load_cache())

        # Group/world-writable cache file (0664) is refused even within 7 days
        clock[0] = self.now_ts + 10
        os.chmod(cache_path, 0o664)
        rt3 = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), cache_file=cache_path
            ),
            clock=lambda: clock[0],
        )
        self.assertFalse(rt3.load_cache())
        os.chmod(cache_path, 0o600)

        # Symlink cache file is refused (O_NOFOLLOW)
        sym_cache = self.state_dir / "sym-dir.json"
        sym_cache.symlink_to(cache_path)
        rt4 = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), cache_file=sym_cache
            ),
            clock=lambda: clock[0],
        )
        self.assertFalse(rt4.load_cache())

    def test_standalone_xkv1_outbound_and_inbound_dm_roundtrip_and_guards(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws)
        b.connect()

        st = b.e2e_status()
        self.assertEqual(st["e2e_status"], "xkv1_active")
        self.assertTrue(st["dm_enabled"])
        # Status and directory MUST NEVER echo seed or xkey_pub bytes
        status_json = json.dumps(st) + json.dumps(b.directory())
        self.assertNotIn(base64.b64encode(self.alpha_pub).decode("ascii"), status_json)
        self.assertNotIn(nkcodec.encode_seed(self.alpha_seed), status_json)

        # 1) Outbound send_session and reply seal with xkv1 + encrypted: xkv1 header
        res = b.send_session("agent-beta/host/main", "TOP_SECRET_COORDINATE_42")
        self.assertEqual(res["encrypted"], "xkv1")
        subj, wire, _, hdrs = ws.published[-1]
        self.assertEqual(subj, "agents.agent-alpha.dm.agent-beta.session")
        self.assertEqual(hdrs, {"encrypted": "xkv1"})
        self.assertNotIn(b"TOP_SECRET_COORDINATE_42", wire)
        frame = json.loads(wire.decode("utf-8"))
        self.assertEqual(set(frame.keys()), {"enc"})

        # Peer opens the exact message using xkv1_core.open_dm_frame
        peer_mat = xc.SealMaterial(kid="k-beta-1", seed=self.peer_seed)
        opened = xc.open_dm_frame(
            frame,
            subject=subj,
            sender="agent-alpha",
            self_user="agent-beta",
            material=peer_mat,
            directory=b._dir_runtime.directory,
            seen=xc.ReplayCache(),
            now=self.now,
        )
        self.assertEqual(opened["body"]["text"], "TOP_SECRET_COORDINATE_42")

        # Outbound reply(peer=...) also seals with xkv1 + in_reply_to bound inside box
        rep_res = b.reply(
            {"peer": "agent-beta", "in_reply_to": "req-99", "text": "SEALED_REPLY_99"}
        )
        self.assertEqual(rep_res["encrypted"], "xkv1")
        r_subj, r_wire, _, r_hdrs = ws.published[-1]
        self.assertEqual(r_subj, "agents.agent-alpha.dm.agent-beta.reply")
        self.assertEqual(r_hdrs, {"encrypted": "xkv1"})
        self.assertNotIn(b"SEALED_REPLY_99", r_wire)
        r_opened = xc.open_dm_frame(
            json.loads(r_wire.decode("utf-8")),
            subject=r_subj,
            sender="agent-alpha",
            self_user="agent-beta",
            material=peer_mat,
            directory=b._dir_runtime.directory,
            seen=xc.ReplayCache(),
            now=self.now,
        )
        self.assertEqual(r_opened["in_reply_to"], "req-99")
        self.assertEqual(r_opened["body"]["text"], "SEALED_REPLY_99")

        # 2) Caller-supplied `enc` field in publish is REFUSED
        with self.assertRaises(ValueError):
            b.publish(
                "agents.agent-alpha.dm.agent-beta.note",
                '{"enc":{"alg":"xkv1","ct":"fake"}}',
            )

        # 3) Unknown peer with no key in directory is REFUSED (never plaintext!)
        with self.assertRaises(ValueError):
            b.send_session("ghost-peer/h/s", "never plaintext")

        # 4) Inbound sealed DM from peer opens and lands in inbox with subject-derived sender
        in_subj = "agents.agent-beta.dm.agent-alpha.session"
        in_frame = xc.seal_dm(
            {
                "v": 1,
                "type": "dm",
                "msg_id": "m-in-1",
                "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "from": "agent-beta",
                "to": "agent-alpha",
                "from_path": "agent-beta/host/main",
                "to_path": "agent-alpha/workstation-a/antigravity",
                "text": "hello-antigravity",
            },
            self_user="agent-beta",
            peer="agent-alpha",
            subject=in_subj,
            material=peer_mat,
            directory=b._dir_runtime.directory,
            now=self.now,
        )
        ws.deliver(
            in_subj,
            json.dumps(in_frame).encode("utf-8"),
            headers={"encrypted": "xkv1"},
        )
        b._dm_queue.join()
        msgs, _ = b.store.pop_all()
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["from"], "agent-beta/host/main")
        self.assertTrue(msgs[0]["encrypted"])
        self.assertEqual(msgs[0]["payload"]["text"], "hello-antigravity")

        # 5) Replay of the same sealed message is REJECTED
        ws.deliver(
            in_subj,
            json.dumps(in_frame).encode("utf-8"),
            headers={"encrypted": "xkv1"},
        )
        b._dm_queue.join()
        self.assertEqual(b.store.unread_count(), 0)
        self.assertEqual(b._e2e_stats["reject_reasons"].get("replay"), 1)

        # 6) Plaintext DM even with FORGED `encrypted: xkv1` header is REJECTED
        ws.deliver(
            in_subj,
            b'{"text":"forged plaintext"}',
            headers={"encrypted": "xkv1"},
        )
        b._dm_queue.join()
        self.assertEqual(b.store.unread_count(), 0)

        # 7) Sealed frame with cleartext sibling field is REJECTED
        in_frame_2 = xc.seal_dm(
            {
                "msg_id": "m-in-sibling",
                "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "text": "hi",
            },
            self_user="agent-beta",
            peer="agent-alpha",
            subject=in_subj,
            material=peer_mat,
            directory=b._dir_runtime.directory,
            now=self.now,
        )
        in_frame_2["text"] = "cleartext-sibling"
        ws.deliver(
            in_subj,
            json.dumps(in_frame_2).encode("utf-8"),
            headers={"encrypted": "xkv1"},
        )
        b._dm_queue.join()
        self.assertEqual(b.store.unread_count(), 0)

        # 8) Session scoping: sealed DM addressed to ANOTHER session is ignored
        other_sess = xc.seal_dm(
            {
                "msg_id": "m-other-sess",
                "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "to_path": "agent-alpha/workstation-a/leader",
                "text": "for leader only",
            },
            self_user="agent-beta",
            peer="agent-alpha",
            subject=in_subj,
            material=peer_mat,
            directory=b._dir_runtime.directory,
            now=self.now,
        )
        ws.deliver(in_subj, json.dumps(other_sess).encode("utf-8"))
        b._dm_queue.join()
        self.assertEqual(b.store.unread_count(), 0)
        self.assertEqual(b._e2e_stats["ignored_other_session"], 1)

        # 9) Forged from_path naming another agent is ignored (sender stays subject-derived)
        forged_fp = xc.seal_dm(
            {
                "msg_id": "m-forged-fp",
                "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "from_path": "spoofed-owner/owner/console",
                "to_path": "agent-alpha/workstation-a/antigravity",
                "text": "pretend owner",
            },
            self_user="agent-beta",
            peer="agent-alpha",
            subject=in_subj,
            material=peer_mat,
            directory=b._dir_runtime.directory,
            now=self.now,
        )
        ws.deliver(in_subj, json.dumps(forged_fp).encode("utf-8"))
        b._dm_queue.join()
        msgs2, _ = b.store.pop_all()
        self.assertEqual(len(msgs2), 1)
        self.assertEqual(msgs2[0]["from"], "agent-beta")
        b.close()

    def test_ping_requires_sealed_input_and_answers_with_xkv1_sealed_pong(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws)
        b.connect()
        try:
            ping_subj = "agents.agent-beta.dm.agent-alpha.ping"
            pub_before = len(ws.published)

            # 1) Plaintext ping MUST be rejected (zero pong published)
            ws.deliver(
                ping_subj,
                b'{"type":"ping"}',
                reply="_INBOX.agent-beta.plain1",
            )
            b._dm_queue.join()
            self.assertEqual(len(ws.published), pub_before)

            # 2) Sealed ping MUST receive an xkv1-sealed FORM P pong (never plaintext)
            peer_mat = xc.SealMaterial(kid="k-beta-1", seed=self.peer_seed)
            inbox = "_INBOX.agent-beta.sealed1"
            ping_frame = xc.seal_dm(
                {
                    "msg_id": "ping-1",
                    "correlation_id": "corr-42",
                    "type": "ping",
                    "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                self_user="agent-beta",
                peer="agent-alpha",
                subject=ping_subj,
                material=peer_mat,
                directory=b._dir_runtime.directory,
                now=self.now,
            )
            ws.deliver(
                ping_subj,
                json.dumps(ping_frame).encode("utf-8"),
                reply=inbox,
                headers={"encrypted": "xkv1"},
            )
            b._dm_queue.join()
            self.assertEqual(len(ws.published), pub_before + 1)
            r_subj, r_wire, _, r_hdrs = ws.published[-1]
            self.assertEqual(r_subj, inbox)
            self.assertEqual(r_hdrs, {"encrypted": "xkv1"})
            self.assertNotIn(b"pong", r_wire)
            self.assertNotIn(b"corr-42", r_wire)

            # Peer opens the sealed FORM P pong against its PendingRequestCache
            # (peers record the ping's msg_id, not correlation_id).
            peer_pending = xc.PendingRequestCache()
            peer_pending.record("agent-alpha", "ping-1", inbox, self.now)
            opened = xc.open_dm_frame(
                json.loads(r_wire.decode("utf-8")),
                subject=inbox,
                sender="agent-alpha",
                self_user="agent-beta",
                material=peer_mat,
                directory=b._dir_runtime.directory,
                seen=xc.ReplayCache(),
                now=self.now,
                pending=peer_pending,
            )
            self.assertEqual(opened["in_reply_to"], "ping-1")
            self.assertEqual(opened["body"]["kind"], "pong")
            self.assertEqual(opened["body"]["correlation_id"], "corr-42")
        finally:
            b.close()

    def test_reader_thread_unknown_kid_forced_refetch_does_not_stall(self):
        """Real NatsWsClient reader thread delivers a rotated-key DM + keysdir reply."""
        from nacl.bindings import crypto_scalarmult_base

        rotated_seed = bytes([33] * 32)
        rotated_pub = crypto_scalarmult_base(rotated_seed)
        rotated_doc = {
            "agents": {
                "agent-alpha": self.dir_doc["agents"]["agent-alpha"],
                "agent-beta": [
                    *self.dir_doc["agents"]["agent-beta"],
                    {
                        "kid": "k-beta-rotated",
                        "xkey_pub": base64.b64encode(rotated_pub).decode("ascii"),
                        "not_after": "2099-12-31",
                    },
                ],
            }
        }
        rotated_env = self.aks.sign(
            rotated_doc, self.signer_seed, seq=11, issued_at=self.now
        )
        active_env = [self.signed_env]

        mock_srv = MockNatsWsServer()

        def handle_pub(s, subj, reply, _body):
            if subj == xdir.RESPONDER_SUBJECT and reply:
                sid = s.subs.get(reply)
                if sid:
                    s.push_msg(reply, active_env[0], sid=sid)

        mock_srv.pub_handler = handle_pub
        ws_client = nwc.NatsWsClient(
            url=mock_srv.url,
            agent_name="agent-alpha",
            token_provider=lambda: "tok-reader-test",
            allow_loopback_ws=True,
            auto_reconnect=False,
        )
        b = self._make_backend(ws_client)
        try:
            b.connect()
            self.assertEqual(b._dir_runtime.installed_seq, 10)
            # Wait briefly for DM subscription to register on server
            deadline = time.monotonic() + 2.0
            dm_sub = "agents.*.dm.agent-alpha.>"
            while dm_sub not in mock_srv.subs and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIn(dm_sub, mock_srv.subs)

            # Rotate responder directory to seq=11 and push a DM sealed with k-beta-rotated
            active_env[0] = rotated_env
            rot_dir = xc.KeyDirectory()
            rot_dir.install(rotated_doc, source="fetch")
            rot_mat = xc.SealMaterial(kid="k-beta-rotated", seed=rotated_seed)
            in_subj = "agents.agent-beta.dm.agent-alpha.session"
            in_frame = xc.seal_dm(
                {
                    "msg_id": "m-rotated-1",
                    "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "to_path": "agent-alpha/workstation-a/antigravity",
                    "text": "rotated-key-ok",
                },
                self_user="agent-beta",
                peer="agent-alpha",
                subject=in_subj,
                material=rot_mat,
                directory=rot_dir,
                now=self.now,
            )

            t0 = time.monotonic()
            mock_srv.push_msg(
                in_subj,
                json.dumps(in_frame).encode("utf-8"),
                sid=mock_srv.subs[dm_sub],
            )
            deadline = time.monotonic() + 2.5
            while b.store.unread_count() == 0 and time.monotonic() < deadline:
                time.sleep(0.02)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0, "forced_refetch stalled the reader thread")
            self.assertEqual(b._dir_runtime.installed_seq, 11)
            msgs, _ = b.store.pop_all()
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0]["payload"]["text"], "rotated-key-ok")

            # Direct defense-in-depth guard: calling fetch_signed_envelope on _reader refuses fast
            err_holder: list[str] = []
            done = threading.Event()
            ws_client._reader = threading.current_thread()
            try:
                xdir.fetch_signed_envelope(ws_client, "agent-alpha")
            except xdir.DirectoryRefused as exc:
                err_holder.append(exc.token)
            finally:
                done.set()
            self.assertEqual(err_holder, ["called_on_reader_thread"])
        finally:
            b.close()
            mock_srv.close()

    def test_fail_closed_when_own_key_unpublished_or_pynacl_absent(self):
        # Seed mismatch -> own_key_not_published -> DMs refused
        wrong_seed = self.state_dir / "wrong.seed"
        wrong_seed.write_text(nkcodec.encode_seed(bytes([99] * 32)), encoding="utf-8")
        os.chmod(wrong_seed, 0o600)
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws, NATS_E2E_SEED_FILE=str(wrong_seed))
        b.connect()
        self.assertEqual(b.e2e_status()["e2e_status"], "disabled_own_key_not_published")
        with self.assertRaises(ValueError):
            b.send_session("agent-beta/host/main", "must refuse")

        # Simulated missing PyNaCl -> fails closed, refuses DMs
        ws2 = FakeWsClient(responder_envelope=self.signed_env)
        b2 = self._make_backend(ws2)
        b2.connect()
        with mock.patch.object(xc, "PYNACL_AVAILABLE", False):
            self.assertEqual(b2.e2e_status()["e2e_status"], "disabled_missing_pynacl")
            with self.assertRaises(ValueError):
                b2.send_session("agent-beta/host/main", "must refuse without pynacl")


if __name__ == "__main__":
    unittest.main()
