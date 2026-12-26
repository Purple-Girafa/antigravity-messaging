#!/usr/bin/env python3
"""Additional xkv1 E2E security guard tests."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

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
from test_xkv1_standalone_e2e import FakeWsClient  # noqa: E402


@unittest.skipUnless(xc.PYNACL_AVAILABLE, "PyNaCl required for xkv1 guard tests")
class Xkv1SecurityGuardTests(unittest.TestCase):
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

    def _make_backend(self, ws: FakeWsClient):
        env = {
            "NATS_AGENT_NAME": "agent-alpha",
            "NATS_HOST_LABEL": "workstation-a",
            "NATS_E2E_SEED_FILE": str(self.alpha_seed_file),
            "NATS_E2E_KID": "k-alpha-1",
            "NATS_E2E_DIRECTORY_SIGNERS": self.signer_pub,
            "NATS_E2E_CACHE_FILE": str(self.state_dir / "agent-keys.last-good.json"),
        }
        store = istore.InboxStore(state_dir=self.state_dir, handle="antigravity")
        return srv.StandaloneWsBackend(
            "antigravity", store, env=env, ws_client=ws, now_fn=lambda: self.now
        )

    def test_stale_directory_over_7_days_refuses_outbound_and_inbound_dms(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws)
        clock = [self.now_ts]
        b._dir_runtime._clock = lambda: clock[0]
        b.connect()
        try:
            self.assertEqual(b.e2e_status()["e2e_status"], "xkv1_active")
            # Advance clock past 7-day staleness cap
            clock[0] = self.now_ts + xdir.MAX_CACHE_AGE_S + 10
            self.assertEqual(
                b.e2e_status()["e2e_status"], "disabled_directory_unavailable_or_stale"
            )
            with self.assertRaises(ValueError) as ctx:
                b.send_session("agent-beta/host/main", "must refuse stale dir")
            self.assertIn("directory_unavailable_or_stale", str(ctx.exception))

            # Inbound sealed DM is also rejected when directory is stale
            peer_mat = xc.SealMaterial(kid="k-beta-1", seed=self.peer_seed)
            in_subj = "agents.agent-beta.dm.agent-alpha.session"
            in_frame = xc.seal_dm(
                {
                    "msg_id": "m-stale-1",
                    "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "text": "should be refused",
                },
                self_user="agent-beta",
                peer="agent-alpha",
                subject=in_subj,
                material=peer_mat,
                directory=b._dir_runtime.directory,
                now=self.now,
            )
            ws.deliver(in_subj, json.dumps(in_frame).encode("utf-8"))
            b._dm_queue.join()
            self.assertEqual(b.store.unread_count(), 0)
            self.assertEqual(b._e2e_stats["reject_reasons"].get("not_ready"), 1)
        finally:
            b.close()

    def test_sender_from_payload_and_subject_binding_checked_independently(self):
        d = xc.KeyDirectory()
        d.install(self.dir_doc, source="fetch")
        keys = {"directory": d, "recipient_seeds": {"k-alpha-1": self.alpha_seed}}
        subj = "agents.agent-beta.dm.agent-alpha.note"
        plain = {
            "msg_id": "m-bind-1",
            "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "from": "agent-beta",
            "to": "agent-alpha",
            "subject": subj,
            "body": {"text": "hi"},
        }
        enc = xc.seal(plain, self.peer_seed, "k-beta-1", self.alpha_pub)

        # 1) enc["from"] spoof alone (valid ciphertext + valid subject) -> wrong_party
        spoof_enc = dict(enc, **{"from": "spoofed-sender"})
        with self.assertRaises(xc.E2EReject) as ctx1:
            xc.open_and_verify(
                spoof_enc,
                subj,
                "agent-beta",
                "agent-alpha",
                keys,
                xc.ReplayCache(),
                self.now,
            )
        self.assertEqual(ctx1.exception.reason, "wrong_party")

        # 2) Subject mismatch alone (valid ciphertext + matching sender/recipient) -> wrong_subject
        other_subj = "agents.agent-beta.dm.agent-alpha.other"
        with self.assertRaises(xc.E2EReject) as ctx2:
            xc.open_and_verify(
                enc,
                other_subj,
                "agent-beta",
                "agent-alpha",
                keys,
                xc.ReplayCache(),
                self.now,
            )
        self.assertEqual(ctx2.exception.reason, "wrong_subject")

        # 3) plain["from"] != sender alone (enc["from"] == sender, valid subject/to) -> wrong_party
        from nacl.bindings import crypto_box

        nonce = bytes([42] * xc.NONCE_SIZE)
        forged_plain_from = {
            "msg_id": "m-plain-from-1",
            "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "from": "spoofed-sender",
            "to": "agent-alpha",
            "subject": subj,
            "body": {"text": "spoofed inner from"},
        }
        canon_from = json.dumps(
            forged_plain_from, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        wire_from = (
            b"xkv1"
            + nonce
            + crypto_box(canon_from, nonce, self.alpha_pub, self.peer_seed)
        )
        enc_plain_from = {
            "alg": "xkv1",
            "from": "agent-beta",
            "kid": "k-beta-1",
            "ct": base64.b64encode(wire_from).decode("ascii"),
        }
        with self.assertRaises(xc.E2EReject) as ctx3:
            xc.open_and_verify(
                enc_plain_from,
                subj,
                "agent-beta",
                "agent-alpha",
                keys,
                xc.ReplayCache(),
                self.now,
            )
        self.assertEqual(ctx3.exception.reason, "wrong_party")

        # 4) Non-inbox subject matching plain["subject"] but failing _subject_binds_parties -> wrong_subject
        non_dm_subj = "agents.agent-beta.status"
        bad_grammar_plain = {
            "msg_id": "m-bad-grammar-1",
            "ts": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "from": "agent-beta",
            "to": "agent-alpha",
            "subject": non_dm_subj,
            "body": {"text": "non-dm subject"},
        }
        canon_g = json.dumps(
            bad_grammar_plain, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        wire_g = (
            b"xkv1" + nonce + crypto_box(canon_g, nonce, self.alpha_pub, self.peer_seed)
        )
        enc_bad_g = {
            "alg": "xkv1",
            "from": "agent-beta",
            "kid": "k-beta-1",
            "ct": base64.b64encode(wire_g).decode("ascii"),
        }
        with self.assertRaises(xc.E2EReject) as ctx4:
            xc.open_and_verify(
                enc_bad_g,
                non_dm_subj,
                "agent-beta",
                "agent-alpha",
                keys,
                xc.ReplayCache(),
                self.now,
            )
        self.assertEqual(ctx4.exception.reason, "wrong_subject")

    def test_persisted_seq_floor_survives_restart_and_admit_blocks_unsigned_install(
        self,
    ):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        cache_path = self.state_dir / "restart-cache.json"
        rt1 = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), cache_file=cache_path
            ),
            envelope_fetcher=lambda: xdir.fetch_signed_envelope(ws, "agent-alpha"),
            clock=lambda: self.now_ts,
        )
        rt1.refresh()
        self.assertEqual(rt1.highest_seq, 10)

        # Fresh runtime after restart loads persisted .seq-floor=10 even if cache removed
        cache_path.unlink()
        older_env = self.aks.sign(
            self.dir_doc, self.signer_seed, seq=9, issued_at=self.now
        )
        ws_old = FakeWsClient(responder_envelope=older_env)
        rt2 = xdir.SignedDirectoryRuntime(
            xdir.SignedDirectoryConfig(
                signers=(self.signer_pub,), cache_file=cache_path
            ),
            envelope_fetcher=lambda: xdir.fetch_signed_envelope(ws_old, "agent-alpha"),
            clock=lambda: self.now_ts,
        )
        self.assertEqual(rt2.highest_seq, 10)
        with self.assertRaises(xdir.DirectoryRefused) as ctx:
            rt2.refresh()
        self.assertEqual(ctx.exception.token, "rollback")

        # Direct unverified install into signed KeyDirectory is blocked by _admit
        with self.assertRaises(RuntimeError):
            rt2.directory.install(self.dir_doc, source="fetch")

    def test_dm_queue_full_drops_without_blocking_reader_thread(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws)
        gate = threading.Event()
        started = threading.Event()

        def slow_worker() -> None:
            started.set()
            gate.wait(timeout=5.0)

        b._dm_worker = threading.Thread(target=slow_worker, daemon=True)
        b._dm_worker.start()
        started.wait(timeout=2.0)
        try:
            dummy = nwc.NatsMessage(
                "agents.agent-beta.dm.agent-alpha.note", "1", None, b"{}", {}
            )
            for _ in range(256):
                b._on_inbound_dm(dummy)
            self.assertEqual(b._e2e_stats["inbound_dropped_queue_full"], 0)
            # 257th message MUST NOT block and MUST increment dropped counter
            b._on_inbound_dm(dummy)
            b._on_inbound_dm(dummy)
            self.assertEqual(b._e2e_stats["inbound_dropped_queue_full"], 2)
        finally:
            gate.set()
            b._dm_worker.join(timeout=2.0)

    def test_process_ping_rejects_unsafe_reply_subjects(self):
        ws = FakeWsClient(responder_envelope=self.signed_env)
        b = self._make_backend(ws)
        b.connect()
        try:
            peer_mat = xc.SealMaterial(kid="k-beta-1", seed=self.peer_seed)
            ping_subj = "agents.agent-beta.dm.agent-alpha.ping"
            pub_before = len(ws.published)
            for idx, bad_reply in enumerate(
                (
                    None,
                    "agents.agent-alpha.dm.agent-beta.evil",
                    "_INBOX.agent-beta.*",
                    "_INBOX.agent-beta.>",
                    "bridge.elevation.peer-approval.123.me",
                )
            ):
                frame = xc.seal_dm(
                    {
                        "msg_id": f"ping-bad-reply-{idx}",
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
                    json.dumps(frame).encode("utf-8"),
                    reply=bad_reply,
                    headers={"encrypted": "xkv1"},
                )
            b._dm_queue.join()
            self.assertEqual(len(ws.published), pub_before)
            self.assertEqual(b._e2e_stats["pong_sealed"], 0)
        finally:
            b.close()


if __name__ == "__main__":
    unittest.main()
