#!/usr/bin/env python3
"""Signed xkv1 key directory client runtime.

Implements the signed key directory client contract over NatsWsClient:
1. Dedicated single-message subscription on `_INBOX.<agent>.keysdir.<32-hex>`.
2. Publish empty payload to `keys.directory.get` with `reply=<inbox>`.
3. Verify the untrusted bytes using vendored `agent_keys_signing.verify` against
   pinned Ed25519 signers and monotonic `min_seq`.
4. Persist monotonic `seq` floor (`agent-keys.last-good.json.seq-floor`, 0600)
   and last-good signed envelope (`agent-keys.last-good.json`, 0600, re-verified
   on every load, 7-day fail-closed max age).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import xkv1_core as xc

try:
    import agent_keys_signing as aks
except ImportError:  # pragma: no cover - PyNaCl absent
    aks = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# Pinned Ed25519 directory signers must be configured via NATS_E2E_DIRECTORY_SIGNERS.
DEFAULT_PINNED_SIGNERS: tuple[str, ...] = ()
RESPONDER_SUBJECT = "keys.directory.get"
RESPONDER_TIMEOUT_S = 5.0
DEFAULT_REFRESH_S = 3600
MAX_FUTURE_SKEW_S = 300
MAX_CACHE_AGE_S = 7 * 86400
CACHE_VERSION_SIGNED = 2


class DirectoryRefused(Exception):
    """No source produced a verifiable directory. `token` is a safe fixed code."""

    def __init__(self, token: str):
        super().__init__(token)
        self.token = token


@dataclass(frozen=True)
class SignedDirectoryConfig:
    signers: tuple[str, ...]
    min_seq: int = 0
    refresh_s: int = DEFAULT_REFRESH_S
    cache_file: Path | None = None


def parse_pinned_signers(raw_env: str | None) -> tuple[tuple[str, ...], list[str]]:
    """Validate pinned Ed25519 signer keys via libsodium `signer_key_ok`."""
    warnings: list[str] = []
    if aks is None:
        warnings.append("pynacl unavailable; cannot verify signed directory")
        return (), warnings
    if raw_env is None or not raw_env.strip():
        candidates = list(DEFAULT_PINNED_SIGNERS)
    else:
        candidates = [s.strip() for s in raw_env.split(",") if s.strip()]
    valid: list[str] = []
    for item in candidates:
        if aks.signer_key_ok(item):
            if item not in valid:
                valid.append(item)
        else:
            warnings.append("ignoring unusable pinned directory signer key")
    if not valid:
        warnings.append("no usable pinned directory signer; directory fails closed")
    return tuple(valid), warnings


def fetch_signed_envelope(
    ws_client: Any,
    nats_name: str,
    *,
    timeout: float = RESPONDER_TIMEOUT_S,
) -> bytes:
    """Fetch signed agent-keys envelope via dedicated _INBOX.<name>.keysdir.<tok>."""
    if aks is None:
        raise DirectoryRefused("pynacl_unavailable")
    reader = getattr(ws_client, "_reader", None)
    if reader is not None and threading.current_thread() is reader:
        raise DirectoryRefused("called_on_reader_thread")
    reply = f"_INBOX.{nats_name}.keysdir.{secrets.token_hex(16)}"
    ev = threading.Event()
    holder: list[Any] = []

    def _on_msg(msg: Any) -> None:
        holder.append(msg)
        ev.set()

    sid = ws_client.subscribe(reply, _on_msg, max_msgs=1)
    try:
        ws_client.publish(RESPONDER_SUBJECT, b"", reply=reply)
        if not ev.wait(timeout=timeout):
            raise TimeoutError("keys_directory_timeout")
    finally:
        try:
            ws_client.unsubscribe(sid)
        except Exception:
            pass
    msg = holder[0]
    headers = getattr(msg, "headers", None) or {}
    if headers.get("Status") == "503":
        raise DirectoryRefused("no_responder")
    data = bytes(getattr(msg, "data", b""))
    if len(data) > aks.MAX_ENVELOPE_BYTES:
        raise DirectoryRefused("too_large")
    return data


def directory_digest(snapshot: Mapping[str, Mapping[str, tuple]]) -> str:
    """16-hex sha256 matching claude-channels-plugin-nats and hermes byte-for-byte."""
    canon = [
        [agent, [[kid, *snapshot[agent][kid]] for kid in sorted(snapshot[agent])]]
        for agent in sorted(snapshot)
    ]
    raw = json.dumps(canon, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()[:16]


def _read_private(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("not a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError("owned by another user")
        if st.st_mode & 0o022:
            raise PermissionError("group/world writable")
        with os.fdopen(os.dup(fd), "rb") as fh:
            return fh.read().decode("utf-8")
    finally:
        os.close(fd)


def _write_private(path: Path, record: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".agent-keys.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class SignedDirectoryRuntime:
    """Verified signed key directory runtime with monotonic seq floor & 7d cap."""

    def __init__(
        self,
        cfg: SignedDirectoryConfig,
        *,
        envelope_fetcher: Callable[[], bytes] | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.cfg = cfg
        self.envelope_fetcher = envelope_fetcher
        self._clock = clock
        self.highest_seq = 0
        self._floor_persisted = True
        self.installed_seq: int | None = None
        self.issued_at: str | None = None
        self._envelope: bytes | None = None
        self._pending: tuple[Any, bytes, int, str] | None = None
        self._fetched_at: float | None = None
        self.last_error: str | None = None
        self.stats: dict[str, int] = {
            "dir_refresh_ok": 0,
            "dir_refresh_failed": 0,
            "dir_verify_rejected": 0,
            "dir_cache_loaded": 0,
            "dir_cache_invalid": 0,
            "dir_key_changed": 0,
        }
        self.directory = xc.KeyDirectory(
            refresh_s=cfg.refresh_s,
            fetcher=self._signed_fetch,
            monotonic=monotonic,
        )
        self.directory.admit = self._admit
        self.directory.on_install = self._on_install
        self._load_floor()

    def min_seq(self) -> int:
        return max(self.highest_seq, self.cfg.min_seq)

    def floor_file(self) -> Path | None:
        if self.cfg.cache_file is None:
            return None
        return self.cfg.cache_file.with_name(self.cfg.cache_file.name + ".seq-floor")

    def _now_dt(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), tz=timezone.utc)

    def _load_floor(self) -> None:
        path = self.floor_file()
        if path is None or not os.path.lexists(path):
            return
        try:
            record = json.loads(_read_private(path))
            seq = (
                record.get("seq")
                if isinstance(record, dict) and record.get("v") == 1
                else None
            )
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                raise ValueError("bad floor")
        except Exception:
            return
        self.highest_seq = max(self.highest_seq, seq)
        self._floor_persisted = True

    def _raise_floor(self, seq: int) -> None:
        if seq < self.highest_seq or (
            seq == self.highest_seq and self._floor_persisted
        ):
            return
        self.highest_seq = seq
        path = self.floor_file()
        if path is None:
            return
        try:
            _write_private(path, {"v": 1, "seq": seq})
            self._floor_persisted = True
        except Exception:
            self._floor_persisted = False

    def _admit(self, document: Any, source: str) -> None:
        if source != "cache" and (
            self._pending is None or self._pending[0] is not document
        ):
            raise RuntimeError("signed install without verified envelope")

    def _signed_fetch(self) -> dict:
        if aks is None:
            raise DirectoryRefused("pynacl_unavailable")
        if not self.cfg.signers:
            raise DirectoryRefused("no_pinned_signer")
        if self.envelope_fetcher is None:
            raise DirectoryRefused("no_fetcher")
        blob = self.envelope_fetcher()
        if not blob:
            raise DirectoryRefused("not_published")
        try:
            payload = aks.verify(
                blob, self.cfg.signers, self._now_dt(), min_seq=self.min_seq()
            )
        except aks.Rejected as exc:
            self.stats["dir_verify_rejected"] += 1
            raise DirectoryRefused(exc.reason) from exc
        doc = payload["document"]
        self._pending = (doc, bytes(blob), payload["seq"], payload["issued_at"])
        return doc

    def _on_install(self, changes: list[str], source: str) -> None:
        for line in changes:
            self.stats["dir_key_changed"] += 1
            logger.warning("xkv1 directory key change: %s", line)
        if source == "fetch":
            pending, self._pending = self._pending, None
            assert pending is not None
            _doc, self._envelope, seq, self.issued_at = pending
            self.installed_seq = seq
            self._raise_floor(seq)
            self._fetched_at = self._clock()
            self._write_cache()

    def load_cache(self) -> bool:
        path = self.cfg.cache_file
        if aks is None or not self.cfg.signers or path is None:
            return False
        if not os.path.lexists(path):
            return False
        try:
            record = json.loads(_read_private(path))
            if (
                not isinstance(record, dict)
                or record.get("v") != CACHE_VERSION_SIGNED
                or not isinstance(record.get("envelope"), str)
            ):
                raise ValueError("bad cache shape")
            payload = aks.verify(
                record["envelope"].encode("utf-8"),
                self.cfg.signers,
                self._now_dt(),
                min_seq=0,
            )
            self._raise_floor(payload["seq"])
            if payload["seq"] < self.min_seq():
                raise ValueError("cached directory older than seq floor")
            fetched_at = record.get("fetched_at")
            if (
                isinstance(fetched_at, bool)
                or not isinstance(fetched_at, (int, float))
                or fetched_at > self._clock() + MAX_FUTURE_SKEW_S
                or self._clock() - fetched_at > MAX_CACHE_AGE_S
            ):
                raise ValueError("cache expired or invalid timestamp")
            self.directory.install(payload["document"], source="cache")
            self.installed_seq = payload["seq"]
            self.issued_at = payload["issued_at"]
            self._fetched_at = float(fetched_at)
            self.stats["dir_cache_loaded"] += 1
            return True
        except Exception:
            self.stats["dir_cache_invalid"] += 1
            return False

    def _write_cache(self) -> None:
        path = self.cfg.cache_file
        if path is None or self._envelope is None:
            return
        record = {
            "v": CACHE_VERSION_SIGNED,
            "fetched_at": self._fetched_at,
            "envelope": self._envelope.decode("utf-8"),
        }
        try:
            _write_private(path, record)
        except Exception:
            pass

    def refresh(self) -> None:
        try:
            self.directory.refresh()
        except Exception as exc:
            self.stats["dir_refresh_failed"] += 1
            self.last_error = (
                exc.token if isinstance(exc, DirectoryRefused) else type(exc).__name__
            )
            raise
        self.stats["dir_refresh_ok"] += 1
        self.last_error = None

    def age_s(self) -> int | None:
        if self._fetched_at is None:
            return None
        return max(0, int(self._clock() - self._fetched_at))

    def usable(self) -> bool:
        return (
            self._fetched_at is not None
            and self._clock() - self._fetched_at <= MAX_CACHE_AGE_S
        )

    def status(self) -> dict[str, Any]:
        snap = self.directory.snapshot()
        return {
            "signed": True,
            "usable": self.usable(),
            "digest": directory_digest(snap) if self._fetched_at is not None else None,
            "age_s": self.age_s(),
            "agents": len(snap),
            "seq": self.installed_seq,
            "seq_floor": self.highest_seq or None,
            "issued_at": self.issued_at,
            "last_error": self.last_error,
        }
