#!/usr/bin/env python3
"""Compatible xkv1 E2E DM encryption primitives.

Matches companion NATS messaging plugin wire format byte for byte:
- Wire bytes: b"xkv1" || nonce24 || crypto_box(canonical_json, nonce24, peer_pub, my_seed)
- Envelope: {"enc": {"alg": "xkv1", "from": <sender>, "kid": <sender_kid>, "ct": <b64>}}
- Header: {"encrypted": "xkv1"} (telemetry only; enforcement keys strictly on
  cryptographic open + binding verification, never on header claims).

When PyNaCl is unavailable, PYNACL_AVAILABLE is False and all crypto functions
fail closed without downgrading to plaintext.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

try:
    from nacl.bindings import (
        crypto_box as _crypto_box,
        crypto_box_open as _crypto_box_open,
        crypto_scalarmult_base as _crypto_scalarmult_base,
    )
    from nacl.exceptions import CryptoError as _CryptoError

    PYNACL_AVAILABLE = True
except ImportError:  # pragma: no cover - tested in stdlib-only mode
    _crypto_box = None
    _crypto_box_open = None
    _crypto_scalarmult_base = None
    _CryptoError = Exception
    PYNACL_AVAILABLE = False

ALG = "xkv1"
ENCRYPTED_HEADER = "encrypted"
ENCRYPTED_XKV1 = "xkv1"
NONCE_SIZE = 24
KEY_SIZE = 32
TAG_SIZE = 16
TS_WINDOW_S = 300
REPLAY_TTL_S = 600
REPLAY_MAX_ENTRIES = 10_000
REPLAY_MAX_PER_SENDER = 500
PENDING_REQUEST_TTL_S = TS_WINDOW_S
PENDING_MAX_ENTRIES = 10_000
PENDING_MAX_PER_PEER = 500
REFETCH_MIN_INTERVAL_S = 60
REFRESH_FAILURE_BACKOFF_S = 60
MAX_UNKNOWN_KIDS = 1024
DEFAULT_MAX_PAYLOAD = 4 * 1024 * 1024

REJECTION_REASONS = frozenset(
    {
        "bad_box",
        "wrong_subject",
        "wrong_party",
        "ts_window",
        "replay",
        "unknown_kid",
        "cache_full",
        "malformed",
        "unknown_request",
    }
)
SEAL_REQUIRED_FIELDS = ("msg_id", "ts", "from", "to", "subject", "body")

_KID_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
_AGENT_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

logger = logging.getLogger(__name__)


class E2EReject(Exception):
    """An inbound DM was rejected for one stable, non-secret reason."""

    def __init__(self, reason: str):
        if reason not in REJECTION_REASONS:
            raise ValueError(f"invalid E2E rejection reason: {reason}")
        self.reason = reason
        super().__init__(reason)


class E2ETooLarge(ValueError):
    """Canonical plaintext exceeds the local payload limit."""


class ReplayCacheFull(Exception):
    """Replay cache holds only live entries and cannot admit a new one."""


class ReplayCache:
    """Bounded in-memory (sender, msg_id) replay window (reject-when-full)."""

    def __init__(
        self,
        *,
        ttl_s: int = REPLAY_TTL_S,
        max_entries: int = REPLAY_MAX_ENTRIES,
        max_per_sender: int = REPLAY_MAX_PER_SENDER,
    ):
        self.ttl_s = ttl_s
        self.max_entries = max_entries
        self.max_per_sender = max_per_sender
        self._entries: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        self._per_sender: dict[str, int] = {}

    def _evict_expired(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.ttl_s)
        expired = [k for k, ts in self._entries.items() if ts <= cutoff]
        for k in expired:
            del self._entries[k]
            sender = k[0]
            remaining = self._per_sender.get(sender, 1) - 1
            if remaining <= 0:
                self._per_sender.pop(sender, None)
            else:
                self._per_sender[sender] = remaining

    def seen_or_add(self, sender: str, msg_id: str, now: datetime) -> bool:
        now = _as_utc(now)
        self._evict_expired(now)
        key = (sender, msg_id)
        if key in self._entries:
            return True
        if len(self._entries) >= self.max_entries:
            raise ReplayCacheFull("replay cache full")
        if self._per_sender.get(sender, 0) >= self.max_per_sender:
            raise ReplayCacheFull("replay cache per-sender limit reached")
        self._entries[key] = now
        self._per_sender[sender] = self._per_sender.get(sender, 0) + 1
        return False


class PendingRequestCache:
    """Bounded outstanding FORM P request table: (peer, request_id) -> inbox."""

    def __init__(
        self,
        *,
        ttl_s: int = PENDING_REQUEST_TTL_S,
        max_entries: int = PENDING_MAX_ENTRIES,
        max_per_peer: int = PENDING_MAX_PER_PEER,
    ):
        self.ttl_s = ttl_s
        self.max_entries = max_entries
        self.max_per_peer = max_per_peer
        self._entries: OrderedDict[tuple[str, str], tuple[str, datetime]] = (
            OrderedDict()
        )
        self._per_peer: dict[str, int] = {}

    def _evict_expired(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.ttl_s)
        expired = [k for k, (_, ts) in self._entries.items() if ts <= cutoff]
        for k in expired:
            self._remove(k)

    def _remove(self, key: tuple[str, str]) -> None:
        if key not in self._entries:
            return
        del self._entries[key]
        peer = key[0]
        remaining = self._per_peer.get(peer, 1) - 1
        if remaining <= 0:
            self._per_peer.pop(peer, None)
        else:
            self._per_peer[peer] = remaining

    def record(self, peer: str, request_id: str, inbox: str, now: datetime) -> bool:
        now = _as_utc(now)
        self._evict_expired(now)
        key = (peer, request_id)
        if key in self._entries:
            return False
        if len(self._entries) >= self.max_entries:
            return False
        if self._per_peer.get(peer, 0) >= self.max_per_peer:
            return False
        self._entries[key] = (inbox, now)
        self._per_peer[peer] = self._per_peer.get(peer, 0) + 1
        return True

    def match(self, peer: str, request_id: str, now: datetime) -> str | None:
        now = _as_utc(now)
        self._evict_expired(now)
        entry = self._entries.get((peer, request_id))
        return entry[0] if entry is not None else None

    def consume(self, peer: str, request_id: str) -> None:
        self._remove((peer, request_id))


def key_changes(
    before: Mapping[str, Mapping[str, tuple]], after: Mapping[str, Mapping[str, tuple]]
) -> list[str]:
    changes: list[str] = []
    for agent in sorted(set(before) | set(after)):
        b_kids = before.get(agent, {})
        a_kids = after.get(agent, {})
        for kid in sorted(set(b_kids) - set(a_kids)):
            changes.append(f"{agent}:{kid} removed")
        for kid in sorted(set(b_kids) & set(a_kids)):
            if b_kids[kid][0] != a_kids[kid][0]:
                changes.append(f"{agent}:{kid} public key changed")
    return changes


class KeyDirectory:
    """Validated in-memory public X25519 key directory (never stores seeds)."""

    def __init__(
        self,
        *,
        refresh_s: int = 3600,
        refetch_min_interval_s: int = REFETCH_MIN_INTERVAL_S,
        failure_backoff_s: int = REFRESH_FAILURE_BACKOFF_S,
        max_unknown_kids: int = MAX_UNKNOWN_KIDS,
        fetcher: Callable[[], dict] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.refresh_s = refresh_s
        self.refetch_min_interval_s = refetch_min_interval_s
        self.failure_backoff_s = failure_backoff_s
        self.max_unknown_kids = max_unknown_kids
        self._fetcher = fetcher
        self._monotonic = monotonic
        self._agents: dict[str, list[dict]] = {}
        self.document: Any = None
        self.admit: Callable[[Any, str], None] | None = None
        self.on_install: Callable[[list[str], str], None] | None = None
        self._last_refresh: float | None = None
        self._last_refresh_failure: float | None = None
        self._last_forced_refetch: float | None = None
        self._unknown_kids: OrderedDict[tuple[str, str], None] = OrderedDict()

    def refresh(self) -> None:
        if self._fetcher is None:
            raise RuntimeError("no directory fetcher configured")
        try:
            doc = self._fetcher()
            self.install(doc, source="fetch")
        except Exception:
            self._last_refresh_failure = self._monotonic()
            raise
        self._last_refresh_failure = None

    def install(self, document: Any, source: str = "fetch") -> None:
        if self.admit is not None:
            self.admit(document, source)
        agents = document.get("agents") if isinstance(document, dict) else None
        if not isinstance(agents, dict):
            raise ValueError("agent-keys directory has no agents object")
        validated: dict[str, list[dict]] = {}
        for agent, entries in agents.items():
            if (
                not isinstance(agent, str)
                or not _AGENT_PATTERN.fullmatch(agent)
                or not isinstance(entries, list)
            ):
                continue
            keep: list[dict] = []
            seen_kids: set[str] = set()
            for entry in entries:
                if self._entry_problem(entry) is not None:
                    continue
                if entry["kid"] in seen_kids:
                    continue
                seen_kids.add(entry["kid"])
                keep.append(dict(entry))
            validated[agent] = keep
        before = self.snapshot()
        self._agents = validated
        self.document = document
        self._last_refresh = self._monotonic()
        self._unknown_kids.clear()
        if self.on_install is not None:
            changes = key_changes(before, self.snapshot()) if before else []
            self.on_install(changes, source)

    def snapshot(self) -> dict[str, dict[str, tuple]]:
        return {
            agent: {
                entry["kid"]: (
                    entry["xkey_pub"],
                    entry.get("not_before"),
                    entry.get("not_after"),
                )
                for entry in entries
            }
            for agent, entries in self._agents.items()
        }

    def summary(self) -> dict[str, list[dict]]:
        """Metadata-only view (deliberately excludes xkey_pub bytes)."""
        return {
            agent: [
                {
                    "kid": entry.get("kid"),
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                }
                for entry in entries
            ]
            for agent, entries in self._agents.items()
        }

    def refresh_if_stale(self) -> None:
        if self._fetcher is None:
            return
        now = self._monotonic()
        if self._last_refresh is not None and now - self._last_refresh < self.refresh_s:
            return
        if (
            self._last_refresh_failure is not None
            and now - self._last_refresh_failure < self.failure_backoff_s
        ):
            return
        self.refresh()

    def forced_refetch(self) -> bool:
        if self._fetcher is None:
            return False
        now = self._monotonic()
        if (
            self._last_forced_refetch is not None
            and now - self._last_forced_refetch < self.refetch_min_interval_s
        ):
            return False
        self._last_forced_refetch = now
        self.refresh()
        return True

    def is_known_unknown(self, agent: str, kid: str) -> bool:
        key = (agent, kid)
        if key not in self._unknown_kids:
            return False
        self._unknown_kids.move_to_end(key)
        return True

    def note_unknown_kid(self, agent: str, kid: str) -> None:
        key = (agent, kid)
        self._unknown_kids[key] = None
        self._unknown_kids.move_to_end(key)
        while len(self._unknown_kids) > self.max_unknown_kids:
            self._unknown_kids.popitem(last=False)

    def key(self, agent: str, kid: str, now: datetime) -> bytes | None:
        current_date = _as_utc(now).date().isoformat()
        for entry in self._agents.get(agent, []):
            if entry.get("kid") == kid and self._date_valid(entry, current_date):
                return self._decode_public_key(entry)
        return None

    def active(self, agent: str, now: datetime) -> list[tuple[str, bytes]]:
        current_date = _as_utc(now).date().isoformat()
        return [
            (entry["kid"], self._decode_public_key(entry))
            for entry in self._agents.get(agent, [])
            if self._date_valid(entry, current_date)
        ]

    @staticmethod
    def _date_valid(entry: Mapping[str, Any], current_date: str) -> bool:
        not_before = entry.get("not_before")
        not_after = entry.get("not_after")
        return not (not_before and current_date < not_before) and not (
            not_after and current_date > not_after
        )

    @staticmethod
    def _entry_problem(entry: Any) -> str | None:
        if not isinstance(entry, dict):
            return "not_object"
        kid = entry.get("kid")
        if not isinstance(kid, str) or not _KID_PATTERN.fullmatch(kid):
            return "bad_kid"
        public_key = entry.get("xkey_pub")
        if not isinstance(public_key, str):
            return "bad_pub"
        for name in ("not_before", "not_after"):
            bound = entry.get(name)
            if bound is not None and (
                not isinstance(bound, str) or not _DATE_PATTERN.fullmatch(bound)
            ):
                return f"bad_{name}"
        try:
            raw = base64.b64decode(public_key, validate=True)
        except (binascii.Error, ValueError):
            return "bad_b64"
        if len(raw) != KEY_SIZE:
            return "bad_key_len"
        return None

    @staticmethod
    def _decode_public_key(entry: Mapping[str, Any]) -> bytes:
        raw = base64.b64decode(entry["xkey_pub"], validate=True)
        if len(raw) != KEY_SIZE:
            raise ValueError("xkey_pub must be 32 bytes")
        return raw


def _require_pynacl() -> None:
    if not PYNACL_AVAILABLE:
        raise RuntimeError("pynacl_unavailable")


def seal(
    plain: dict,
    sender_seed: bytes,
    sender_kid: str,
    recipient_pub: bytes,
    *,
    _test_nonce: bytes | None = None,
    max_payload: int = DEFAULT_MAX_PAYLOAD,
) -> dict:
    _require_pynacl()
    _validate_sealable(plain)
    canonical = json.dumps(plain, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(canonical) > max_payload:
        raise E2ETooLarge(f"canonical plaintext exceeds {max_payload} bytes")
    nonce = os.urandom(NONCE_SIZE) if _test_nonce is None else _test_nonce
    if len(nonce) != NONCE_SIZE:
        raise ValueError("xkv1 nonce must be 24 bytes")
    assert _crypto_box is not None
    boxed = _crypto_box(canonical, nonce, recipient_pub, sender_seed)
    wire = ALG.encode("ascii") + nonce + boxed
    return {
        "alg": ALG,
        "from": plain["from"],
        "kid": sender_kid,
        "ct": base64.b64encode(wire).decode("ascii"),
    }


def _validate_sealable(plain: Any) -> None:
    if not isinstance(plain, dict):
        raise ValueError("xkv1 plaintext must be a JSON object")
    for field in SEAL_REQUIRED_FIELDS:
        if field not in plain:
            raise ValueError(f"xkv1 plaintext missing required field {field!r}")
    for field in ("msg_id", "ts", "from", "to", "subject"):
        value = plain[field]
        if not isinstance(value, str) or not value:
            raise ValueError(f"xkv1 plaintext field {field!r} must be non-empty string")
    try:
        _as_utc(datetime.fromisoformat(plain["ts"].replace("Z", "+00:00")))
    except ValueError as exc:
        raise ValueError(f"xkv1 plaintext ts invalid: {exc}") from exc
    if is_inbox_subject(plain["subject"]):
        if not _is_pong_body(plain["body"]):
            raise ValueError("xkv1 respond inbox plaintext must be pong")
        in_reply_to = plain.get("in_reply_to")
        if not isinstance(in_reply_to, str) or not in_reply_to:
            raise ValueError("xkv1 respond inbox plaintext requires in_reply_to")
    elif not _subject_binds_parties(plain["subject"], plain["from"], plain["to"]):
        raise ValueError("xkv1 subject does not bind sender-first from/to")
    if _self_correlated(plain["msg_id"], plain.get("in_reply_to")):
        raise ValueError("xkv1 in_reply_to must not equal msg_id")


def open_and_verify(
    enc: dict,
    actual_subject: str,
    sender: str,
    recipient: str,
    keys: Mapping[str, Any],
    seen: ReplayCache,
    now: datetime,
    pending: PendingRequestCache | None = None,
) -> dict:
    """Open an xkv1 box and enforce subject, party, ts, replay, and FORM P bindings."""
    if not PYNACL_AVAILABLE:
        raise E2EReject("bad_box")
    now = _as_utc(now)
    wire = _decode_wire(enc)
    directory: KeyDirectory = keys["directory"]
    try:
        directory.refresh_if_stale()
    except Exception as exc:
        logger.warning(
            "xkv1: periodic directory refresh failed (%s)", type(exc).__name__
        )
    kid = enc.get("kid")
    if not isinstance(kid, str) or not kid:
        raise E2EReject("bad_box")
    sender_pub = directory.key(sender, kid, now)
    if sender_pub is None and not directory.is_known_unknown(sender, kid):
        try:
            refetched = directory.forced_refetch()
        except Exception as exc:
            logger.warning("xkv1: unknown-kid refetch failed (%s)", type(exc).__name__)
            refetched = False
        if refetched:
            sender_pub = directory.key(sender, kid, now)
            if sender_pub is None:
                directory.note_unknown_kid(sender, kid)
    if sender_pub is None:
        raise E2EReject("unknown_kid")

    inbox_form = is_inbox_subject(actual_subject)
    canonical = _open_with_recipient_keys(
        wire=wire,
        sender_pub=sender_pub,
        recipient=recipient,
        directory=directory,
        recipient_seeds=keys["recipient_seeds"],
        now=now,
    )
    if canonical is None:
        if not inbox_form and not _subject_binds_parties(
            actual_subject, sender, recipient
        ):
            raise E2EReject("wrong_party")
        raise E2EReject("bad_box")

    try:
        plain = json.loads(canonical.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise E2EReject("bad_box") from exc
    if not isinstance(plain, dict):
        raise E2EReject("bad_box")

    if (
        plain.get("from") != sender
        or plain.get("to") != recipient
        or enc.get("from") != sender
    ):
        raise E2EReject("wrong_party")
    if plain.get("subject") != actual_subject:
        raise E2EReject("wrong_subject")
    if not inbox_form and not _subject_binds_parties(actual_subject, sender, recipient):
        raise E2EReject("wrong_subject")

    try:
        timestamp = _as_utc(
            datetime.fromisoformat(str(plain["ts"]).replace("Z", "+00:00"))
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise E2EReject("ts_window") from exc
    if abs((now - timestamp).total_seconds()) >= TS_WINDOW_S:
        raise E2EReject("ts_window")

    msg_id = plain.get("msg_id")
    if not isinstance(msg_id, str) or not msg_id:
        raise E2EReject("bad_box")
    if _self_correlated(msg_id, plain.get("in_reply_to")):
        raise E2EReject("malformed")
    try:
        duplicate = seen.seen_or_add(sender, msg_id, now)
    except ReplayCacheFull as exc:
        raise E2EReject("cache_full") from exc
    if duplicate:
        raise E2EReject("replay")

    if inbox_form:
        if not _is_pong_body(plain.get("body")):
            raise E2EReject("malformed")
        request_id = plain.get("in_reply_to")
        if not isinstance(request_id, str) or not request_id or pending is None:
            raise E2EReject("unknown_request")
        recorded = pending.match(sender, request_id, now)
        if recorded is None or recorded != actual_subject:
            raise E2EReject("unknown_request")
        pending.consume(sender, request_id)
    return plain


def _decode_wire(enc: Mapping[str, Any]) -> bytes:
    if not isinstance(enc, Mapping):
        raise E2EReject("bad_box")
    try:
        if enc.get("alg") != ALG:
            raise ValueError("wrong algorithm")
        wire = base64.b64decode(enc["ct"], validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise E2EReject("bad_box") from exc
    if len(wire) < len(ALG) + NONCE_SIZE + TAG_SIZE or wire[:4] != ALG.encode("ascii"):
        raise E2EReject("bad_box")
    return wire


def _open_with_recipient_keys(
    *,
    wire: bytes,
    sender_pub: bytes,
    recipient: str,
    directory: KeyDirectory,
    recipient_seeds: Mapping[str, bytes],
    now: datetime,
) -> bytes | None:
    nonce = wire[4:28]
    boxed = wire[28:]
    assert _crypto_box_open is not None
    for kid, _pub in directory.active(recipient, now):
        seed = recipient_seeds.get(kid)
        if seed is None:
            continue
        try:
            return _crypto_box_open(boxed, nonce, sender_pub, seed)
        except (_CryptoError, ValueError):
            continue
    return None


def _subject_binds_parties(subject: str, sender: str, recipient: str) -> bool:
    if not isinstance(subject, str):
        return False
    parts = subject.split(".")
    return (
        len(parts) >= 5
        and parts[:4] == ["agents", sender, "dm", recipient]
        and all(parts[4:])
    )


def is_inbox_subject(subject: str) -> bool:
    if not isinstance(subject, str) or not subject.startswith("_INBOX."):
        return False
    parts = subject.split(".")
    return len(parts) >= 3 and all(parts)


def _is_pong_body(body: Any) -> bool:
    return isinstance(body, Mapping) and body.get("kind") == "pong"


def _self_correlated(msg_id: Any, in_reply_to: Any) -> bool:
    return isinstance(in_reply_to, str) and bool(in_reply_to) and in_reply_to == msg_id


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("xkv1 timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


# Re-export wire helpers so callers importing xkv1_core keep one entry point.
from xkv1_wire import (  # noqa: E402, F401
    SealMaterial,
    load_seal_material,
    open_dm_frame,
    own_key_published,
    recipient_key,
    seal_dm,
    seal_pong,
)
