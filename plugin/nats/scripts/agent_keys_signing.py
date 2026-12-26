#!/usr/bin/env python3
"""Signed xkv1 key directory: envelope format, signing and verification.

The source of truth is ``schemas/agent-keys.json`` (owner-reviewed changes). CI
signs it and publishes the envelope to the JetStream KV bucket ``agent_keys``
key ``directory``; agents verify before installing, so neither the bucket,
the NATS server nor any transport has to be trusted.

Envelope (UTF-8 JSON, the value stored in KV)::

    {"v": 1, "alg": "ed25519", "signer": "<b64 32-byte public key>",
     "payload": "<b64 payload bytes>", "sig": "<b64 64-byte signature>"}

``sig = Ed25519(signer_seed, DOMAIN + payload_bytes)``. The signature covers
the EXACT payload bytes; verifiers check it before parsing them, so no
cross-language JSON canonicalisation is involved. Payload::

    {"v": 1, "seq": <int>, "issued_at": "YYYY-MM-DDTHH:MM:SSZ",
     "document": {"agents": {...}}}

A verifier installs ``document`` only when ALL hold (see ``verify``):

* ``signer`` is one of its pinned signer keys, and the signature verifies;
* ``v``/``alg`` are known, ``seq`` is an int >= the highest it has seen
  (persisted: a replayed older directory is refused);
* ``issued_at`` is not in the future (beyond a small skew). There is NO
  maximum age: CI signs on merge only (a scheduled re-sign would run every
  ``changes:`` job in this repo). Rollback is stopped by the persisted ``seq``;
  the residual risk (a never-before-seen agent served an OLD validly signed
  directory by whoever controls the bucket or responder) is accepted by design;
* ``document`` passes the agent-keys.v1 rules.

PyNaCl is required (pinned in ci/agent-keys-requirements.txt).
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

DOMAIN = b"agent-keys-signed.v1\x00"
MAX_FUTURE_SKEW_S = 300
MAX_ENVELOPE_BYTES = 256 * 1024
# Deterministic parser limits: Python's own limits depend on the interpreter
# (recursion depth, int_max_str_digits), so a verifier in another language
# could not give the same reason token. Both are far above anything a real
# envelope or directory needs (depth 5).
MAX_JSON_DEPTH = 64
MAX_INT_DIGITS = 4300
# seq must survive a JSON number in every language (IEEE double integers).
MAX_SEQ = 2**53 - 1

# Ed25519 public keys libsodium's crypto_sign_verify_detached refuses before any
# math: the small-order points (sign bit ignored) and non-canonical y >= p.
# PyNaCl applies these itself; they are spelled out for ports (tweetnacl does
# not) and for refusing such a key when it is PINNED (an all-zero placeholder
# key would let anyone forge).
_SMALL_ORDER = [
    bytes(32),
    bytes([1]) + bytes(31),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes([0xEC]) + bytes([0xFF]) * 30 + bytes([0x7F]),
    bytes([0xED]) + bytes([0xFF]) * 30 + bytes([0x7F]),
    bytes([0xEE]) + bytes([0xFF]) * 30 + bytes([0x7F]),
]

_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_KID = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
_PUB = re.compile(r"[A-Za-z0-9+/]{43}=")
# [0-9], not \d: Python's \d matches non-ASCII digits that a TS verifier would
# reject. Real calendar validity is checked separately.
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_ENTRY_KEYS = {"kid", "xkey_pub", "not_after", "not_before"}


class Rejected(Exception):
    """The envelope must not be installed. ``reason`` is a fixed token."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _date_ok(s: Any) -> bool:
    if not isinstance(s, str) or not _DATE.fullmatch(s):
        return False
    try:
        datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def _no_dupes(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constants(name: str) -> Any:
    raise ValueError(f"non-JSON constant {name}")


def _parse_int(digits: str) -> int:
    """Our cap only. Chunks of 500 digits stay under the smallest limit an
    interpreter allows (sys.set_int_max_str_digits refuses < 640), so neither
    PYTHONINTMAXSTRDIGITS nor its default can change the outcome."""
    neg = digits.startswith("-")
    body = digits[1:] if neg else digits
    if len(body) > MAX_INT_DIGITS:
        raise ValueError("integer too long")
    n = 0
    for i in range(0, len(body), 500):
        chunk = body[i : i + 500]
        n = n * 10 ** len(chunk) + int(chunk)
    return -n if neg else n


def _depth_ok(text: str) -> bool:
    """Container nesting <= MAX_JSON_DEPTH, counted outside strings. On invalid
    JSON the answer does not matter (it is malformed either way); on valid JSON
    it is the true nesting depth, so every port decides the same."""
    depth = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def strict_json(data: bytes) -> Any:
    """UTF-8 only (no BOM, no UTF-16/32), no duplicate keys, no NaN/Infinity,
    nesting <= MAX_JSON_DEPTH, integers <= MAX_INT_DIGITS digits.
    Raises Rejected("malformed") for anything else.
    The plugins' verifiers must apply the same rules (the vectors pin them)."""
    try:
        if data[:3] == b"\xef\xbb\xbf":
            raise ValueError("BOM")
        text = bytes(data).decode("utf-8")
        if not _depth_ok(text):
            raise ValueError("too deep")
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constants, parse_int=_parse_int)
    except (ValueError, UnicodeDecodeError, RecursionError, TypeError):
        raise Rejected("malformed") from None


def weak_signer_key(raw: bytes) -> bool:
    """True for a key libsodium refuses outright: small order or non-canonical."""
    if len(raw) != 32:
        return True
    masked = raw[:31] + bytes([raw[31] & 0x7F])
    if masked in _SMALL_ORDER:
        return True
    # y >= p (p = 2^255 - 19), sign bit ignored
    return raw[1:31] == b"\xff" * 30 and (raw[31] & 0x7F) == 0x7F and raw[0] >= 0xED


def signer_key_ok(b64: Any) -> bool:
    """A signer key that may be pinned: canonical base64 of 32 bytes, not weak."""
    try:
        return not weak_signer_key(_unb64(b64, 32, "bad"))
    except Rejected:
        return False


def _is_one(v: Any) -> bool:
    return type(v) is int and v == 1  # True == 1 in Python; refuse it


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(s: Any, n: int | None, reason: str) -> bytes:
    if not isinstance(s, str):
        raise Rejected(reason)
    try:
        out = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise Rejected(reason) from None
    if n is not None and len(out) != n:
        raise Rejected(reason)
    if _b64(out) != s:  # canonical padding only
        raise Rejected(reason)
    return out


def document_problems(doc: Any) -> list[str]:
    """agent-keys.v1 rules (schema + _validate.py cross-item checks)."""
    if not isinstance(doc, dict) or set(doc) != {"agents"} or not isinstance(doc["agents"], dict):
        return ["document must be exactly {agents: {...}}"]
    if not doc["agents"]:
        return ["document lists no agents (refusing to publish a revoke-everyone directory)"]
    problems: list[str] = []
    pubs: dict[bytes, str] = {}
    for agent, entries in doc["agents"].items():
        if not isinstance(agent, str) or not _AGENT.fullmatch(agent):
            problems.append(f"bad agent name {agent!r}")
            continue
        if not isinstance(entries, list) or len(entries) < 2:
            problems.append(f"{agent}: needs at least two keys")
            continue
        kids: set[str] = set()
        for e in entries:
            if not isinstance(e, dict) or not {"kid", "xkey_pub", "not_after"} <= set(e) or not set(e) <= _ENTRY_KEYS:
                problems.append(f"{agent}: malformed entry")
                continue
            kid, pub, na, nb = e["kid"], e["xkey_pub"], e["not_after"], e.get("not_before")
            if not isinstance(kid, str) or not _KID.fullmatch(kid) or kid in kids:
                problems.append(f"{agent}: bad or duplicate kid {kid!r}")
            kids.add(kid if isinstance(kid, str) else "")
            raw = None
            if isinstance(pub, str) and _PUB.fullmatch(pub):
                try:
                    raw = _unb64(pub, 32, "bad")  # also enforces the canonical spelling
                except Rejected:
                    raw = None
            if raw is None:
                problems.append(f"{agent}/{kid}: bad xkey_pub")
            elif raw in pubs:  # dedupe on the KEY BYTES, not the text
                problems.append(f"{agent}/{kid}: xkey_pub reused (also {pubs[raw]})")
            else:
                pubs[raw] = agent
            if not _date_ok(na):
                problems.append(f"{agent}/{kid}: bad not_after")
            elif nb is not None and (not _date_ok(nb) or nb > na):
                problems.append(f"{agent}/{kid}: bad not_before")
    return problems


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign(document: dict, seed: bytes, seq: int, issued_at: datetime) -> bytes:
    """Envelope bytes for ``document`` (validated first; raises ValueError)."""
    problems = document_problems(document)
    if problems:
        raise ValueError("refusing to sign an invalid directory: " + "; ".join(problems))
    if not isinstance(seq, int) or isinstance(seq, bool) or not 1 <= seq <= MAX_SEQ:
        raise ValueError(f"seq must be an int in 1..{MAX_SEQ}")
    if len(seed) != 32:
        raise ValueError("signer seed must be 32 bytes")
    payload = json.dumps(
        {"v": 1, "seq": seq, "issued_at": _iso(issued_at), "document": document},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    sk = SigningKey(seed)
    sig = sk.sign(DOMAIN + payload).signature
    env = {
        "v": 1,
        "alg": "ed25519",
        "signer": _b64(bytes(sk.verify_key)),
        "payload": _b64(payload),
        "sig": _b64(sig),
    }
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("ascii")


def signer_public(seed: bytes) -> str:
    return _b64(bytes(SigningKey(seed).verify_key))


def signed_seq(envelope: bytes, pinned_signers: Iterable[str]) -> int | None:
    """The seq of an envelope whose pinned-signer SIGNATURE verifies, ignoring
    every other check (time, document). The publisher honours it so an older
    pipeline re-run can never overwrite a newer signed value, even one the
    current code rejects for another reason."""
    try:
        env = strict_json(envelope)
        if not isinstance(env, dict) or not isinstance(env.get("signer"), str) or env["signer"] not in set(pinned_signers):
            return None
        pub = _unb64(env["signer"], 32, "x")
        payload = _unb64(env.get("payload"), None, "x")
        sig = _unb64(env.get("sig"), 64, "x")
        VerifyKey(pub).verify(DOMAIN + payload, sig)
        seq = strict_json(payload).get("seq")
    except Exception:
        return None
    return seq if type(seq) is int else None


def verify(
    envelope: bytes,
    pinned_signers: Iterable[str],
    now: datetime,
    min_seq: int = 0,
) -> dict:
    """Return the verified payload dict, or raise Rejected(reason)."""
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) > MAX_ENVELOPE_BYTES:
        raise Rejected("too_large")
    env = strict_json(envelope)
    if not isinstance(env, dict) or set(env) != {"v", "alg", "signer", "payload", "sig"}:
        raise Rejected("malformed")
    if not all(isinstance(env[k], str) for k in ("alg", "signer", "payload", "sig")):
        raise Rejected("malformed")  # a list/dict signer must not crash the set lookup
    if not _is_one(env["v"]) or env["alg"] != "ed25519":
        raise Rejected("unsupported")
    pinned = set(pinned_signers)
    if not pinned:
        raise Rejected("no_pinned_signer")
    if env["signer"] not in pinned:
        raise Rejected("unknown_signer")
    pub = _unb64(env["signer"], 32, "malformed")
    payload = _unb64(env["payload"], None, "malformed")
    sig = _unb64(env["sig"], 64, "bad_signature")
    try:
        VerifyKey(pub).verify(DOMAIN + payload, sig)
    except (BadSignatureError, ValueError):
        raise Rejected("bad_signature") from None
    # Only signed bytes are parsed from here on.
    p = strict_json(payload)
    if not isinstance(p, dict) or set(p) != {"v", "seq", "issued_at", "document"} or not _is_one(p["v"]):
        raise Rejected("malformed")
    seq = p["seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or not 1 <= seq <= MAX_SEQ:
        raise Rejected("malformed")
    if seq < min_seq:
        raise Rejected("rollback")
    ts = p["issued_at"]
    if not isinstance(ts, str) or not _TS.fullmatch(ts):
        raise Rejected("malformed")
    try:
        issued = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise Rejected("malformed") from None
    if issued > now + timedelta(seconds=MAX_FUTURE_SKEW_S):
        raise Rejected("future")
    if document_problems(p["document"]):
        raise Rejected("bad_document")
    return p


def keygen(out_path: str) -> str:
    """Owner step: write a NEW signer seed (base64) to a fresh 0600 file and
    return the public key. The seed never reaches stdout; the owner stores it
    in their secret manager from the file and then deletes the file."""
    import os

    seed = os.urandom(32)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, _b64(seed).encode("ascii"))  # no newline keeps secret import clean
    finally:
        os.close(fd)
    return signer_public(seed)


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 3 and sys.argv[1] == "keygen":
        print(keygen(sys.argv[2]))
    else:
        raise SystemExit("usage: agent_keys_signing.py keygen <new-seed-file>  (prints the public key)")
