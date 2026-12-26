#!/usr/bin/env python3
"""xkv1 DM wire helpers and strict 0600 seed loading."""

from __future__ import annotations

import os
import secrets
import stat
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import nkcodec
from xkv1_core import (
    _KID_PATTERN,
    PYNACL_AVAILABLE,
    E2EReject,
    KeyDirectory,
    PendingRequestCache,
    ReplayCache,
    _as_utc,
    _crypto_scalarmult_base,
    open_and_verify,
    seal,
)


@dataclass(frozen=True)
class SealMaterial:
    kid: str
    seed: bytes

    def __repr__(self) -> str:
        return f"SealMaterial(kid={self.kid!r}, seed=<redacted>)"


def load_seal_material(
    seed_file: str | None, kid: str | None
) -> tuple[SealMaterial | None, list[str]]:
    """Read SX... curve seed from a strict 0600 uid-owned regular file."""
    warnings: list[str] = []
    if seed_file is None and kid is None:
        return None, warnings
    if not isinstance(kid, str) or not _KID_PATTERN.fullmatch(kid):
        warnings.append("e2e kid missing or invalid; cannot seal")
        return None, warnings
    if not isinstance(seed_file, str) or not seed_file.strip():
        warnings.append("e2e seed_file missing; cannot seal")
        return None, warnings
    path = (
        Path(str(Path.home()) + seed_file[1:])
        if seed_file == "~" or seed_file.startswith("~/")
        else Path(seed_file)
    )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        warnings.append(
            f"e2e seed_file unreadable or symlink ({type(exc).__name__}); cannot seal"
        )
        return None, warnings
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            warnings.append("e2e seed_file is not a regular file; refusing")
            return None, warnings
        if st.st_mode & 0o077:
            warnings.append("e2e seed_file must be 0600; refusing to load")
            return None, warnings
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            warnings.append("e2e seed_file owned by another user; refusing")
            return None, warnings
        with os.fdopen(os.dup(fd), "rb") as fh:
            raw_text = fh.read(256)
    finally:
        os.close(fd)
    try:
        seed = nkcodec.decode_seed(raw_text.decode("ascii").strip())
    except Exception as exc:
        warnings.append(
            f"e2e seed_file is not a valid nkeys curve seed ({type(exc).__name__})"
        )
        return None, warnings
    return SealMaterial(kid=kid, seed=seed), warnings


def recipient_key(directory: KeyDirectory, peer: str, now: datetime) -> bytes | None:
    active = directory.active(peer, now)
    return active[-1][1] if active else None


def own_key_published(
    material: SealMaterial | None,
    directory: KeyDirectory | None,
    self_user: str,
    now: datetime,
) -> bool:
    if not PYNACL_AVAILABLE or material is None or directory is None:
        return False
    published = directory.key(self_user, material.kid, now)
    assert _crypto_scalarmult_base is not None
    return published is not None and published == _crypto_scalarmult_base(material.seed)


def seal_dm(
    payload: dict[str, Any],
    *,
    self_user: str,
    peer: str,
    subject: str,
    material: SealMaterial,
    directory: KeyDirectory,
    now: datetime,
    in_reply_to: str | None = None,
) -> dict[str, Any]:
    pub = recipient_key(directory, peer, now)
    if pub is None:
        raise ValueError("no_recipient_key")
    msg_id = payload.get("msg_id") or payload.get("id")
    plain: dict[str, Any] = {
        "msg_id": msg_id if isinstance(msg_id, str) and msg_id else str(uuid.uuid4()),
        "ts": payload.get("ts") or _as_utc(now).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from": self_user,
        "to": peer,
        "subject": subject,
        "body": payload,
    }
    if isinstance(in_reply_to, str) and in_reply_to:
        plain["in_reply_to"] = in_reply_to
    return {"enc": seal(plain, material.seed, material.kid, pub)}


def seal_pong(
    pong: Mapping[str, Any],
    *,
    self_user: str,
    peer: str,
    inbox: str,
    in_reply_to: str,
    material: SealMaterial,
    directory: KeyDirectory,
    now: datetime,
) -> dict[str, Any]:
    pub = recipient_key(directory, peer, now)
    if pub is None:
        raise ValueError("no_recipient_key")
    body: dict[str, Any] = {
        "kind": "pong",
        "type": pong.get("type", "pong"),
        "ts": pong.get("ts") or _as_utc(now).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if isinstance(pong.get("correlation_id"), str):
        body["correlation_id"] = pong["correlation_id"]
    plain = {
        "msg_id": f"pong-{secrets.token_hex(6)}",
        "ts": _as_utc(now).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from": self_user,
        "to": peer,
        "subject": inbox,
        "body": body,
        "in_reply_to": in_reply_to,
    }
    return {"enc": seal(plain, material.seed, material.kid, pub)}


def open_dm_frame(
    frame: Any,
    *,
    subject: str,
    sender: str,
    self_user: str,
    material: SealMaterial,
    directory: KeyDirectory,
    seen: ReplayCache,
    now: datetime,
    pending: PendingRequestCache | None = None,
) -> dict[str, Any]:
    """Require strict `{"enc": {...}}` frame (no cleartext sibling fields) and open."""
    if (
        not isinstance(frame, Mapping)
        or set(frame.keys()) != {"enc"}
        or not isinstance(frame.get("enc"), Mapping)
    ):
        raise E2EReject("bad_box")
    keys = {"directory": directory, "recipient_seeds": {material.kid: material.seed}}
    return open_and_verify(
        dict(frame["enc"]), subject, sender, self_user, keys, seen, now, pending
    )
