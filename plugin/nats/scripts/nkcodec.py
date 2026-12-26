#!/usr/bin/env python3
"""Pure-stdlib nkeys (X25519 curve subset) codec for xkv1.

Byte-compatible with Go nkeys v0.4.16 and companion NATS plugins:
- public key  'X...'  (56 chars): base32-nopad( [23<<3] || pub32 || crc16_le )
- seed        'SX...' (58 chars): base32-nopad( [18<<3 | curve>>5]
                                                || [(curve & 31) << 3]
                                                || seed32 || crc16_le )
- crc16 = CRC-16/CCITT-FALSE (poly 0x1021, init 0)
- base32 = RFC 4648 standard alphabet, NO padding
"""

from __future__ import annotations

import base64

PREFIX_CURVE = 23 << 3  # 'X'
PREFIX_SEED = 18 << 3  # 'S'


def _make_tab() -> list[int]:
    tab = []
    for i in range(256):
        crc = i << 8
        for _ in range(8):
            crc = (
                ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
            )
        tab.append(crc)
    return tab


_TAB = _make_tab()


def crc16(data: bytes) -> int:
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ _TAB[((crc >> 8) ^ b) & 0xFF]
    return crc


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=")


def _unb32(s: str) -> bytes:
    return base64.b32decode(s + "=" * ((8 - len(s) % 8) % 8))


def encode_pub(pub32: bytes) -> str:
    if len(pub32) != 32:
        raise ValueError("curve public key must be 32 bytes")
    raw = bytes([PREFIX_CURVE]) + pub32
    return _b32(raw + crc16(raw).to_bytes(2, "little"))


def decode_pub(s: str) -> bytes:
    raw = _unb32(s)
    if len(raw) != 35 or raw[0] != PREFIX_CURVE:
        raise ValueError("not an nkeys curve public key")
    if int.from_bytes(raw[33:], "little") != crc16(raw[:33]):
        raise ValueError("nkeys public key crc mismatch")
    return raw[1:33]


def encode_seed(seed32: bytes) -> str:
    if len(seed32) != 32:
        raise ValueError("curve seed must be 32 bytes")
    b1 = PREFIX_SEED | (PREFIX_CURVE >> 5)
    b2 = (PREFIX_CURVE & 31) << 3
    raw = bytes([b1, b2]) + seed32
    return _b32(raw + crc16(raw).to_bytes(2, "little"))


def decode_seed(s: str) -> bytes:
    raw = _unb32(s)
    if len(raw) != 36:
        raise ValueError("nkeys seed has wrong length")
    prefix = ((raw[0] & 0x07) << 5) | (raw[1] >> 3)
    if prefix != PREFIX_CURVE:
        raise ValueError("nkeys seed is not a curve (X) seed")
    if int.from_bytes(raw[34:], "little") != crc16(raw[:34]):
        raise ValueError("nkeys seed crc mismatch")
    return raw[2:34]
