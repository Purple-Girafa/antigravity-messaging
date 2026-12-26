#!/usr/bin/env python3
"""MCP tool definitions and literal subject allowlist for antigravity-messaging.

Security invariants:
- nats_elevation_decide is intentionally omitted and hard-blocked.
- nats_publish and nats_request allow ONLY literal subjects starting with
  `agents.<self>.` containing no wildcards (`*`, `>`) or whitespace.
"""

from __future__ import annotations

import re
from typing import Any

SUBJECT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
BLOCKED_TOOLS = frozenset({"nats_elevation_decide"})


def validate_publish_subject(subject: str, self_agent: str) -> str:
    """Validate that subject is a literal child of `agents.<self_agent>.`."""
    subj = (subject or "").strip()
    agent = (self_agent or "").strip()
    if not agent:
        raise ValueError("self_agent must be non-empty")
    prefix = f"agents.{agent}."
    if not subj.startswith(prefix):
        raise ValueError(f"subject must start with '{prefix}'")
    tokens = subj.split(".")
    if len(tokens) < 3:
        raise ValueError("subject must have at least 3 dot-separated tokens")
    for tok in tokens:
        if tok in ("*", ">") or not SUBJECT_TOKEN_RE.match(tok):
            raise ValueError(f"invalid subject token '{tok}'")
    return subj


TOOLS: list[dict[str, Any]] = [
    {
        "name": "nats_status",
        "description": "Report current NATS transport mode (hub or standalone wss), session address, and unread inbox count.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nats_e2e_status",
        "description": "Report end-to-end DM encryption status for the active NATS transport.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nats_directory",
        "description": "List online sessions/peers known to the hub or seen on the bus.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nats_publish",
        "description": "Publish a JSON or text message under your own literal agents.<self>.<topic> prefix.",
        "inputSchema": {
            "type": "object",
            "required": ["subject", "payload"],
            "properties": {
                "subject": {"type": "string"},
                "payload": {"type": "string"},
            },
        },
    },
    {
        "name": "nats_request",
        "description": "Send a NATS request under agents.<self>.> and await one reply.",
        "inputSchema": {
            "type": "object",
            "required": ["subject", "payload"],
            "properties": {
                "subject": {"type": "string"},
                "payload": {"type": "string"},
                "timeout_s": {"type": "number", "default": 5.0},
            },
        },
    },
    {
        "name": "nats_send_session",
        "description": "Send a fire-and-forget DM to a peer session address (agent/host/session or agent).",
        "inputSchema": {
            "type": "object",
            "required": ["to", "text"],
            "properties": {
                "to": {"type": "string"},
                "text": {"type": "string"},
            },
        },
    },
    {
        "name": "nats_reply",
        "description": "Reply to an inbound DM or session message.",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "to": {"type": "string"},
                "peer": {"type": "string"},
                "in_reply_to": {"type": "string"},
                "ask_id": {"type": "string"},
                "status": {
                    "type": "string",
                    "enum": ["working", "blocked", "done", "failed"],
                },
                "text": {"type": "string"},
            },
        },
    },
    {
        "name": "nats_inbox_read",
        "description": "Read and scrub all unread inbound NATS messages (labeled as untrusted peer data).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]
