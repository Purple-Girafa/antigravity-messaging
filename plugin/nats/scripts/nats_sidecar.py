#!/usr/bin/env python3
"""Antigravity App Sidecar that wakes conversations via agentapi on unread NATS DMs.

Security invariants:
- Sends ONLY the fixed notice "You have NATS messages" to `agentapi`, never raw
  untrusted peer message content.
- Never wakes on broadcasts (`kind == "broadcast"`).
- Enforces a sliding hourly wake cap (default 12/hr) and batch deduplication.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Callable

from inbox_store import InboxStore, resolve_handle_for_hook

FIXED_WAKE_NOTICE = "You have NATS messages"
DEFAULT_POLL_INTERVAL_S = 1.0
DEFAULT_DEBOUNCE_S = 0.4
DEFAULT_MAX_WAKES_PER_HOUR = 12


def _default_runner(
    cmd: list[str], timeout: float = 15.0
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class SidecarWaker:
    """Watches an InboxStore and invokes `agentapi new-conversation` safely."""

    def __init__(
        self,
        store: InboxStore,
        *,
        runner: Callable[..., subprocess.CompletedProcess] = _default_runner,
        clock: Callable[[], float] = time.monotonic,
        max_wakes_per_hour: int = DEFAULT_MAX_WAKES_PER_HOUR,
        debounce_s: float = DEFAULT_DEBOUNCE_S,
        conversation_id: str | None = None,
    ):
        self.store = store
        self._runner = runner
        self._clock = clock
        self._max_wakes = max_wakes_per_hour
        self._debounce_s = debounce_s
        self._conversation_id = (conversation_id or "").strip() or None
        self._woken_seq = 0
        self._first_unwoken_at: float | None = None
        self._wake_times: deque[float] = deque()

    def _within_hourly_cap(self, now: float) -> bool:
        cutoff = now - 3600.0
        while self._wake_times and self._wake_times[0] < cutoff:
            self._wake_times.popleft()
        return len(self._wake_times) < self._max_wakes

    def poll_once(self) -> bool:
        pending = self.store.lease_pending()
        wakeable = [
            m
            for m in pending
            if int(m.get("seq", 0)) > self._woken_seq
            and str(m.get("kind", "dm")).lower() != "broadcast"
        ]
        if not wakeable:
            self._first_unwoken_at = None
            return False

        now = self._clock()
        if self._first_unwoken_at is None:
            self._first_unwoken_at = now
        if (now - self._first_unwoken_at) < self._debounce_s:
            return False

        max_seq = max(int(m.get("seq", 0)) for m in wakeable)
        if not self._within_hourly_cap(now):
            self._woken_seq = max_seq
            self._first_unwoken_at = None
            return False

        cmd = (
            ["agentapi", "send-message", self._conversation_id, FIXED_WAKE_NOTICE]
            if self._conversation_id
            else ["agentapi", "new-conversation", FIXED_WAKE_NOTICE]
        )
        try:
            proc = self._runner(cmd, timeout=15.0)
        except Exception:
            self._woken_seq = max_seq
            self._first_unwoken_at = None
            return False

        self._woken_seq = max_seq
        self._first_unwoken_at = None
        if proc.returncode == 0:
            self._wake_times.append(now)
            return True
        return False


def main() -> int:
    handle = resolve_handle_for_hook()
    state_dir = Path(
        os.path.expanduser(
            os.environ.get("AGY_NATS_STATE_DIR")
            or str(Path.home() / ".gemini" / "state")
        )
    )
    conv_id = os.environ.get("AGY_NATS_SIDECAR_CONVERSATION_ID")
    waker = SidecarWaker(
        InboxStore(state_dir=state_dir, handle=handle),
        conversation_id=conv_id,
    )
    poll_s = float(
        os.environ.get("AGY_NATS_SIDECAR_POLL_S", str(DEFAULT_POLL_INTERVAL_S))
    )
    while True:
        try:
            waker.poll_once()
        except Exception as exc:
            print(
                f"[nats-sidecar] poll error: {type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
        time.sleep(max(0.2, poll_s))


if __name__ == "__main__":
    raise SystemExit(main())
