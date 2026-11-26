"""Per-instance agent heartbeat store, filled by the controller's heartbeat poller.

One record per instance: when the agent last answered (monotonic for ages, wall clock for
display), the round trip of that answer, how many calls in a row it has missed since, and the
agent version the cached wire handshake reported. Fed by the poller's raw ``ping``, by every
``guest_call`` attempt and by ``guest_status``'s own short-budget ping.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass


@dataclass
class Heartbeat:
    last_ok_mono: float | None = None
    last_ok_wall: float | None = None
    rtt_ms: float | None = None
    misses: int = 0
    agent_version: str | None = None


class AgentHealth:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_id: dict[str, Heartbeat] = {}

    def ok(self, instance_id: str, rtt_ms: float, agent_version: str | None = None) -> None:
        with self._lock:
            hb = self._by_id.setdefault(instance_id, Heartbeat())
            hb.last_ok_mono = time.monotonic()
            hb.last_ok_wall = time.time()
            hb.rtt_ms = round(rtt_ms, 1)
            hb.misses = 0
            if agent_version is not None:
                hb.agent_version = agent_version

    def miss(self, instance_id: str) -> None:
        with self._lock:
            self._by_id.setdefault(instance_id, Heartbeat()).misses += 1

    def forget(self, instance_id: str) -> None:
        with self._lock:
            self._by_id.pop(instance_id, None)

    def view(self, instance_id: str) -> dict | None:
        """``{age_s, rtt_ms, misses, agent_version, last_ok}`` or None when never polled."""
        with self._lock:
            hb = self._by_id.get(instance_id)
            if hb is None:
                return None
            age = None if hb.last_ok_mono is None else round(time.monotonic() - hb.last_ok_mono, 1)
            return {
                "age_s": age,
                "rtt_ms": hb.rtt_ms,
                "misses": hb.misses,
                "agent_version": hb.agent_version,
                "last_ok": hb.last_ok_wall,
            }
