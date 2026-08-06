"""Host-side transport failover for the guest agent (P3 dual-pipeline).

The in-guest agent already serves its vioser lane(s) AND a TCP listener concurrently, with
connect-per-RPC and no session state, so a "dual pipeline" needs no in-guest switch protocol:
failover is a HOST-side choice of which endpoint to dial. This module is that choice —

* ``TransportSelector`` — a per-instance state machine holding the active transport (primary
  vioser vs fallback TCP-over-control-NIC) + a mutex so a failover quiesces the primary before
  routing to the fallback (the split-brain guard). Hysteresis (K agreeing probes before a flip)
  stops it flapping on a single slow heavy call (the W6 case).
* ``HealthPoller`` — a thread that feeds the selector one probe per tick, distinguishing a
  WEDGED CHANNEL from a DEAD GUEST via an independence oracle (qemu-ga ``guest_ping`` / a VNC
  framebuffer delta): if the primary times out but the guest is provably alive, that's a wedge
  → fail over; if BOTH are dead the guest is rebooting → do NOT fail over, wait.

Pure host logic; injected probes make it testable without a guest. Wiring the selected endpoint
into ``_agent_endpoint`` + starting the poller per instance is the live step (kept separate).
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum


class Transport(Enum):
    PRIMARY = "primary"  # vioser lane (the rich, fast default)
    FALLBACK = "fallback"  # TCP over the isolated control NIC (survives a vioser-driver wedge)


@dataclass
class TransportSelector:
    """Per-instance active transport + the wedge/recover state machine.

    ``k`` is the hysteresis: K consecutive agreeing probes before a flip, so one slow heavy
    call (W6) does not trigger a failover, and one lucky reply does not prematurely recover.
    ``lock`` serializes a failover against in-flight dial decisions (split-brain guard).
    """

    k: int = 3
    active: Transport = Transport.PRIMARY
    lock: threading.Lock = field(default_factory=threading.Lock)
    _fail_run: int = 0  # consecutive primary failures while the guest is alive
    _ok_run: int = 0  # consecutive primary successes while on fallback
    flips: int = 0  # observability: how many times we failed over

    def on_probe(self, *, primary_ok: bool, guest_alive: bool) -> Transport:
        """Feed one health-probe result; return the (possibly changed) active transport.

        primary_ok: did the primary channel answer within its deadline?
        guest_alive: is the guest itself alive (independence oracle)? A primary timeout with a
        live guest is a channel wedge (fail over); with a dead guest it is a reboot (wait)."""
        with self.lock:
            if self.active is Transport.PRIMARY:
                if primary_ok:
                    self._fail_run = 0
                elif guest_alive:
                    self._fail_run += 1
                    if self._fail_run >= self.k:
                        self.active = Transport.FALLBACK
                        self.flips += 1
                        self._fail_run = self._ok_run = 0
                else:
                    # guest rebooting/down — not a wedge; don't accumulate toward a flip
                    self._fail_run = 0
            else:  # FALLBACK: recover to primary after K consecutive primary successes
                if primary_ok:
                    self._ok_run += 1
                    if self._ok_run >= self.k:
                        self.active = Transport.PRIMARY
                        self._ok_run = self._fail_run = 0
                else:
                    self._ok_run = 0
            return self.active

    def force(self, transport: Transport) -> None:
        """Operator/manual override (e.g. pin to fallback during a known-bad primary)."""
        with self.lock:
            self.active = transport
            self._fail_run = self._ok_run = 0


class HealthPoller:
    """Drives a TransportSelector on a background thread. ``primary_probe`` returns True if the
    primary channel answered; ``guest_alive_probe`` is the independence oracle. Both injected."""

    def __init__(
        self,
        selector: TransportSelector,
        *,
        primary_probe: Callable[[], bool],
        guest_alive_probe: Callable[[], bool],
        interval: float = 5.0,
        on_change: Callable[[Transport], None] | None = None,
    ) -> None:
        self.selector = selector
        self._primary_probe = primary_probe
        self._guest_alive_probe = guest_alive_probe
        self.interval = interval
        self._on_change = on_change
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def tick(self) -> Transport:
        """One probe cycle (exposed for tests + a manual poke). Only calls the guest-alive
        oracle when the primary failed — the oracle is the more expensive probe."""
        before = self.selector.active
        primary_ok = _safe(self._primary_probe, default=False)
        guest_alive = True if primary_ok else _safe(self._guest_alive_probe, default=False)
        after = self.selector.on_probe(primary_ok=primary_ok, guest_alive=guest_alive)
        if after is not before and self._on_change is not None:
            self._on_change(after)
        return after

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="rvmc-health-poller", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.tick()
            self._stop.wait(self.interval)

    def stop(self) -> None:
        self._stop.set()
        self._thread = None


def _safe(fn: Callable[[], bool], *, default: bool) -> bool:
    try:
        return bool(fn())
    except Exception:
        return default
