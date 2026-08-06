"""Host-side transport failover: the wedge/recover state machine + the health poller tick.

Covers the P3 failover contract: fail over only after K primary failures WHILE the guest is
provably alive (wedge, not reboot); recover after K primary successes; hysteresis so a single
slow call (W6) never flaps; the oracle is consulted only when the primary fails.
"""

from __future__ import annotations

from rvmc.transport_selector import HealthPoller, Transport, TransportSelector


def _fail(sel, n, *, guest_alive=True):
    for _ in range(n):
        sel.on_probe(primary_ok=False, guest_alive=guest_alive)


# --- selector state machine ---------------------------------------------------
def test_flips_after_k_failures_when_guest_alive():
    sel = TransportSelector(k=3)
    assert sel.on_probe(primary_ok=False, guest_alive=True) is Transport.PRIMARY  # 1
    assert sel.on_probe(primary_ok=False, guest_alive=True) is Transport.PRIMARY  # 2
    assert sel.on_probe(primary_ok=False, guest_alive=True) is Transport.FALLBACK  # 3 -> flip
    assert sel.flips == 1


def test_no_flip_below_k():
    sel = TransportSelector(k=3)
    _fail(sel, 2)
    assert sel.active is Transport.PRIMARY


def test_success_resets_failure_run():
    sel = TransportSelector(k=3)
    _fail(sel, 2)
    sel.on_probe(primary_ok=True, guest_alive=True)  # reset
    _fail(sel, 2)
    assert sel.active is Transport.PRIMARY  # only 2 in the new run, no flip


def test_dead_guest_never_flips():
    # primary failing but the guest is NOT alive (rebooting) => not a wedge, never fail over
    sel = TransportSelector(k=3)
    _fail(sel, 10, guest_alive=False)
    assert sel.active is Transport.PRIMARY
    assert sel.flips == 0


def test_recovers_after_k_successes():
    sel = TransportSelector(k=2)
    _fail(sel, 2)  # -> fallback
    assert sel.active is Transport.FALLBACK
    sel.on_probe(primary_ok=True, guest_alive=True)  # 1 ok
    assert sel.active is Transport.FALLBACK
    sel.on_probe(primary_ok=True, guest_alive=True)  # 2 ok -> recover
    assert sel.active is Transport.PRIMARY


def test_recover_needs_consecutive_successes():
    sel = TransportSelector(k=2)
    _fail(sel, 2)  # -> fallback
    sel.on_probe(primary_ok=True, guest_alive=True)  # 1 ok
    sel.on_probe(primary_ok=False, guest_alive=True)  # break the run
    sel.on_probe(primary_ok=True, guest_alive=True)  # 1 ok again
    assert sel.active is Transport.FALLBACK  # not yet 2 consecutive


def test_force_override():
    sel = TransportSelector(k=3)
    sel.force(Transport.FALLBACK)
    assert sel.active is Transport.FALLBACK
    sel.force(Transport.PRIMARY)
    assert sel.active is Transport.PRIMARY


# --- health poller tick -------------------------------------------------------
def test_tick_skips_oracle_when_primary_ok():
    calls = {"oracle": 0}

    def oracle():
        calls["oracle"] += 1
        return True

    sel = TransportSelector(k=1)
    poller = HealthPoller(sel, primary_probe=lambda: True, guest_alive_probe=oracle)
    poller.tick()
    assert calls["oracle"] == 0  # oracle only runs when the primary fails
    assert sel.active is Transport.PRIMARY


def test_tick_flips_and_fires_on_change():
    changed: list[Transport] = []
    sel = TransportSelector(k=1)
    poller = HealthPoller(
        sel,
        primary_probe=lambda: False,
        guest_alive_probe=lambda: True,
        on_change=changed.append,
    )
    poller.tick()  # primary fails, guest alive, k=1 -> flip
    assert sel.active is Transport.FALLBACK
    assert changed == [Transport.FALLBACK]


def test_tick_probe_exception_is_treated_as_failure():
    def boom():
        raise RuntimeError("probe blew up")

    sel = TransportSelector(k=1)
    # primary probe raises -> treated as not-ok; guest oracle says alive -> flip
    poller = HealthPoller(sel, primary_probe=boom, guest_alive_probe=lambda: True)
    poller.tick()
    assert sel.active is Transport.FALLBACK
