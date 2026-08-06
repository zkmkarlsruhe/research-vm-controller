"""Virtio-serial-INDEPENDENT liveness oracle: each verdict path against a FAKE backend.

Covers the conservative truth table: control-probe short-circuits to ALIVE; crashed/shut-off =>
DEAD; running + changing framebuffer => ALIVE; running + identical framebuffer => UNCERTAIN (the
idle-guest false-negative guard, never DEAD); screendump/state-read failures => UNCERTAIN (never a
crash). No real libvirt — a FakeBackend supplies injected run-state + framebuffer bytes.
"""

from __future__ import annotations

from rvmc.liveness_oracle import Liveness, LivenessOracle


class FakeBackend:
    """Stand-in for LibvirtBackend: scripts run-state + a sequence of framebuffer captures."""

    def __init__(self, *, state="running", frames=None, screendump_raises=False):
        self._state = state
        self._frames = list(frames or [])
        self._screendump_raises = screendump_raises
        self.shots = 0

    def state(self) -> str:
        return self._state

    def screenshot(self, screen: int = 0) -> bytes:
        if self._screendump_raises:
            raise RuntimeError("screendump 409: no libpng on this qemu fork")
        frame = self._frames[min(self.shots, len(self._frames) - 1)]
        self.shots += 1
        return frame


def _oracle(backend, *, control_probe=None) -> LivenessOracle:
    # no-op sleep so the fb-delta interval doesn't slow the suite
    return LivenessOracle(
        domain_state=backend.state,
        screendump=backend.screenshot,
        control_probe=control_probe,
        sleep=lambda _s: None,
    )


# --- run-state paths ----------------------------------------------------------
def test_running_with_changing_framebuffer_is_alive():
    be = FakeBackend(state="running", frames=[b"frameA", b"frameB"])
    assert _oracle(be).probe() is Liveness.ALIVE
    assert be.shots == 2  # took two captures


def test_running_with_identical_framebuffer_is_uncertain_not_dead():
    # idle desktop renders nothing between captures -> identical -> UNCERTAIN, never DEAD
    be = FakeBackend(state="running", frames=[b"same", b"same"])
    assert _oracle(be).probe() is Liveness.UNCERTAIN


def test_shut_off_is_dead():
    be = FakeBackend(state="shut off")
    assert _oracle(be).probe() is Liveness.DEAD


def test_crashed_is_dead():
    be = FakeBackend(state="crashed")
    assert _oracle(be).probe() is Liveness.DEAD


def test_undefined_is_dead():
    be = FakeBackend(state="undefined")
    assert _oracle(be).probe() is Liveness.DEAD


def test_state_is_case_and_whitespace_insensitive():
    be = FakeBackend(state="  Shut Off  ")
    assert _oracle(be).probe() is Liveness.DEAD


def test_paused_is_uncertain():
    # paused/suspended isn't rendering, but qemu hasn't declared it down -> conservative UNCERTAIN
    be = FakeBackend(state="paused", frames=[b"x", b"y"])
    o = _oracle(be)
    assert o.probe() is Liveness.UNCERTAIN
    assert be.shots == 0  # never bothered with the framebuffer for a non-running domain


# --- failure paths (must degrade to UNCERTAIN, never crash / never DEAD) -------
def test_screendump_failure_is_uncertain():
    be = FakeBackend(state="running", screendump_raises=True)
    assert _oracle(be).probe() is Liveness.UNCERTAIN


def test_domain_state_read_failure_is_uncertain():
    def boom() -> str:
        raise RuntimeError("virsh domstate blew up")

    o = LivenessOracle(domain_state=boom, screendump=lambda: b"x", sleep=lambda _s: None)
    assert o.probe() is Liveness.UNCERTAIN


# --- control-NIC probe (strongest independent signal) -------------------------
def test_control_probe_true_short_circuits_to_alive():
    # control probe answers => ALIVE even though qemu says shut off (a reachable TCP transport
    # proves the guest is up); the run-state/framebuffer are never consulted.
    be = FakeBackend(state="shut off")
    assert _oracle(be, control_probe=lambda: True).probe() is Liveness.ALIVE
    assert be.shots == 0


def test_control_probe_false_falls_through_to_other_signals():
    be = FakeBackend(state="running", frames=[b"a", b"b"])
    assert _oracle(be, control_probe=lambda: False).probe() is Liveness.ALIVE


def test_control_probe_exception_falls_through():
    def boom() -> bool:
        raise RuntimeError("control NIC unreachable")

    be = FakeBackend(state="crashed")
    assert _oracle(be, control_probe=boom).probe() is Liveness.DEAD


# --- boolean adapter for the selector seam ------------------------------------
def test_is_alive_only_true_for_alive():
    be_alive = FakeBackend(state="running", frames=[b"a", b"b"])
    assert _oracle(be_alive).is_alive() is True

    be_idle = FakeBackend(state="running", frames=[b"same", b"same"])
    assert _oracle(be_idle).is_alive() is False  # UNCERTAIN is not alive

    be_dead = FakeBackend(state="shut off")
    assert _oracle(be_dead).is_alive() is False
