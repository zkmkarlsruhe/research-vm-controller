"""Virtio-serial-INDEPENDENT guest liveness oracle for the failover selector.

The control-plane failover selector (:mod:`rvmc.transport_selector`) needs to tell a WEDGED
CHANNEL ("primary transport hung, fail over") apart from a DEAD GUEST ("guest rebooting, don't
fail over"). Today the only guest-alive oracle is qemu-ga ``guest-ping`` (``controller._guest_alive``
-> ``backend.guest_ping()``), which rides the SAME virtio-serial controller/driver as the vioser
agent lane. So the exact wedge the P3 design targets — a virtio-serial driver wedge on win10/11 —
ALSO wedges the oracle, and the selector then wrongly refuses to fail over.

This oracle deliberately avoids the virtio-serial path. It combines signals that a virtio-serial
driver wedge cannot touch:

1. **QMP domain run-state** (``virsh domstate`` / QMP ``query-status``): running vs paused vs
   crashed/shut-off. This is qemu's OWN view of the vCPU/machine state — it does not traverse any
   guest driver, so a wedged virtio-serial stack leaves it fully readable.
2. **Framebuffer delta**: two ``screendump``/``screenshot`` captures a short interval apart, hashed
   and compared. The framebuffer is produced by the emulated GPU / VNC surface inside qemu; reading
   it is a host-side qemu operation that never rides virtio-serial. A CHANGING framebuffer proves the
   guest is still rendering (alive). IDENTICAL frames are inconclusive — an idle desktop also renders
   nothing — so identical frames are reported ``uncertain``, NEVER ``dead`` (the idle-guest
   false-negative guard).
3. **Optional control-NIC probe** (``control_probe``): when a control-NIC TCP transport exists
   (added later by a golden rebake), dialing it directly is the strongest independent liveness — a
   separate emulated NIC + guest TCP stack, nothing to do with virtio-serial. Injectable / ``None``
   for now; when it returns True the guest is provably alive and we short-circuit.

Note qemu-ga (``backend._agent`` / ``guest_ping``) is intentionally NOT used here: it rides
virtio-serial, so it is not an independent signal.

Verdict truth table (first matching row wins)::

    control_probe() is True                       -> alive       (strongest independent signal)
    domain run-state in {shut off, crashed, ...}  -> dead        (qemu says the machine is down)
    run-state not "running" (paused/suspended/…)  -> uncertain   (not rendering; can't prove alive)
    run-state "running" AND framebuffer changed   -> alive       (guest is rendering)
    run-state "running" AND framebuffer identical  -> uncertain   (idle OR wedged — never "dead")
    run-state "running" AND screendump failed      -> uncertain   (probe error, never a crash)
    domain-state read failed                       -> uncertain   (probe error, never a crash)

The verdict is deliberately CONSERVATIVE: it emits ``alive`` on any positive independent signal and
``dead`` ONLY when qemu itself reports the machine crashed/shut-off. Everything else is ``uncertain``,
which the selector already treats conservatively (a ``uncertain``/non-alive guest under a primary
timeout is read as a possible reboot, so it does not fail over — matching the current ``guest_alive``
False path).

Pure host logic with injected probes, so it unit-tests without libvirt.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from enum import Enum


class Liveness(Enum):
    """The oracle's verdict, consumable by the transport selector."""

    ALIVE = "alive"  # a positive INDEPENDENT signal proves the guest is up
    UNCERTAIN = "uncertain"  # can't prove alive AND can't prove dead — treat conservatively
    DEAD = "dead"  # qemu itself reports the machine crashed / shut off


# virsh domstate strings that mean the machine is genuinely down (qemu's own view, not a guest
# driver). "undefined" is what LibvirtBackend.state() returns when the domain is gone entirely.
DEAD_STATES = frozenset({"shut off", "shutoff", "crashed", "undefined"})


def _bool_alive(verdict: Liveness) -> bool:
    """Adapter for the selector's boolean ``guest_alive_probe`` seam: only ALIVE is True."""
    return verdict is Liveness.ALIVE


class LivenessOracle:
    """Combine virtio-serial-INDEPENDENT signals into a conservative liveness verdict.

    Dependency-injected so it unit-tests without libvirt (mirrors the
    :meth:`rvmc.webstore.GuestWebStore.for_controller` / stub-constructor pattern):

    * ``domain_state`` — ``() -> str`` returning the QMP/virsh run-state (``"running"``,
      ``"paused"``, ``"shut off"``, ``"crashed"``, ``"undefined"`` …).
    * ``screendump`` — ``() -> bytes`` capturing the current framebuffer (host-side qemu
      screenshot; independent of virtio-serial).
    * ``control_probe`` — optional ``() -> bool``; True means a control-NIC transport answered
      (strongest independent liveness). ``None`` until the golden rebake adds the control NIC.
    * ``fb_interval`` — seconds between the two framebuffer captures.
    * ``sleep`` — injectable sleep (tests pass a no-op).
    """

    def __init__(
        self,
        *,
        domain_state: Callable[[], str],
        screendump: Callable[[], bytes],
        control_probe: Callable[[], bool] | None = None,
        fb_interval: float = 0.75,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._domain_state = domain_state
        self._screendump = screendump
        self._control_probe = control_probe
        self.fb_interval = fb_interval
        self._sleep = sleep

    @classmethod
    def for_controller(cls, ctl, instance, *, control_probe: Callable[[], bool] | None = None):
        """Wire against the live controller for one instance.

        Reads run-state and framebuffer via the instance's libvirt backend — both host-side qemu
        operations, neither touching virtio-serial. ``control_probe`` stays ``None`` until a
        control-NIC TCP transport exists (golden rebake); pass one to enable the strongest signal.
        """
        backend = ctl.backend(instance.domain_name)
        return cls(
            domain_state=backend.state,
            screendump=backend.screenshot,
            control_probe=control_probe,
        )

    # --- individual independent signals ----------------------------------
    def _run_state_verdict(self) -> Liveness | None:
        """Terminal verdict FROM the run-state alone, or ``None`` to defer to the framebuffer.

        ``None`` is returned only for a healthy ``running`` state (the one case where the
        framebuffer can add information). A read failure yields ``UNCERTAIN`` (never a crash)."""
        try:
            state = (self._domain_state() or "").strip().lower()
        except Exception:
            return Liveness.UNCERTAIN
        if state in DEAD_STATES:
            return Liveness.DEAD
        if state != "running":
            # paused / pmsuspended / in shutdown / idle: not rendering, can't prove alive,
            # but qemu hasn't declared it down either -> conservative UNCERTAIN.
            return Liveness.UNCERTAIN
        return None  # running: let the framebuffer delta try to prove liveness

    def _framebuffer_changed(self) -> Liveness:
        """ALIVE if two framebuffer captures differ; UNCERTAIN if identical or on capture error.

        Identical frames are the idle-guest false-negative: an idle desktop renders nothing yet is
        alive, so identical is NEVER ``dead`` — only ``uncertain``."""
        try:
            first = hashlib.sha256(self._screendump()).digest()
            self._sleep(self.fb_interval)
            second = hashlib.sha256(self._screendump()).digest()
        except Exception:
            # screendump failed (e.g. transient 409 on a fork with no libpng) -> inconclusive.
            return Liveness.UNCERTAIN
        return Liveness.ALIVE if first != second else Liveness.UNCERTAIN

    # --- combined verdict -------------------------------------------------
    def probe(self) -> Liveness:
        """Return the combined conservative verdict (see the module truth table)."""
        # 1. Strongest INDEPENDENT signal: a control-NIC transport answering.
        if self._control_probe is not None:
            try:
                if self._control_probe():
                    return Liveness.ALIVE
            except Exception:
                pass  # control probe unavailable/erroring -> fall through to the other signals

        # 2. qemu's own run-state: crashed/shut-off => DEAD; not-running => UNCERTAIN.
        state_verdict = self._run_state_verdict()
        if state_verdict is not None:
            return state_verdict

        # 3. running: a changing framebuffer proves the guest is rendering (alive).
        return self._framebuffer_changed()

    def is_alive(self) -> bool:
        """Boolean adapter for the selector's ``guest_alive_probe`` seam (only ALIVE is True)."""
        return _bool_alive(self.probe())
