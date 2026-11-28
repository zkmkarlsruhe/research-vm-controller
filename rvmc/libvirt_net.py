"""Per-project isolated libvirt networks -- controller lifecycle (net-isolation N0/rvmc).

The hosting-neutral derivation + ``virsh net-*`` wrapper live in ``vmctl_core.project_net``
(:class:`ProjectNet`, :class:`LibvirtNetworks`). This module owns the two controller-side
pieces they deliberately don't: a **persistent ``pid -> index`` registry** (one JSON file in
``state_dir``, so a project keeps the SAME subnet across restarts + never collides with a
live one) and the **create/teardown lifecycle** (parallels the docker per-project net
lifecycle in :mod:`rvmc.spawner`).

Index allocation is lowest-free (0..255); the registry is the source of truth for which
project owns which ``/24``. The reverse map (``gateway IP -> pid``) is what the front-door
services resolve against: because each project is its own bridge/subnet, the destination
gateway a guest routed to is an unspoofable project selector -- replacing the weak
source-IP scan the shared virbr0 forced.
"""

from __future__ import annotations

import threading
from functools import cached_property
from pathlib import Path

from vmctl_core.backends.base import BackendError
from vmctl_core.project_net import MAX_INDEX, LibvirtNetworks, ProjectNet

from . import state_json


class _IndexRegistry:
    """File-backed ``pid -> index`` map (state_dir/project_nets.json). Thread-safe;
    lowest-free allocation so a freed index is reused before the range grows."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()

    @cached_property
    def _map(self) -> dict[str, int]:
        data = state_json.load(self._path, {})
        rows = data.get("map", data) if isinstance(data, dict) else data
        if not isinstance(rows, dict):
            raise state_json.StateFileError(f"Expected network index map in {self._path}")
        try:
            return {str(k): int(v) for k, v in rows.items()}
        except (TypeError, ValueError, OverflowError) as exc:
            raise state_json.StateFileError(f"Invalid network index in {self._path}") from exc

    def get(self, pid: str) -> int | None:
        with self._lock:
            return self._map.get(str(pid))

    def allocate(self, pid: str) -> int:
        """Return ``pid``'s index, assigning the lowest-free one on first call.
        Idempotent: a pid that already owns an index keeps it."""
        pid = str(pid)
        with self._lock:
            if pid in self._map:
                return self._map[pid]
            used = set(self._map.values())
            for idx in range(MAX_INDEX + 1):
                if idx not in used:
                    state_json.save(self._path, {"map": {**self._map, pid: idx}})
                    self._map[pid] = idx
                    return idx
            raise RuntimeError(f"project-net index space exhausted (>{MAX_INDEX} live projects)")

    def release(self, pid: str) -> int | None:
        pid = str(pid)
        with self._lock:
            idx = self._map.get(pid)
            if idx is not None:
                remaining = self._map.copy()
                del remaining[pid]
                state_json.save(self._path, {"map": remaining})
                self._map = remaining
            return idx

    def items(self) -> dict[str, int]:
        with self._lock:
            return dict(self._map)


class LibvirtNetManager:
    """Owns the per-project isolated libvirt net lifecycle for the controller.

    ``ensure(pid)`` at spawn (create the net if absent, idempotent); ``for_pid(pid)`` to
    resolve a project's :class:`ProjectNet` without creating one; ``resolve_pid(dest_ip)``
    for the front-door services to map a connection's destination gateway back to its
    project; ``teardown(pid)`` when the last guest leaves."""

    def __init__(self, config) -> None:
        self.cfg = config
        self._reg = _IndexRegistry(Path(config.state_dir) / "project_nets.json")
        self._nets = LibvirtNetworks(uri=getattr(config, "libvirt_uri", "qemu:///system"))
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def project_net(self, pid: str) -> ProjectNet:
        """The project's :class:`ProjectNet` (allocating its index if it has none). Pure
        derivation -- does NOT touch libvirt. Use for name/gateway lookups."""
        return ProjectNet.from_index(self._reg.allocate(pid))

    def for_pid(self, pid: str) -> ProjectNet | None:
        """The project's :class:`ProjectNet` iff it already owns an index, else None
        (no allocation)."""
        idx = self._reg.get(pid)
        return ProjectNet.from_index(idx) if idx is not None else None

    def ensure(self, pid: str) -> ProjectNet:
        """Allocate the index + create/start the isolated libvirt net, idempotently.
        Returns the :class:`ProjectNet` the guest NIC should join."""
        pn = self.project_net(pid)
        with self._locks_guard:
            lock = self._locks.setdefault(str(pid), threading.Lock())
        # concurrent first starts in one project raced exists() -> net-define (409 on 4 of 5)
        with lock:
            try:
                self._nets.ensure(pn)
            except BackendError as e:
                # defined by someone outside this lock (another process) between check and
                # define: the net exists now, so finish autostart/start on it
                if "already exists" not in str(e) or not self._nets.exists(pn.name):
                    raise
                self._nets.ensure(pn)
        return pn

    def teardown(self, pid: str) -> None:
        """Destroy the project's libvirt net + free its index. Call only once no guest
        is attached (mirrors ``spawner._teardown_net`` gating on the caller side)."""
        pn = self.for_pid(pid)
        if pn is not None:
            self._nets.teardown(pn.name)
        self._reg.release(pid)

    def project_nets(self) -> list[ProjectNet]:
        """Every currently-allocated project's :class:`ProjectNet` (pure; for per-project
        DNS/redirect setup over the active nets)."""
        return [ProjectNet.from_index(idx) for idx in self._reg.items().values()]

    # --- front-door resolution (N1 consumers) ------------------------------
    def gateway_to_pid(self) -> dict[str, int]:
        """Reverse map: each live project's gateway IP -> index. Rebuilt from the
        registry (cheap, pure)."""
        return {ProjectNet.from_index(idx).gateway: idx for idx in self._reg.items().values()}

    def resolve_pid(self, dest_ip: str) -> str | None:
        """Map a connection's DESTINATION address (the project gateway the guest routed
        to, from ``getsockname()``) back to its pid -- the unspoofable project selector.
        None if the address is on no project subnet."""
        for pid, idx in self._reg.items().items():
            if ProjectNet.from_index(idx).contains(dest_ip):
                return pid
        return None
