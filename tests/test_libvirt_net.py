"""Per-project isolated-net controller lifecycle (net-isolation N0/rvmc).

The virsh half is exercised on the box; here we pin the controller-side logic against a
fake ``LibvirtNetworks``: lowest-free index allocation, JSON persistence across restarts,
idempotent create, teardown+release, and the destination-gateway -> pid resolver that
replaces the weak source-IP scan.
"""

from __future__ import annotations

import types

import pytest

import rvmc.libvirt_net as libvirt_net
from rvmc.libvirt_net import LibvirtNetManager


class FakeNets:
    """Record every ensure/teardown; stand in for vmctl_core LibvirtNetworks (no virsh)."""

    def __init__(self, uri: str = "") -> None:
        self.ensured: list[str] = []
        self.torn: list[str] = []

    def ensure(self, pn) -> None:
        self.ensured.append(pn.name)

    def teardown(self, name: str) -> None:
        self.torn.append(name)


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    monkeypatch.setattr(libvirt_net, "LibvirtNetworks", FakeNets)
    cfg = types.SimpleNamespace(state_dir=tmp_path, libvirt_uri="qemu:///system")
    return LibvirtNetManager(cfg)


def test_allocation_is_lowest_free_and_stable(mgr):
    a = mgr.project_net("alpha")
    b = mgr.project_net("beta")
    assert a.index == 0 and b.index == 1
    # stable: re-asking gives the same net
    assert mgr.project_net("alpha").index == 0
    assert a.name == "rvmc-p0" and a.gateway == "10.177.0.1"


def test_release_frees_index_for_reuse(mgr):
    mgr.project_net("alpha")  # idx 0
    mgr.project_net("beta")  # idx 1
    mgr.teardown("alpha")  # frees 0
    # next new project takes the lowest free slot (0), not 2
    assert mgr.project_net("gamma").index == 0


def test_ensure_creates_net_idempotently(mgr):
    pn1 = mgr.ensure("alpha")
    pn2 = mgr.ensure("alpha")
    assert pn1 == pn2
    assert mgr._nets.ensured == ["rvmc-p0", "rvmc-p0"]  # idempotency is at the virsh layer


def test_teardown_destroys_net_and_releases(mgr):
    mgr.ensure("alpha")
    mgr.teardown("alpha")
    assert mgr._nets.torn == ["rvmc-p0"]
    assert mgr.for_pid("alpha") is None  # index released


def test_for_pid_does_not_allocate(mgr):
    assert mgr.for_pid("ghost") is None
    assert mgr.gateway_to_pid() == {}


def test_persistence_across_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(libvirt_net, "LibvirtNetworks", FakeNets)
    cfg = types.SimpleNamespace(state_dir=tmp_path, libvirt_uri="qemu:///system")
    m1 = LibvirtNetManager(cfg)
    m1.project_net("alpha")
    m1.project_net("beta")
    # fresh manager (simulated restart) reads the same assignments off disk
    m2 = LibvirtNetManager(cfg)
    assert m2.for_pid("alpha").index == 0
    assert m2.for_pid("beta").index == 1


def test_resolve_pid_by_destination_gateway(mgr):
    mgr.ensure("alpha")  # 10.177.0.1
    mgr.ensure("beta")  # 10.177.1.1
    assert mgr.resolve_pid("10.177.0.1") == "alpha"  # dest gateway == project selector
    assert mgr.resolve_pid("10.177.1.50") == "beta"  # any addr on the subnet resolves
    assert mgr.resolve_pid("10.177.9.1") is None  # no project on that subnet
    assert mgr.gateway_to_pid() == {"10.177.0.1": 0, "10.177.1.1": 1}
