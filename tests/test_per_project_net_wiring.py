"""Controller wiring for per-project network isolation (N1): the dual resolver
(destination-gateway strong, source-IP fallback), the flag-gated guest-net join, and the
wbc per-project gateway hook. No libvirt/virsh -- the net manager + backends are stubbed.
"""

from __future__ import annotations

import types

from rvmc.libvirt_net import LibvirtNetManager
from rvmc.wbc import WbcProxy


class _FakeNets:
    def __init__(self, uri: str = "") -> None:
        self.ensured: list[str] = []

    def ensure(self, pn) -> None:
        self.ensured.append(pn.name)

    def teardown(self, name: str) -> None:  # pragma: no cover - not exercised here
        pass


def _mgr(tmp_path, monkeypatch):
    import rvmc.libvirt_net as ln

    monkeypatch.setattr(ln, "LibvirtNetworks", _FakeNets)
    cfg = types.SimpleNamespace(state_dir=tmp_path, libvirt_uri="qemu:///system")
    return LibvirtNetManager(cfg)


def test_resolve_pid_prefers_destination_gateway(tmp_path, monkeypatch):
    """The controller.resolve_pid contract: dest gateway wins; source-IP is only a fallback."""
    mgr = _mgr(tmp_path, monkeypatch)
    mgr.ensure("alpha")  # 10.177.0.1
    mgr.ensure("beta")  # 10.177.1.1

    # a tiny stand-in with the real resolve_pid method bound to our fakes
    ctl = types.SimpleNamespace(
        libvirt_nets=mgr,
        _ip_resolver=types.SimpleNamespace(resolve=lambda ip: "source-ip-answer"),
    )
    from rvmc.controller import ResearchController

    ctl._is_local_front_door = ResearchController._is_local_front_door.__get__(ctl)
    resolve = ResearchController.resolve_pid.__get__(ctl)

    # destination gateway resolves strongly; source on the SAME project net is consistent
    assert resolve("10.177.0.99", "10.177.0.1") == "alpha"
    assert resolve("10.177.1.5", "10.177.1.1") == "beta"
    # the HOST itself reaching a project gateway is allowed (loopback, and the transparent
    # door relaying from the gateway address). Everything else that is on no project net --
    # notably a guest on the legacy shared virbr0 -- now fails closed; see
    # tests/test_sweep_front_door.py.
    assert resolve("127.0.0.1", "10.177.0.1") == "alpha"
    assert resolve("192.168.122.44", "10.177.0.1") is None
    # dest not on any project subnet -> fall back to the source-IP resolver
    assert resolve("192.168.122.50", "192.168.122.1") == "source-ip-answer"
    # no dest at all -> source-IP fallback
    assert resolve("192.168.122.50") == "source-ip-answer"


def test_resolve_pid_cross_project_reach_fails_closed(tmp_path, monkeypatch):
    """Defense-in-depth: a guest on project A's net reaching project B's gateway (only
    possible if it acquired an off-/24 route) must be REJECTED, never served B's content."""
    mgr = _mgr(tmp_path, monkeypatch)
    mgr.ensure("alpha")  # 10.177.0.1
    mgr.ensure("beta")  # 10.177.1.1
    ctl = types.SimpleNamespace(
        libvirt_nets=mgr,
        _ip_resolver=types.SimpleNamespace(resolve=lambda ip: None),
    )
    from rvmc.controller import ResearchController

    ctl._is_local_front_door = ResearchController._is_local_front_door.__get__(ctl)

    resolve = ResearchController.resolve_pid.__get__(ctl)
    # guest A's source IP hitting project B's gateway -> mismatch -> fail closed
    assert resolve("10.177.0.64", "10.177.1.1") is None
    # guest B's source IP hitting project A's gateway -> fail closed
    assert resolve("10.177.1.64", "10.177.0.1") is None
    # same-project source+dest still resolves
    assert resolve("10.177.0.64", "10.177.0.1") == "alpha"


def test_wbc_gateway_hook_is_per_project(tmp_path, monkeypatch):
    mgr = _mgr(tmp_path, monkeypatch)
    # WbcProxy.__init__ pulls dozens of config fields; the gateway hook touches only these,
    # so build the object bare and set just what guest_gateway_for/guest_proxy_addr use.
    wbc = object.__new__(WbcProxy)
    wbc.guest_gateway = "192.168.122.1"
    wbc.gateway_for = None
    wbc.nets = None
    wbc.host_port_base = 28800
    wbc.host_port_span = 1000
    # default (isolation off): the single shared gateway
    assert wbc.guest_gateway_for("alpha") == "192.168.122.1"
    # controller hook (isolation on): each project on its own gateway
    wbc.gateway_for = lambda pid: mgr.project_net(pid).gateway
    assert wbc.guest_gateway_for("alpha") == "10.177.0.1"
    assert wbc.guest_gateway_for("beta") == "10.177.1.1"
    # the guest proxy address the browser is pointed at follows the project gateway
    assert wbc.guest_proxy_addr("alpha").startswith("10.177.0.1:")


def test_project_network_adds_vmctl_local_record(tmp_path, monkeypatch):
    """A project net created after rvmc start must get its vmctl.local dns-host record
    (webstore.ensure_dns only covers the nets active at start)."""
    mgr = _mgr(tmp_path, monkeypatch)
    calls: list[tuple] = []
    ctl = types.SimpleNamespace(
        libvirt_nets=mgr,
        config=types.SimpleNamespace(libvirt_uri="qemu:///system"),
        webstore=types.SimpleNamespace(
            enabled=True, _ensure_dns_on=lambda *a: calls.append(a) or {"ok": True}
        ),
    )
    from rvmc.controller import ResearchController

    assert ResearchController._project_network(ctl, "alpha") == "rvmc-p0"
    assert calls == [("qemu:///system", "rvmc-p0", "10.177.0.1")]
