"""Front-door isolation + bounded guest replies (2026-09-08 sweep).

Both fail on the pre-fix code.

resolve_pid is the single place router_gateway, the transparent door and the webstore all ask
"which project is this?". It rejected a source on a DIFFERENT project net, but not a source on
NO project net — and the legacy shared bridge (virbr0, where the mac9 and pre-flag guests sit)
is exactly that. The router's firewall rule accepts :28080 from virbr0, so such a guest could
dial 10.177.<other>.1 and be served that project's plugin and archive responses.
"""

import pytest


class _Nets:
    """Two isolated project nets, 10.177.<idx>.0/24 with .1 as gateway."""

    def __init__(self):
        self.nets = {"alpha": 1, "beta": 3}

    def resolve_pid(self, ip):
        for pid, idx in self.nets.items():
            if ip.startswith(f"10.177.{idx}."):
                return pid
        return None

    def gateway_to_pid(self):
        return {f"10.177.{idx}.1": idx for idx in self.nets.values()}


class _Ctl:
    """Only the parts resolve_pid touches."""

    def __init__(self):
        self.libvirt_nets = _Nets()
        self._ip_resolver = type("R", (), {"resolve": staticmethod(lambda ip: None)})()

    from rvmc.controller import ResearchController

    resolve_pid = ResearchController.resolve_pid

    def _is_local_front_door(self, client_ip):
        # defined here too, so this file also COLLECTS against the pre-fix controller (which
        # never calls it) and the tests below fail on behaviour rather than on an import error
        if client_ip in ("127.0.0.1", "::1", "localhost"):
            return True
        return self.libvirt_nets.gateway_to_pid().get(client_ip) is not None


@pytest.fixture
def ctl():
    return _Ctl()


def test_guest_on_its_own_project_gateway_resolves(ctl):
    assert ctl.resolve_pid("10.177.3.44", dest_ip="10.177.3.1") == "beta"


def test_guest_from_another_project_net_is_refused(ctl):
    assert ctl.resolve_pid("10.177.1.44", dest_ip="10.177.3.1") is None


def test_legacy_shared_bridge_guest_cannot_reach_a_project_gateway(ctl):
    """192.168.122.x is on no project net, so the old check's `src_pid is not None` guard
    never fired and the request was served as the destination project."""
    assert ctl.resolve_pid("192.168.122.44", dest_ip="10.177.3.1") is None


def test_the_host_itself_still_passes(ctl):
    # the transparent door relays from the gateway address it listens on
    assert ctl.resolve_pid("10.177.3.1", dest_ip="10.177.3.1") == "beta"
    assert ctl.resolve_pid("127.0.0.1", dest_ip="10.177.3.1") == "beta"
