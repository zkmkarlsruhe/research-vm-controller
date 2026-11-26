"""Legacy-TCP tier: guest_ip() is cached per domain (TTL 30 s) so a call costs no virsh spawn;
the cache drops on helper stop, power transitions and a helper "cannot reach guest" error."""

from __future__ import annotations

import types

import rvmc.controller as controller_mod
from rvmc.agent_health import AgentHealth
from rvmc.controller import ResearchController


def _ctl(monkeypatch):
    clock = {"t": 1000.0}
    monkeypatch.setattr(controller_mod.time, "monotonic", lambda: clock["t"])
    lookups: list[str] = []
    ips = {"ip": "10.177.3.5"}

    def guest_ip():
        lookups.append(ips["ip"])
        return ips["ip"]

    inst = types.SimpleNamespace(id="i1", domain_name="dom", project_id="p")
    ctl = types.SimpleNamespace(
        agent_health=AgentHealth(),
        registry=types.SimpleNamespace(get_instance=lambda iid: inst),
        backend=lambda d: types.SimpleNamespace(guest_ip=guest_ip),
        _is_legacy_tcp=lambda i: True,
        _is_process=lambda i: False,
        _guest_ip_cache={},
        _agent_clients={},
        _agent_hellos={},
        _agent_clients_lock=__import__("threading").Lock(),
        agent_sock_path=lambda d: __import__("pathlib").Path("/nonexistent/agent.sock"),
        _agent_tcp_port=lambda: 9009,
        GUEST_IP_TTL=ResearchController.GUEST_IP_TTL,
    )
    for name in ("_guest_ip_cached", "_agent_endpoint", "_forget_agent_handshake"):
        setattr(ctl, name, getattr(ResearchController, name).__get__(ctl))
    return ctl, inst, lookups, ips, clock


def test_endpoint_resolves_the_lease_once_per_ttl(monkeypatch):
    ctl, inst, lookups, ips, clock = _ctl(monkeypatch)
    assert ctl._agent_endpoint(inst) == ("10.177.3.5", 9009)
    assert ctl._agent_endpoint(inst) == ("10.177.3.5", 9009)
    assert len(lookups) == 1
    clock["t"] += ResearchController.GUEST_IP_TTL + 1
    ips["ip"] = "10.177.3.9"
    assert ctl._agent_endpoint(inst) == ("10.177.3.9", 9009)
    assert len(lookups) == 2


def test_power_transition_drops_the_cache(monkeypatch):
    ctl, inst, lookups, _, _ = _ctl(monkeypatch)
    ctl._agent_endpoint(inst)
    ctl._forget_agent_handshake(inst)
    ctl._agent_endpoint(inst)
    assert len(lookups) == 2


def test_unknown_lease_is_not_cached(monkeypatch):
    ctl, _, lookups, ips, _ = _ctl(monkeypatch)
    ips["ip"] = None
    assert ctl._guest_ip_cached("dom") is None
    ips["ip"] = "10.177.3.5"
    assert ctl._guest_ip_cached("dom") == "10.177.3.5"
    assert len(lookups) == 2
