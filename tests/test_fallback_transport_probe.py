"""The failover oracle's fallback-transport probe: it must ALWAYS return a probe (never None,
even single-NIC) and probe control_ip():9009 so the oracle can confirm a wedged-but-alive guest.
Regression for the live wedge finding: single-NIC + control_probe=None made the oracle UNCERTAIN
for an idle guest, so the selector refused to fail over even though TCP :9009 was reachable.
"""

from __future__ import annotations

import types

import rvmc.guest_bridge as gb
from rvmc.controller import ResearchController


def _ctl(monkeypatch, *, control_ip, tcp_ok):
    seen = {"endpoint": None, "tool": None}

    def fake_gc(endpoint, tool, *, rpc_timeout=30, client_req_id=None, **args):
        seen["endpoint"] = endpoint
        seen["tool"] = tool
        if not tcp_ok:
            raise gb.GuestTransportError("dead", reached_guest=False)
        return {"result": {"agent": "0.3.2"}}

    monkeypatch.setattr(gb, "guest_call", fake_gc)
    be = types.SimpleNamespace(control_ip=lambda: control_ip)
    ctl = types.SimpleNamespace(
        backend=lambda dom: be,
        config=types.SimpleNamespace(agent_tcp_port=9009),
    )
    probe_factory = ResearchController._control_nic_probe.__get__(ctl)
    return probe_factory(types.SimpleNamespace(domain_name="dom")), seen


def test_probe_is_never_none_single_nic(monkeypatch):
    probe, _ = _ctl(monkeypatch, control_ip="10.177.0.50", tcp_ok=True)
    assert probe is not None  # single-NIC: control_ip() = the sole artwork lease, still probeable


def test_probe_hits_control_ip_9009_with_system_info(monkeypatch):
    probe, seen = _ctl(monkeypatch, control_ip="10.177.0.50", tcp_ok=True)
    assert probe() is True
    assert seen["endpoint"] == ("10.177.0.50", 9009)
    assert seen["tool"] == "system_info"  # NOT "ping" (a method) which would falsely fail


def test_probe_false_when_fallback_dead(monkeypatch):
    probe, _ = _ctl(monkeypatch, control_ip="10.177.0.50", tcp_ok=False)
    assert probe() is False  # fallback unreachable => not a "flip" signal (guest may be down)


def test_probe_false_without_a_lease(monkeypatch):
    probe, _ = _ctl(monkeypatch, control_ip=None, tcp_ok=True)
    assert probe() is False
