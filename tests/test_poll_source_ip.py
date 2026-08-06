"""Source-IP-identified poll routes: a guest polls a FIXED domain-less URL at its gateway and
the host resolves its libvirt domain from the connection's source IP (each guest has a distinct
IP on its isolated project net — the trusted-source-IP identity, no per-clone token/crypto).
"""

from __future__ import annotations

import threading
import types

import pytest

from rvmc.controller import ResearchController


def _ctl(instances):
    """instances: list of (domain, guest_ip)."""
    insts = [types.SimpleNamespace(domain_name=d) for d, _ in instances]
    ipmap = {d: ip for d, ip in instances}
    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(list_instances=lambda: insts),
        backend=lambda dom: types.SimpleNamespace(guest_ip=lambda: ipmap[dom]),
        _poll_ipmap={},
        _poll_ipmap_at=0.0,
        _poll_ipmap_lock=threading.Lock(),
    )
    return ResearchController.resolve_domain_by_ip.__get__(ctl)


def test_resolves_guest_by_source_ip():
    resolve = _ctl([("rvmc-a-1", "10.177.0.50"), ("rvmc-b-1", "10.177.1.50")])
    assert resolve("10.177.0.50") == "rvmc-a-1"
    assert resolve("10.177.1.50") == "rvmc-b-1"
    assert resolve("10.177.9.9") is None  # unknown IP -> fail closed
    assert resolve("") is None


def test_cache_avoids_rescanning_every_call():
    scans = {"n": 0}
    insts = [types.SimpleNamespace(domain_name="rvmc-a-1")]

    def backend(dom):
        scans["n"] += 1
        return types.SimpleNamespace(guest_ip=lambda: "10.177.0.7")

    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(list_instances=lambda: insts),
        backend=backend,
        _poll_ipmap={},
        _poll_ipmap_at=0.0,
        _poll_ipmap_lock=threading.Lock(),
    )
    resolve = ResearchController.resolve_domain_by_ip.__get__(ctl)
    resolve("10.177.0.7")
    resolve("10.177.0.7")  # within the 2s window -> no rescan
    assert scans["n"] == 1


def _first_matching_route(path, method):
    """The route FastAPI/Starlette would dispatch `method path` to (registration order = match
    order). Returns the matched route's endpoint __name__, or None."""
    from starlette.routing import Match

    import rvmc.api as api

    scope = {"type": "http", "method": method, "path": path, "headers": []}
    for route in api.app.routes:
        match, _ = route.matches(scope)
        if match == Match.FULL:
            return route.endpoint.__name__
    return None


def test_domainless_poll_url_resolves_to_srcip_handler_not_domain_capture():
    """REGRESSION (2026-07-31): the bakeable RVMC_AGENT_POLL=1 guest polls the FIXED domain-less
    URL /agent/poll/next. If the parametric /agent/{domain}/next is registered first it captures
    this as domain="poll" and runs _poll_auth (token REQUIRED) -> 403 on every token-less guest.
    The literal poll routes MUST win, dispatching to the src-ip handler (token optional)."""
    assert _first_matching_route("/agent/poll/next", "GET") == "agent_poll_next_srcip"
    assert _first_matching_route("/agent/poll/result", "POST") == "agent_poll_result_srcip"
    # a real domain still reaches the parametric handler
    assert _first_matching_route("/agent/rvmc-foo-1/next", "GET") == "agent_poll_next"


def test_poll_auth_srcip_token_optional_but_enforced_when_set(monkeypatch):
    import rvmc.api as api

    # no secret configured => any request allowed (source IP + firewall is the gate)
    monkeypatch.setattr(api, "config", types.SimpleNamespace(agent_tcp_token=""))
    api._poll_auth_srcip("")  # no raise
    # secret configured => must match
    monkeypatch.setattr(api, "config", types.SimpleNamespace(agent_tcp_token="s3cret"))
    api._poll_auth_srcip("s3cret")  # ok
    with pytest.raises(api.HTTPException):
        api._poll_auth_srcip("wrong")
