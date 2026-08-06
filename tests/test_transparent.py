"""The transparent raw-socket :80 intercept: origin-form → absolute-URI rewrite, the trusted
``X-RVMC-Pid`` hint injection, and the router-vs-wbc relay decision driven by ``router_primary``.

The relay itself is monkeypatched to a recorder so the tests assert WHERE the request would go
and WHAT head it carries, with no real upstream socket / iptables.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import types

import pytest

from rvmc import transparent
from rvmc.transparent import TransparentIntercept, inject_pid_hint, rewrite_request


def test_rewrite_request_origin_to_absolute():
    head = b"GET /scripts/x.php?a=1 HTTP/1.0\r\nHost: art.example\r\nUser-Agent: Director"
    out = rewrite_request(head)
    assert out is not None
    new_head, host = out
    assert new_head.startswith(b"GET http://art.example/scripts/x.php?a=1 HTTP/1.0\r\n")
    assert host == "art.example"


def test_rewrite_request_needs_host_header():
    assert rewrite_request(b"GET /x HTTP/1.0\r\nUser-Agent: y") is None


def test_inject_pid_hint_appends_trusted_header():
    head = b"GET http://h/x HTTP/1.0\r\nHost: h"
    out = inject_pid_hint(head, "p9")
    assert b"\r\nX-RVMC-Pid: p9" in out
    assert out.startswith(b"GET http://h/x HTTP/1.0\r\n")


def test_inject_pid_hint_strips_guest_forged_copy():
    # a guest that smuggles its own X-RVMC-Pid must not survive — we drop it, then add ours
    head = b"GET http://h/x HTTP/1.0\r\nHost: h\r\nX-RVMC-Pid: attacker"
    out = inject_pid_hint(head, "real")
    assert b"attacker" not in out
    assert out.count(b"X-RVMC-Pid:") == 1
    assert b"X-RVMC-Pid: real" in out


def _cfg(**over):
    base = dict(
        wbc_transparent_enable=True,
        wbc_guest_gateway="127.0.0.1",
        wbc_transparent_port=0,
        wbc_transparent_ports=["80"],
        wbc_transparent_connect_timeout=5.0,
        router_primary=False,
        router_gateway_enable=True,
        router_gateway_port=28080,
    )
    base.update(over)
    return types.SimpleNamespace(**base)


@pytest.fixture()
def relay_recorder(monkeypatch):
    """Capture every _Handler._relay call + an Event fired when one lands."""
    calls: list[dict] = []
    got = threading.Event()

    def fake_relay(self, new_head, leftover, upstream, timeout, *, source_ip=None):
        calls.append(
            {"head": new_head, "upstream": upstream, "source_ip": source_ip, "timeout": timeout}
        )
        got.set()

    monkeypatch.setattr(transparent._Handler, "_relay", fake_relay)
    return calls, got


def _serve(ic, monkeypatch):
    monkeypatch.setattr(ic, "_ensure_input_accept", lambda: {"ok": True, "action": "skipped"})
    ic.serve()
    return ic


def _send_origin_request(port, path="/index.html", host="art.example"):
    req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(req.encode())
        with contextlib.suppress(OSError):
            s.recv(64)  # handler returns after the (faked) relay; EOF/close is fine


def test_router_primary_relays_to_router_with_pid_hint(relay_recorder, monkeypatch):
    calls, got = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=True, router_gateway_port=28081),
        resolve_project=lambda ip, dest=None: "p7",
        upstream_for=lambda pid: ("wbc-should-not-be-used", 9999),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
        assert got.wait(5)
    finally:
        ic.stop()
    assert len(calls) == 1
    c = calls[0]
    assert c["upstream"] == ("127.0.0.1", 28081)  # the router, not wbc
    assert c["source_ip"] == "127.0.0.1"  # trusted local origin so the router honours the hint
    assert b"X-RVMC-Pid: p7" in c["head"]


def test_wbc_path_unchanged_when_router_off(relay_recorder, monkeypatch):
    calls, got = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=False),
        resolve_project=lambda ip, dest=None: "p7",
        upstream_for=lambda pid: ("wbc-host", 9999),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
        assert got.wait(5)
    finally:
        ic.stop()
    assert len(calls) == 1
    c = calls[0]
    assert c["upstream"] == ("wbc-host", 9999)  # straight to wbc
    assert c["source_ip"] is None
    assert b"X-RVMC-Pid" not in c["head"]  # no hint on the wbc path


def test_unmapped_guest_never_relays(relay_recorder, monkeypatch):
    calls, _ = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=True),
        resolve_project=lambda ip, dest=None: None,  # fail closed
        upstream_for=lambda pid: ("x", 1),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
    finally:
        ic.stop()
    assert calls == []


def test_router_primary_off_when_gateway_disabled():
    ic = TransparentIntercept(
        _cfg(router_primary=True, router_gateway_enable=False),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
    )
    assert ic.router_primary is False  # both flags required; disabled gateway wins
