"""The front-door router gateway: an absolute-form HTTP proxy request becomes a Flow, is
routed through the project's Router, and the outcome is written back as an HTTP response.
Driven over a real socket against a fake router (no iptables, no controller).
"""

from __future__ import annotations

import socket
import types
import urllib.parse

import pytest
from vmctl_core.plugins.runtime import PluginResponse
from vmctl_core.router import Handled, Router, Terminal

from rvmc.router_gateway import RouterGateway

_HOST = "192.168.29.29"


class _StaticRung:
    name = "test"

    def __init__(self, outcome, host=_HOST):
        self.outcome = outcome
        self.host = host
        self.seen = None

    def can_handle(self, flow):
        return flow.dst_host == self.host

    def handle(self, flow):
        self.seen = flow
        return self.outcome


@pytest.fixture()
def gateway_factory(monkeypatch):
    made = []

    def make(rung, resolve="p", trusted=None):
        gw = RouterGateway(
            bind_ip="127.0.0.1",
            port=0,
            config=types.SimpleNamespace(),
            resolve_pid=lambda ip, dest=None: resolve,
            router_for=lambda pid: Router(rungs=[rung]) if rung is not None else Router(rungs=[]),
            trusted_hint_origins=trusted,
        )
        # skip the iptables INPUT ACCEPT in tests (localhost has no DROP policy)
        monkeypatch.setattr(gw, "_ensure_input_accept", lambda: {"ok": True, "action": "skipped"})
        gw.serve()
        made.append(gw)
        return gw

    yield make
    for gw in made:
        gw.stop()


def _proxy(port, url, method="GET", body=b"", headers=None):
    host = urllib.parse.urlsplit(url).hostname
    req = f"{method} {url} HTTP/1.1\r\nHost: {host}\r\n"
    for k, v in (headers or {}).items():
        req += f"{k}: {v}\r\n"
    if body:
        req += f"Content-Length: {len(body)}\r\n"
    req += "Connection: close\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(req.encode() + body)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    return status, payload, head


def test_handled_response_written_back(gateway_factory):
    rung = _StaticRung(
        Handled(PluginResponse(body=b"served", content_type="application/xml", status=200))
    )
    gw = gateway_factory(rung)
    status, payload, head = _proxy(gw.port, f"http://{_HOST}/scripts/xml.php?m=news&q=zkm")
    assert status == 200
    assert payload == b"served"
    assert b"application/xml" in head
    assert rung.seen.path == "/scripts/xml.php?m=news&q=zkm"


def test_post_body_forwarded(gateway_factory):
    rung = _StaticRung(Handled(PluginResponse(body=b"ok")))
    gw = gateway_factory(rung)
    status, _, _ = _proxy(gw.port, f"http://{_HOST}/writeLog.php", method="POST", body=b"payload")
    assert status == 200
    assert rung.seen.method == "POST"
    assert rung.seen.body == b"payload"


def test_terminal_is_status_no_body(gateway_factory):
    gw = gateway_factory(_StaticRung(Terminal(status=404)))
    status, payload, _ = _proxy(gw.port, f"http://{_HOST}/nope")
    assert status == 404
    assert payload == b""


def test_ladder_miss_is_502(gateway_factory):
    # rung declines the host -> ladder miss -> 502
    gw = gateway_factory(_StaticRung(Handled(PluginResponse(b"x")), host="other"))
    status, _, _ = _proxy(gw.port, f"http://{_HOST}/x")
    assert status == 502


def test_unknown_guest_is_403(gateway_factory):
    gw = gateway_factory(_StaticRung(Handled(PluginResponse(b"x"))), resolve=None)
    status, _, _ = _proxy(gw.port, f"http://{_HOST}/x")
    assert status == 403


def test_connect_rejected(gateway_factory):
    gw = gateway_factory(_StaticRung(Handled(PluginResponse(b"x"))))
    with socket.create_connection(("127.0.0.1", gw.port), timeout=5) as s:
        s.sendall(b"CONNECT 192.168.29.29:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        data = s.recv(4096)
    assert b" 501 " in data


# --- X-RVMC-Pid trusted-hint door (the raw-socket transparent relay) ----------


def test_trusted_pid_hint_used_when_source_ip_unresolved(gateway_factory):
    # the transparent raw-socket relay comes from the gateway/loopback (trusted) and
    # asserts the pid it knows; source-IP resolution returns None (the relay's own IP
    # isn't a guest), so the hint is the ONLY thing that yields a pid.
    rung = _StaticRung(Handled(PluginResponse(b"served")))
    gw = gateway_factory(rung, resolve=None, trusted={"127.0.0.1"})
    status, payload, _ = _proxy(gw.port, f"http://{_HOST}/x", headers={"X-RVMC-Pid": "p42"})
    assert status == 200
    assert payload == b"served"


def test_pid_hint_rejected_from_untrusted_guest_origin(gateway_factory):
    # loopback is NOT in the trusted set here → a guest that forges the header is ignored,
    # we fall back to source-IP resolution (None) → 403. A guest can't name its own project.
    rung = _StaticRung(Handled(PluginResponse(b"served")))
    gw = gateway_factory(rung, resolve=None, trusted={"192.168.122.1"})
    status, _, _ = _proxy(gw.port, f"http://{_HOST}/x", headers={"X-RVMC-Pid": "p42"})
    assert status == 403


def test_trusted_pid_hint_overrides_source_ip(monkeypatch):
    seen: list[str] = []
    rung = _StaticRung(Handled(PluginResponse(b"served")))

    def router_for(pid):
        seen.append(pid)
        return Router(rungs=[rung])

    gw = RouterGateway(
        bind_ip="127.0.0.1",
        port=0,
        config=types.SimpleNamespace(),
        resolve_pid=lambda ip, dest=None: "from-source-ip",
        router_for=router_for,
        trusted_hint_origins={"127.0.0.1"},
    )
    monkeypatch.setattr(gw, "_ensure_input_accept", lambda: {"ok": True, "action": "skipped"})
    gw.serve()
    try:
        status, payload, _ = _proxy(
            gw.port, f"http://{_HOST}/x", headers={"X-RVMC-Pid": "hinted-pid"}
        )
    finally:
        gw.stop()
    assert status == 200
    assert payload == b"served"
    assert seen == ["hinted-pid"]  # the trusted hint won, not resolve_pid's source-IP answer
