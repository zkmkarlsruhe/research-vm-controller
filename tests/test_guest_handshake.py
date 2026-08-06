r"""Host-side wire-protocol handshake gating (rvmc/guest_bridge.guest_handshake).

Drives the handshake against a fake in-process agent over a real TCP socket (the same
endpoint shape guest_call uses for raw-TCP guests), covering the compatibility matrix the
migration needs: a current agent (protocol 1 -> "ok"), a legacy pre-handshake agent (no
rvmcProtocol -> "legacy", tolerated), a newer agent (protocol 2 -> "newer", forward-compat),
and a below-floor agent (-> GuestProtocolError once the host raises its minimum).
"""

from __future__ import annotations

import json
import socketserver
import threading

import pytest

from rvmc import guest_bridge as gb


class _FakeAgent(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    proto = 1  # rvmcProtocol to advertise; None = legacy (omit the field)
    version = "0.4.0"


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        if not line:
            return
        msg = json.loads(line)
        mid = msg.get("id")
        srv: _FakeAgent = self.server  # type: ignore[assignment]
        if msg.get("method") == "initialize":
            info = {"name": "rvmc-agent", "version": srv.version}
            result = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": info}
            if srv.proto is not None:
                result["rvmcProtocol"] = srv.proto
                info["rvmcProtocol"] = srv.proto
            resp = {"jsonrpc": "2.0", "id": mid, "result": result}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"content": [{"type": "text", "text": "{}"}]},
            }
        self.wfile.write((json.dumps(resp) + "\n").encode())


@pytest.fixture()
def fake_agent():
    def _make(proto=1, version="0.4.0"):
        srv = _FakeAgent(("127.0.0.1", 0), _Handler)
        srv.proto = proto
        srv.version = version
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        host, port = srv.server_address
        return srv, (host, port)

    made = []

    def factory(**kw):
        srv, ep = _make(**kw)
        made.append(srv)
        return ep

    yield factory
    for srv in made:
        srv.shutdown()


def test_current_agent_is_ok(fake_agent):
    ep = fake_agent(proto=1, version="0.4.0")
    hs = gb.guest_handshake(ep, force=True)
    assert hs["compat"] == "ok"
    assert hs["protocol"] == 1
    assert hs["agent_version"] == "0.4.0"


def test_legacy_agent_tolerated(fake_agent):
    ep = fake_agent(proto=None, version="0.3.3")
    hs = gb.guest_handshake(ep, force=True)
    assert hs["compat"] == "legacy"
    assert hs["protocol"] == 0


def test_newer_agent_forward_compat(fake_agent):
    ep = fake_agent(proto=2, version="0.5.0")
    hs = gb.guest_handshake(ep, force=True)
    assert hs["compat"] == "newer"
    assert hs["protocol"] == 2


def test_below_floor_raises(fake_agent, monkeypatch):
    monkeypatch.setattr(gb, "HOST_MIN_AGENT_PROTOCOL", 2)
    ep = fake_agent(proto=1, version="0.4.0")
    with pytest.raises(gb.GuestProtocolError):
        gb.guest_handshake(ep, force=True)


def test_handshake_is_cached(fake_agent):
    ep = fake_agent(proto=1)
    a = gb.guest_handshake(ep, force=True)
    # mutate the cache and confirm a non-forced call returns the memo
    gb._HANDSHAKE_CACHE[ep] = {**a, "compat": "sentinel"}
    b = gb.guest_handshake(ep)
    assert b["compat"] == "sentinel"
    gb.forget_handshake(ep)
    assert ep not in gb._HANDSHAKE_CACHE
