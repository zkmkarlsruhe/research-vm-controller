"""Mutation-safe guest_call: a stable client_req_id threaded to the agent + a retry policy
that re-issues a READ on any transport failure and a MUTATION only when the guest was
definitely not reached — so a transport switch never loses OR double-applies a mutation.
"""

from __future__ import annotations

import types

import pytest

import rvmc.guest_bridge as gb
from rvmc.controller import ResearchController
from rvmc.guest_bridge import GuestTransportError


# --- guest_bridge: client_req_id threading + reached_guest ---------------------
class _FakeSock:
    def __init__(self, reply: bytes):
        self._reply = reply
        self.written = b""

    def makefile(self, mode):
        sock = self

        class _F:
            def write(self, b):
                sock.written += b

            def flush(self):
                pass

            def readline(self):
                return sock._reply

        return _F()

    def close(self):
        pass


def test_guest_rpc_threads_client_req_id_into_frame(monkeypatch):
    import json

    sock = _FakeSock((json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}) + "\n").encode())
    monkeypatch.setattr(gb, "_connect", lambda ep, t: sock)
    gb.guest_rpc("/x.sock", "tools/call", {"name": "reg_write"}, client_req_id="abc123")
    sent = json.loads(sock.written.decode())
    assert sent["client_req_id"] == "abc123"  # top-level, sibling to method/params


def test_guest_rpc_omits_client_req_id_when_none(monkeypatch):
    import json

    sock = _FakeSock((json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}) + "\n").encode())
    monkeypatch.setattr(gb, "_connect", lambda ep, t: sock)
    gb.guest_rpc("/x.sock", "ping", None)
    assert "client_req_id" not in json.loads(sock.written.decode())  # legacy wire unchanged


def test_connect_failure_marks_guest_not_reached(monkeypatch):
    def _boom(ep, t):
        raise ConnectionRefusedError("nope")

    monkeypatch.setattr(gb, "_connect", _boom)
    with pytest.raises(GuestTransportError) as ei:
        gb.guest_rpc("/x.sock", "ping")
    assert ei.value.reached_guest is False


def test_no_response_marks_guest_reached(monkeypatch):
    monkeypatch.setattr(gb, "_connect", lambda ep, t: _FakeSock(b""))  # empty read
    with pytest.raises(GuestTransportError) as ei:
        gb.guest_rpc("/x.sock", "ping")
    assert ei.value.reached_guest is True  # may have executed — not safe to blind-retry a mutation


# --- controller.guest_call retry policy ---------------------------------------
def _ctl(monkeypatch, outcomes):
    """A minimal stand-in binding the real guest_call. `outcomes` is a list of either an
    Exception (raise) or a dict (return); consumed one per attempt. Records every call's
    client_req_id so we can assert the SAME id is reused across retries."""
    seen = {"crids": [], "calls": 0}

    def fake_gc(endpoint, tool, *, rpc_timeout, client_req_id=None, **args):
        seen["crids"].append(client_req_id)
        o = outcomes[seen["calls"]]
        seen["calls"] += 1
        if isinstance(o, Exception):
            raise o
        return o

    monkeypatch.setattr(gb, "guest_call", fake_gc)
    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(get_instance=lambda iid: types.SimpleNamespace(id=iid)),
        _is_mac9=lambda inst: False,
        _agent_endpoint=lambda inst: "/ep.sock",
        _READ_TOOLS=ResearchController._READ_TOOLS,
        # poll rung wired but DISABLED here: this file pins the pull-RETRY policy; the poll-rung
        # re-issue policy (incl. the dedup-capable mutation path) is pinned in test_poll_rung_fallback.
        poll_queue=types.SimpleNamespace(call=lambda *a, **k: None),
        config=types.SimpleNamespace(
            guest_call_max_attempts=2,
            guest_call_retry_backoff=0.0,
            poll_rung_fallback_enable=False,
        ),
    )
    ctl._pull_once = ResearchController._pull_once.__get__(ctl)
    ctl._poll_rung_call = ResearchController._poll_rung_call.__get__(ctl)
    call = ResearchController.guest_call.__get__(ctl)
    return call, seen


def test_read_retries_on_timeout_and_reuses_crid(monkeypatch):
    call, seen = _ctl(
        monkeypatch,
        [GuestTransportError("timeout", reached_guest=True), {"result": "ok"}],
    )
    assert call("i1", "system_info") == {"result": "ok"}  # a READ retried past a timeout
    assert seen["calls"] == 2
    assert seen["crids"][0] == seen["crids"][1] and seen["crids"][0]  # same stable id reused


def test_mutation_not_retried_on_timeout(monkeypatch):
    call, seen = _ctl(monkeypatch, [GuestTransportError("timeout", reached_guest=True)])
    with pytest.raises(GuestTransportError):
        call("i1", "reg_write", key="k")  # a MUTATION that MAY have run is NOT auto-repeated
    assert seen["calls"] == 1


def test_mutation_retried_when_guest_not_reached(monkeypatch):
    call, seen = _ctl(
        monkeypatch,
        [GuestTransportError("connect fail", reached_guest=False), {"result": "done"}],
    )
    assert call("i1", "reg_write", key="k") == {"result": "done"}  # never reached => safe re-issue
    assert seen["calls"] == 2
    assert seen["crids"][0] == seen["crids"][1]


def test_tool_error_is_not_retried(monkeypatch):
    from rvmc.guest_bridge import GuestAgentError

    call, seen = _ctl(monkeypatch, [GuestAgentError("tool blew up")])
    with pytest.raises(GuestAgentError):
        call("i1", "system_info")  # a tool-level error (not transport) never retries
    assert seen["calls"] == 1
