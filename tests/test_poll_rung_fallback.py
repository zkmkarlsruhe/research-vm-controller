"""guest_call's last-resort OUTBOUND poll-rung fallback: when the inbound transports are
exhausted (and the call is safe to re-issue), fall to poll_queue.call over the guest's dial-out
rung, carrying the same client_req_id so the agent dedup keeps a mutation safe. Gated OFF by
default (needs a guest poll client, delivered by a rebake).
"""

from __future__ import annotations

import types

import pytest

import rvmc.guest_bridge as gb
from rvmc.controller import ResearchController
from rvmc.guest_bridge import GuestAgentError, GuestTransportError, unwrap_tool_result


# --- the shared unwrap helper (used by both the vioser/TCP path and the poll rung) ---
def test_unwrap_text_result():
    res = {"content": [{"type": "text", "text": '{"ok": true}'}], "isError": False}
    assert unwrap_tool_result(res) == {"result": {"ok": True}}


def test_unwrap_image_result():
    res = {"content": [{"type": "image", "data": "QUJD", "mimeType": "image/png"}]}
    assert unwrap_tool_result(res) == {"image_b64": "QUJD", "mime": "image/png"}


def test_unwrap_tool_error_raises():
    with pytest.raises(GuestAgentError, match="boom"):
        unwrap_tool_result({"content": [{"type": "text", "text": "boom"}], "isError": True})


# --- controller.guest_call poll fallback ---------------------------------------
def _ctl(monkeypatch, *, transport_exc, poll_result, poll_enabled, is_mac9=False):
    seen = {"poll_calls": 0, "poll_crid": None}

    def fake_gc(endpoint, tool, *, rpc_timeout, client_req_id=None, **args):
        raise transport_exc  # every inbound transport attempt fails

    class _PQ:
        def call(self, domain, name, arguments, *, timeout, client_req_id=None):
            seen["poll_calls"] += 1
            seen["poll_crid"] = client_req_id
            return poll_result

    monkeypatch.setattr(gb, "guest_call", fake_gc)
    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(
            get_instance=lambda iid: types.SimpleNamespace(id=iid, domain_name="dom")
        ),
        _is_mac9=lambda inst: is_mac9,
        _agent_endpoint=lambda inst: "/ep.sock",
        _MAC9_TOOL_MAP=ResearchController._MAC9_TOOL_MAP,
        mac9_guest_call=lambda iid, tool, _timeout=None, **a: (_ for _ in ()).throw(transport_exc),
        _READ_TOOLS=ResearchController._READ_TOOLS,
        poll_queue=_PQ(),
        config=types.SimpleNamespace(
            guest_call_max_attempts=1,
            guest_call_retry_backoff=0.0,
            poll_rung_fallback_enable=poll_enabled,
        ),
    )
    # bind the methods under test
    ctl._mac9_translate = ResearchController._mac9_translate.__get__(ctl)
    ctl._poll_rung_call = ResearchController._poll_rung_call.__get__(ctl)
    ctl._pull_once = ResearchController._pull_once.__get__(ctl)
    call = ResearchController.guest_call.__get__(ctl)
    return call, seen


def test_falls_to_poll_rung_when_transports_dead(monkeypatch):
    call, seen = _ctl(
        monkeypatch,
        transport_exc=GuestTransportError("wedged", reached_guest=False),
        poll_result={"content": [{"type": "text", "text": '"pong"'}], "isError": False},
        poll_enabled=True,
    )
    assert call("i1", "reg_write", key="k") == {"result": "pong"}  # served over the poll rung
    assert seen["poll_calls"] == 1 and seen["poll_crid"]  # crid carried for dedup


def test_poll_rung_off_raises_transport_error(monkeypatch):
    call, seen = _ctl(
        monkeypatch,
        transport_exc=GuestTransportError("wedged", reached_guest=False),
        poll_result={"content": [{"type": "text", "text": '"pong"'}]},
        poll_enabled=False,
    )
    with pytest.raises(GuestTransportError):
        call("i1", "system_info")
    assert seen["poll_calls"] == 0  # disabled => never attempted


def test_poll_rung_timeout_raises_transport_error(monkeypatch):
    call, seen = _ctl(
        monkeypatch,
        transport_exc=GuestTransportError("wedged", reached_guest=False),
        poll_result=None,  # no guest poll client answered
        poll_enabled=True,
    )
    with pytest.raises(GuestTransportError):
        call("i1", "system_info")
    assert seen["poll_calls"] == 1


def test_mutation_on_timeout_polls_on_dedup_capable_tier(monkeypatch):
    # a MUTATION whose inbound attempt TIMED OUT (ambiguous) on a NON-mac9 tier is re-issued to
    # the poll rung: the NDJSON forks' client_req_id dedup makes a completed-but-lost call return
    # the cached result instead of double-applying. This is the fix for single-transport
    # legacy-TCP (snowleopard/tiger/win2000/98) mutation wedge-rescue.
    call, seen = _ctl(
        monkeypatch,
        transport_exc=GuestTransportError("timeout", reached_guest=True),
        poll_result={"content": [{"type": "text", "text": '"x"'}], "isError": False},
        poll_enabled=True,
    )
    assert call("i1", "reg_write", key="k") == {"result": "x"}
    assert seen["poll_calls"] == 1 and seen["poll_crid"]  # re-issued with the same crid


def test_mutation_on_timeout_skips_poll_for_mac9(monkeypatch):
    # mac9 (0.5.0 HTTP, NO client_req_id dedup) stays STRICT: a mutation that may have executed
    # (timeout) must NOT be re-issued to the poll rung — that could double-apply.
    call, seen = _ctl(
        monkeypatch,
        transport_exc=GuestTransportError("timeout", reached_guest=True),
        poll_result={"content": [{"type": "text", "text": '"x"'}]},
        poll_enabled=True,
        is_mac9=True,
    )
    with pytest.raises(GuestTransportError):
        call("i1", "reg_write", key="k")
    assert seen["poll_calls"] == 0  # not safe on mac9 => poll not attempted


def test_poll_rung_applies_mac9_tool_map(monkeypatch):
    """REGRESSION: the poll rung must translate a uniform tool to mac9's naming (run_shell->exec,
    command->code, drop timeout) the same way _pull_once does — else a mac9 clone that polls a
    raw `run_shell` answers 'unknown tool'. Pins parity between the pull path and the poll rung."""
    seen = {"name": None, "args": None}

    def fake_gc(endpoint, tool, *, rpc_timeout, client_req_id=None, **args):
        raise GuestTransportError("wedged", reached_guest=False)

    class _PQ:
        def call(self, domain, name, arguments, *, timeout, client_req_id=None):
            seen["name"] = name
            seen["args"] = arguments
            return {"content": [{"type": "text", "text": '"ok"'}], "isError": False}

    monkeypatch.setattr(gb, "guest_call", fake_gc)
    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(
            get_instance=lambda iid: types.SimpleNamespace(id=iid, domain_name="dom")
        ),
        _is_mac9=lambda inst: True,
        _agent_endpoint=lambda inst: "/ep.sock",
        _MAC9_TOOL_MAP=ResearchController._MAC9_TOOL_MAP,
        mac9_guest_call=lambda iid, tool, _timeout=None, **a: (_ for _ in ()).throw(
            GuestTransportError("cannot reach mac9", reached_guest=False)
        ),
        _READ_TOOLS=ResearchController._READ_TOOLS,
        poll_queue=_PQ(),
        config=types.SimpleNamespace(
            guest_call_max_attempts=1, guest_call_retry_backoff=0.0, poll_rung_fallback_enable=True
        ),
    )
    ctl._mac9_translate = ResearchController._mac9_translate.__get__(ctl)
    ctl._poll_rung_call = ResearchController._poll_rung_call.__get__(ctl)
    ctl._pull_once = ResearchController._pull_once.__get__(ctl)
    call = ResearchController.guest_call.__get__(ctl)
    # run_shell is a mutation reached over a CONNECT failure (reached_guest=False) => poll-reissued
    call("i1", "run_shell", command="echo hi")
    assert seen["name"] == "exec"  # translated, not the raw x86 name
    assert seen["args"].get("code") == "echo hi" and "command" not in seen["args"]


# --- Fix A: tcp_helper transport errors surface as GuestTransportError, not a tool error ------
def test_tcp_helper_cannot_reach_maps_to_transport_error_not_reached():
    """The tcp_helper synthesizes a -32000 JSON-RPC error when it can't reach the guest TCP
    agent. guest_call must surface that as GuestTransportError (so the poll rung catches it),
    with reached_guest=False for a connect failure (definitely-not-executed)."""
    import rvmc.guest_bridge as gbmod

    def fake_rpc(endpoint, method, params=None, timeout=30.0, *, client_req_id=None):
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32000,
                "message": "tcp helper: cannot reach guest 10.177.0.5:9009: timed out",
            },
        }

    orig = gbmod.guest_rpc
    gbmod.guest_rpc = fake_rpc
    try:
        with pytest.raises(GuestTransportError) as ei:
            gbmod.guest_call(("10.177.0.5", 9009), "reg_write", key="k")
        assert ei.value.reached_guest is False
    finally:
        gbmod.guest_rpc = orig


def test_tcp_helper_no_response_is_transport_error_reached():
    """A post-connect 'guest gave no response' is ambiguous (the guest MAY have executed) ->
    transport error but reached_guest=True (re-issued only for reads / dedup-capable tiers)."""
    import rvmc.guest_bridge as gbmod

    def fake_rpc(endpoint, method, params=None, timeout=30.0, *, client_req_id=None):
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32000, "message": "tcp helper: guest gave no response"},
        }

    orig = gbmod.guest_rpc
    gbmod.guest_rpc = fake_rpc
    try:
        with pytest.raises(GuestTransportError) as ei:
            gbmod.guest_call(("10.177.0.5", 9009), "read_file", path="c:/x")
        assert ei.value.reached_guest is True
    finally:
        gbmod.guest_rpc = orig


def test_real_agent_tool_error_stays_agent_error():
    """A genuine agent-side error (no 'tcp helper:' prefix) must stay a GuestAgentError, not be
    misclassified as a transport failure and wrongly re-issued."""
    import rvmc.guest_bridge as gbmod

    def fake_rpc(endpoint, method, params=None, timeout=30.0, *, client_req_id=None):
        return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "unknown tool"}}

    orig = gbmod.guest_rpc
    gbmod.guest_rpc = fake_rpc
    try:
        with pytest.raises(GuestAgentError) as ei:
            gbmod.guest_call(("10.177.0.5", 9009), "bogus")
        assert not isinstance(ei.value, GuestTransportError)
    finally:
        gbmod.guest_rpc = orig
