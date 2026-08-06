"""The uniform agent backend: EVERY OS (x86 vioser/TCP, legacy-TCP, mac9 HTTP) goes through
the SAME guest_call control structure — pull (via _pull_once) -> retry -> poll fallback -> raise.
Previously mac9 branched out entirely (no retry, no poll, no dedup); now it's one control flow.
"""

from __future__ import annotations

import types

import pytest

from rvmc.controller import ResearchController
from rvmc.guest_bridge import GuestTransportError


def _mac9_ctl(monkeypatch, *, mac_result=None, mac_exc=None, poll_result=None, poll_enabled=False):
    seen = {"mac_calls": 0, "mac_tool": None, "poll_calls": 0}

    def mac9_guest_call(iid, tool, *, _timeout=20, **args):
        seen["mac_calls"] += 1
        seen["mac_tool"] = tool
        if mac_exc is not None:
            raise mac_exc
        return mac_result

    class _PQ:
        def call(self, domain, name, arguments, *, timeout, client_req_id=None):
            seen["poll_calls"] += 1
            return poll_result

    ctl = types.SimpleNamespace(
        registry=types.SimpleNamespace(
            get_instance=lambda iid: types.SimpleNamespace(id=iid, domain_name="dom")
        ),
        _is_mac9=lambda inst: True,
        _MAC9_TOOL_MAP=ResearchController._MAC9_TOOL_MAP,
        _READ_TOOLS=ResearchController._READ_TOOLS,
        mac9_guest_call=mac9_guest_call,
        poll_queue=_PQ(),
        config=types.SimpleNamespace(
            guest_call_max_attempts=1,
            guest_call_retry_backoff=0.0,
            poll_rung_fallback_enable=poll_enabled,
        ),
    )
    ctl._mac9_translate = ResearchController._mac9_translate.__get__(ctl)
    ctl._pull_once = ResearchController._pull_once.__get__(ctl)
    ctl._poll_rung_call = ResearchController._poll_rung_call.__get__(ctl)
    return ResearchController.guest_call.__get__(ctl), seen


def test_mac9_flows_through_the_uniform_pull(monkeypatch):
    call, seen = _mac9_ctl(monkeypatch, mac_result={"result": {"agent": "0.4.0-mac9"}})
    assert call("i1", "system_info") == {"result": {"agent": "0.4.0-mac9"}}
    assert seen["mac_calls"] == 1


def test_mac9_translates_run_shell_to_exec(monkeypatch):
    call, seen = _mac9_ctl(monkeypatch, mac_result={"result": "ok"})
    call("i1", "run_shell", command="ls")
    assert seen["mac_tool"] == "exec"  # the mac9 tool-name map applies inside _pull_once


def test_mac9_transport_failure_falls_to_poll_rung(monkeypatch):
    # a mac9 HTTP transport failure now hits the SAME poll fallback as every other OS
    call, seen = _mac9_ctl(
        monkeypatch,
        mac_exc=GuestTransportError("mac9 unreachable", reached_guest=False),
        poll_result={"content": [{"type": "text", "text": '"pong"'}], "isError": False},
        poll_enabled=True,
    )
    assert call("i1", "ping") == {"result": "pong"}
    assert seen["mac_calls"] == 1 and seen["poll_calls"] == 1


def test_mac9_transport_failure_raises_when_poll_off(monkeypatch):
    call, seen = _mac9_ctl(
        monkeypatch, mac_exc=GuestTransportError("mac9 unreachable", reached_guest=False)
    )
    with pytest.raises(GuestTransportError):
        call("i1", "ping")
    assert seen["poll_calls"] == 0
