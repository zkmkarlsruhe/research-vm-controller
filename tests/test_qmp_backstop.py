"""QMP backstop: the ultimate rung that drives the guest via the hypervisor (screendump /
sendkey / reset) when BOTH agent transports are dead — independent of the in-guest agent.
"""

from __future__ import annotations

import types

import pytest

from rvmc.controller import ResearchController


class _FakeBackend:
    def __init__(self):
        self.reset_called = False
        self.keys_sent: list[str] | None = None

    def screenshot(self, screen: int = 0) -> bytes:
        return b"PNGDATA"

    def send_key(self, keys):
        self.keys_sent = list(keys)

    def reset(self):
        self.reset_called = True


def _ctl():
    be = _FakeBackend()
    ctl = types.SimpleNamespace(_be=lambda iid: (types.SimpleNamespace(id=iid), be))
    backstop = ResearchController.qmp_backstop.__get__(ctl)
    return backstop, be


def test_screendump_returns_framebuffer_without_the_agent():
    backstop, _ = _ctl()
    out = backstop("i1", "screendump")
    assert out["action"] == "screendump" and out["image_b64"]  # base64 of PNGDATA


def test_sendkey_drives_input_via_hypervisor():
    backstop, be = _ctl()
    out = backstop("i1", "sendkey", keys=["alt", "F4"])
    assert out["keys"] == ["alt", "F4"] and be.keys_sent == ["alt", "F4"]


def test_reset_requires_confirm():
    backstop, be = _ctl()
    out = backstop("i1", "reset")  # no confirm
    assert out["ok"] is False and be.reset_called is False
    out2 = backstop("i1", "reset", confirm=True)
    assert out2["ok"] is True and be.reset_called is True


def test_unknown_action_raises():
    backstop, _ = _ctl()
    with pytest.raises(ValueError, match="unknown qmp_backstop action"):
        backstop("i1", "nope")


def test_status_advertises_qmp_backstop():
    ctl = types.SimpleNamespace(_transport_selectors={}, _health_pollers={})
    status = ResearchController.agent_transport_status.__get__(ctl)
    assert status("i1")["qmp_backstop"] is True  # always available while the domain runs
