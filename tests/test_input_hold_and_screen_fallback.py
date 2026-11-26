"""Clicks reach poll-per-frame guests (press and release in separate batches, held), and a
mac9 screenshot falls back to the hypervisor screendump when the in-guest agent starves."""

import types

import rvmc.controller as ctlmod
from rvmc.controller import ResearchController


def _ctl(sent):
    c = object.__new__(ResearchController)
    c.registry = types.SimpleNamespace(
        get_instance=lambda iid: types.SimpleNamespace(domain_name="d")
    )
    c._send_input_events = lambda inst, events: sent.append(events) or {"ok": True, "error": None}
    return c


def test_click_press_and_release_are_separate_batches(monkeypatch):
    sleeps = []
    monkeypatch.setattr(ctlmod.time, "sleep", sleeps.append)
    sent = []
    _ctl(sent).pointer_input("i", dx=5, click="left")
    assert [e["data"].get("down") for e in sent[0] if e["type"] == "btn"] == [True]
    assert [e["data"]["down"] for e in sent[1]] == [False]
    assert sleeps == [ctlmod._CLICK_HOLD_S]


def test_move_only_sends_one_batch(monkeypatch):
    monkeypatch.setattr(ctlmod.time, "sleep", lambda s: None)
    sent = []
    _ctl(sent).pointer_input("i", dx=5)
    assert len(sent) == 1


def test_mac9_screenshot_falls_back_to_screendump():
    c = object.__new__(ResearchController)
    be = types.SimpleNamespace(screenshot=lambda: b"PNG-from-hypervisor")
    c._be = lambda iid: (types.SimpleNamespace(), be)
    c._is_mac9 = lambda inst: True

    assert c.screenshot("i") == b"PNG-from-hypervisor"
