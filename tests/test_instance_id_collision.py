"""A 6-hex instance id can repeat; the registry's plain dict assignment would overwrite the
older record and orphan its running domain. start_instance draws a fresh id (one retry) and
registration refuses an id that is already held."""

from __future__ import annotations

import types

import pytest

import rvmc.controller as controller_mod
from rvmc.controller import ResearchController


def _ctl(existing: set[str]):
    """A controller stand-in with only the registry the two methods read."""
    reg = types.SimpleNamespace(
        projects={"p": types.SimpleNamespace(instances=dict.fromkeys(existing))}
    )
    ctl = types.SimpleNamespace(registry=reg)
    ctl._iid_in_use = ResearchController._iid_in_use.__get__(ctl)
    ctl._fresh_iid = ResearchController._fresh_iid.__get__(ctl)
    return ctl


def _uuids(monkeypatch, hexes):
    it = iter(hexes)
    monkeypatch.setattr(controller_mod.uuid, "uuid4", lambda: types.SimpleNamespace(hex=next(it)))


def test_fresh_iid_retries_once_on_collision(monkeypatch):
    ctl = _ctl({"aaaaaa"})
    _uuids(monkeypatch, ["aaaaaa" + "0" * 26, "bbbbbb" + "0" * 26])
    assert ctl._fresh_iid() == "bbbbbb"


def test_fresh_iid_fails_after_second_collision(monkeypatch):
    ctl = _ctl({"aaaaaa"})
    _uuids(monkeypatch, ["aaaaaa" + "0" * 26] * 2)
    with pytest.raises(RuntimeError, match="already in use"):
        ctl._fresh_iid()
