"""Controller-level transport failover wiring: agent_force_transport / agent_transport_status.

The selector STATE MACHINE is covered in test_transport_selector.py; this covers the thin
controller wiring (the per-instance registry + operator override) by binding the methods to a
lightweight stub, so we don't stand up the whole ResearchController.
"""

from __future__ import annotations

import types

import pytest

from rvmc.controller import ResearchController
from rvmc.transport_selector import Transport


def _stub():
    ctl = types.SimpleNamespace(_transport_selectors={}, _health_pollers={})
    ctl.agent_force_transport = ResearchController.agent_force_transport.__get__(ctl)
    ctl.agent_transport_status = ResearchController.agent_transport_status.__get__(ctl)
    return ctl


def test_status_defaults_primary_without_selector():
    ctl = _stub()
    st = ctl.agent_transport_status("i1")
    assert st["active"] == "primary" and st["poller"] is False and st["flips"] == 0


def test_force_creates_selector_and_flips():
    ctl = _stub()
    st = ctl.agent_force_transport("i1", "fallback")
    assert st["active"] == "fallback"
    assert ctl.agent_transport_status("i1")["active"] == "fallback"
    ctl.agent_force_transport("i1", "primary")
    assert ctl.agent_transport_status("i1")["active"] == "primary"


def test_force_rejects_bad_transport():
    ctl = _stub()
    with pytest.raises(ValueError):
        ctl.agent_force_transport("i1", "carrier-pigeon")


def test_selector_is_per_instance():
    ctl = _stub()
    ctl.agent_force_transport("i1", "fallback")
    assert ctl.agent_transport_status("i2")["active"] == "primary"  # i2 untouched


def test_transport_enum_values():
    assert {Transport.PRIMARY.value, Transport.FALLBACK.value} == {"primary", "fallback"}
