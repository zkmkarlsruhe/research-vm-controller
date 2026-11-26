"""ppc/mac99 clones join their PROJECT bridge (not the shared virbr0), on a fresh clone and on
the next power start of an existing instance; a running domain's tap is never touched."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

import rvmc.controller as controller_mod
from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    c = ResearchController()
    c.registry.create_project("p")
    c.registry.add_instance(
        VMInstance(
            id="i1",
            project_id="p",
            base_id="osx-tiger",
            domain_name="rvmc-p-i1",
            overlay_path=str(tmp_path / "i1.qcow2"),
            xml_path=str(tmp_path / "i1.xml"),
        )
    )
    monkeypatch.setattr(
        c.libvirt_nets,
        "ensure",
        lambda pid: SimpleNamespace(name="rvmc-p3", bridge="rvmc-p30", gateway="10.177.3.1"),
    )
    monkeypatch.setattr(c.webstore, "_ensure_dns_on", lambda *a: {"ok": True})
    return c


def _base(monkeypatch, ctl, arch):
    base = MagicMock()
    base.hw.agent_channel = False
    base.hw.backend, base.hw.arch = "", arch
    monkeypatch.setattr(ctl, "catalog", lambda: MagicMock(get=lambda b: base))


def test_ppc_bridge_follows_per_project_flag(ctl):
    ctl.config.per_project_net = True
    assert ctl._ppc_bridge("p") == "rvmc-p30"
    ctl.config.per_project_net = False
    assert ctl._ppc_bridge("p") == ctl.config.mac9_net_bridge == "virbr0"


def test_fresh_ppc_clone_gets_project_bridge(ctl, monkeypatch):
    ctl.config.per_project_net = True
    _base(monkeypatch, ctl, "ppc")
    seen = {}

    def fake_clone(*a, **k):
        seen.update(k)
        return "/tmp/o.qcow2", "/tmp/d.xml"

    monkeypatch.setattr(controller_mod, "clone_base", fake_clone)
    monkeypatch.setattr(ctl, "backend", lambda d: MagicMock())
    monkeypatch.setattr(ctl, "_register_started", lambda *a: None)
    ctl.start_instance("p", "osx-tiger")
    assert seen["network"] == "rvmc-p3"
    assert seen["ppc_bridge"] == "rvmc-p30"


@pytest.mark.parametrize("action", ["start", "restart"])
def test_power_start_replumbs_stopped_ppc_tap(ctl, monkeypatch, action):
    ctl.config.per_project_net = True
    _base(monkeypatch, ctl, "ppc")
    be = MagicMock()
    be.is_running.return_value = False
    monkeypatch.setattr(ctl, "backend", lambda d: be)
    calls = []
    monkeypatch.setattr(
        controller_mod, "create_ppc_tap", lambda t, bridge: calls.append((t, bridge))
    )
    ctl.power_action("i1", action)
    assert calls == [(controller_mod.ppc_tap_name("rvmc-p-i1"), "rvmc-p30")]
    assert be.start.called


def test_power_start_leaves_running_or_x86_alone(ctl, monkeypatch):
    calls = []
    monkeypatch.setattr(controller_mod, "create_ppc_tap", lambda *a, **k: calls.append(a))
    be = MagicMock()
    monkeypatch.setattr(ctl, "backend", lambda d: be)
    _base(monkeypatch, ctl, "ppc")
    be.is_running.return_value = True  # running: its live NIC must not be ripped out
    ctl.power_action("i1", "start")
    _base(monkeypatch, ctl, "x86_64")
    be.is_running.return_value = False
    ctl.power_action("i1", "start")
    assert calls == []
