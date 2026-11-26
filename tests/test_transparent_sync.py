"""Project capture rules follow ``wbc.gateway_needed`` AND a running proxy: on with the gateway
(archiving or a plugin), off without it or while its stack is down, gone with the project, and
re-checked for every project on start."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    c = ResearchController()
    for pid in ("p", "q"):
        c.registry.create_project(pid)
    c.registry.add_instance(
        VMInstance(
            id="abc",
            project_id="p",
            base_id="winxp-fresh",
            domain_name="rvmc-p-abc",
            overlay_path=str(tmp_path / "abc.qcow2"),
            xml_path=str(tmp_path / "abc.xml"),
        )
    )
    c.transparent = MagicMock()
    c.wbc = MagicMock()
    c.wbc.get_config.return_value = {"https": True}
    return c


def _needs(ctl, *pids):
    ctl.wbc.gateway_needed.side_effect = lambda pid: pid in pids


def test_vm_start_applies_rules_for_a_gateway_project(ctl):
    _needs(ctl, "p")
    ctl.has_cap = lambda inst, cap: True
    assert ctl._wbc_prepare("abc") == ("ca",)
    ctl.transparent.apply_project.assert_called_once_with("p")
    ctl.transparent.clear_project.assert_not_called()


def test_vm_start_clears_rules_without_a_gateway(ctl):
    _needs(ctl)
    assert ctl._wbc_prepare("abc") == ()
    ctl.transparent.clear_project.assert_called_once_with("p")
    ctl.transparent.apply_project.assert_not_called()


def test_enable_applies(ctl):
    _needs(ctl, "p")
    ctl.wbc.enable_archiving.return_value = {"ok": False}
    ctl.wbc_enable("p")
    ctl.transparent.apply_project.assert_called_once_with("p")


def test_disable_keeps_rules_for_a_plugin_project(ctl):
    """Archiving off, but a plugin still needs the gateway: capture stays."""
    _needs(ctl, "p")
    ctl.wbc_disable("p")
    ctl.transparent.apply_project.assert_called_once_with("p")
    ctl.transparent.clear_project.assert_not_called()


def test_disable_clears_once_the_gateway_is_down(ctl):
    _needs(ctl)
    ctl.wbc_disable("p")
    ctl.transparent.clear_project.assert_called_once_with("p")


def test_reap_project_containers_clears(ctl):
    ctl.spawner = MagicMock()
    ctl.project_access_remove = MagicMock()
    assert "transparent" in ctl.reap_project_containers("p")
    ctl.transparent.clear_project.assert_called_once_with("p")


def test_delete_project_clears(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "destroy_instance", lambda iid: ctl.registry.remove_instance(iid))
    monkeypatch.setattr(ctl, "owui", MagicMock())
    monkeypatch.setattr(ctl, "spawner", MagicMock())
    monkeypatch.setattr(ctl, "libvirt_nets", MagicMock())
    _needs(ctl)
    ctl.delete_project("p")
    ctl.transparent.clear_project.assert_called_once_with("p")


def test_sync_all_covers_every_project(ctl):
    """The rvmc start path: rules for gateway projects, none for the rest."""
    _needs(ctl, "q")
    ctl.transparent_sync_all()
    ctl.transparent.apply_project.assert_called_once_with("q")
    ctl.transparent.clear_project.assert_called_once_with("p")


def test_sync_never_raises(ctl):
    _needs(ctl, "p")
    ctl.transparent.apply_project.side_effect = RuntimeError("iptables gone")
    assert ctl._transparent_sync("p") == {"ok": False, "error": "iptables gone"}


def test_needed_but_stack_down_clears(ctl):
    """2026-10-16 win7-pipeline-test: rules without a running proxy reset every :80 connection."""
    _needs(ctl, "p")
    ctl.wbc.proxy_running.return_value = False
    ctl._transparent_sync("p")
    ctl.transparent.clear_project.assert_called_once_with("p")
    ctl.transparent.apply_project.assert_not_called()


def test_sync_all_applies_only_where_the_stack_runs(ctl):
    """Start path: both projects need the gateway, only q's stack runs. No stack is started."""
    _needs(ctl, "p", "q")
    ctl.wbc.proxy_running.side_effect = lambda pid: pid == "q"
    ctl.transparent_sync_all()
    ctl.transparent.apply_project.assert_called_once_with("q")
    ctl.transparent.clear_project.assert_called_once_with("p")
    ctl.wbc.up.assert_not_called()
    ctl.wbc.ensure_gateway.assert_not_called()
