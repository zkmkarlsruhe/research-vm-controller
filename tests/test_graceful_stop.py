"""power stop/restart shut the guest down cleanly first (2026-10-16: a file written <1 min before a
hard `virsh destroy` was lost on a Tiger guest). Agent command per OS, else ACPI; bounded wait, then
hard power-off; force=True keeps the instant destroy. Every stop is audited with its path."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

import rvmc.controller as controller_mod
from rvmc.controller import ResearchController


class Clock:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    c = ResearchController()
    c.registry.create_project("p")
    c.registry.add_instance(
        VMInstance(
            id="i1",
            project_id="p",
            base_id="x",
            domain_name="rvmc-p-i1",
            overlay_path=str(tmp_path / "i1.qcow2"),
            xml_path=str(tmp_path / "i1.xml"),
        )
    )
    clock = Clock()
    monkeypatch.setattr(controller_mod.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(controller_mod.time, "sleep", clock.sleep)
    monkeypatch.setattr(c, "_is_q800", lambda inst: False)
    return c


def _setup(ctl, monkeypatch, os_label, *, off_after=None, call_err=None):
    """be.is_running() turns False `off_after` polls after the shutdown request (None = never)."""
    monkeypatch.setattr(ctl, "_base_os", lambda inst: os_label)
    polls = {"n": 0}

    def is_running():
        polls["n"] += 1
        return off_after is None or polls["n"] <= off_after + 1  # first poll: running

    be = MagicMock()
    be.is_running.side_effect = is_running
    monkeypatch.setattr(ctl, "backend", lambda dom: be)
    monkeypatch.setattr(ctl, "_agent_ping", lambda inst: 1.0)  # the agent answers the ping
    call = MagicMock(side_effect=call_err)
    monkeypatch.setattr(ctl, "guest_call", call)
    return be, call


def _audit(ctl) -> list[dict]:
    f = Path(ctl.config.state_dir) / "audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()]


@pytest.mark.parametrize(
    ("os_label", "cmd"),
    [
        ("windows-xp", "shutdown /s /f /t 0"),
        ("windows-11", "shutdown /s /f /t 0"),
        ("mac-os-x-tiger", "sync; shutdown -h now"),
    ],
)
def test_agent_shutdown_then_clean_off(ctl, monkeypatch, os_label, cmd):
    be, call = _setup(ctl, monkeypatch, os_label, off_after=5)
    res = ctl.power_action("i1", "stop", by="marc")
    assert call.call_args.args[1] == "shutdown"
    assert res["path"] == "agent" and res["seconds"] == 5
    be.stop.assert_not_called()
    be.shutdown.assert_not_called()
    rec = _audit(ctl)[-1]
    assert (rec["who"], rec["action"], rec["target"], rec["path"]) == (
        "marc",
        "power_stop",
        "i1",
        "agent",
    )


def test_win2000_uses_agent(ctl, monkeypatch):
    be, call = _setup(ctl, monkeypatch, "windows-2000", off_after=3)
    assert ctl.power_action("i1", "stop")["path"] == "agent"
    be.shutdown.assert_not_called()
    assert call.call_args.args[1] == "shutdown"
    be.stop.assert_not_called()


def test_failed_agent_call_falls_back_to_acpi(ctl, monkeypatch):
    be, _ = _setup(ctl, monkeypatch, "windows-xp", off_after=4, call_err=RuntimeError("eof"))
    res = ctl.power_action("i1", "stop")
    assert res["path"] == "acpi" and res["agent_error"] == "eof"
    be.shutdown.assert_called_once()
    be.stop.assert_not_called()


def test_timeout_hard_powers_off(ctl, monkeypatch):
    ctl.config.graceful_stop_timeout = 30
    be, _ = _setup(ctl, monkeypatch, "windows-xp", off_after=None)
    res = ctl.power_action("i1", "stop")
    assert res["path"] == "agent_timeout_poweroff" and res["seconds"] == 30
    be.stop.assert_called_once()


def test_win98_halts_then_powered_off(ctl, monkeypatch):
    be, call = _setup(ctl, monkeypatch, "windows-98", off_after=None)
    res = ctl.power_action("i1", "stop")
    assert call.call_args.args[1] == "shutdown"
    assert res["path"] == "agent_halt_poweroff" and res["seconds"] == 20  # per-OS override
    be.stop.assert_called_once()


def test_unreached_agent_gets_acpi(ctl, monkeypatch):
    err = ConnectionRefusedError("refused")
    be, _ = _setup(ctl, monkeypatch, "windows-xp", off_after=3, call_err=err)
    assert ctl.power_action("i1", "stop")["path"] == "acpi"
    be.shutdown.assert_called_once()


def test_force_is_instant(ctl, monkeypatch):
    be, call = _setup(ctl, monkeypatch, "windows-xp", off_after=None)
    res = ctl.power_action("i1", "stop", force=True)
    assert res == {"path": "force", "seconds": 0.0}
    be.stop.assert_called_once()
    call.assert_not_called()
    be.is_running.assert_not_called()


def test_already_off(ctl, monkeypatch):
    be, call = _setup(ctl, monkeypatch, "windows-xp", off_after=-1)
    assert ctl.power_action("i1", "stop")["path"] == "already_off"
    call.assert_not_called()
    be.stop.assert_not_called()


def test_restart_is_graceful_stop_then_start(ctl, monkeypatch):
    be, _ = _setup(ctl, monkeypatch, "windows-xp", off_after=2)
    for name in ("_audio_prestart", "_replumb_ppc_tap", "_after_start"):
        monkeypatch.setattr(ctl, name, MagicMock())
    assert ctl.power_action("i1", "restart")["path"] == "agent"
    be.stop.assert_not_called()
    be.start.assert_called_once()


def test_cli_stop_instance_is_graceful(ctl, monkeypatch):
    be, _ = _setup(ctl, monkeypatch, "windows-xp", off_after=1)
    assert ctl.stop_instance("i1", by="cli")["path"] == "agent"
    be.stop.assert_not_called()
    assert _audit(ctl)[-1]["who"] == "cli"


def test_destroy_stays_hard(ctl, monkeypatch):
    be, call = _setup(ctl, monkeypatch, "windows-xp", off_after=None)
    monkeypatch.setattr(ctl, "audio_remove_sink", MagicMock())
    ctl.destroy_instance("i1")
    be.stop.assert_called_once()
    call.assert_not_called()
