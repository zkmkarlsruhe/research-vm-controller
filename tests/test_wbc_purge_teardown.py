"""Purge of a wbc project, 2026-10-16 (golden-verify-106): ``compose down -v`` hung on the daemon's
force-kill of pywb and ran into the 300 s timeout. The TimeoutExpired was logged and dropped, so the
exited pywb container, the ``proj_<pid>`` net and the Traefik route stayed and the DELETE took 5 min.

Now ``down`` is bounded, force-removes surviving wbc containers by name, and a failure is part of the
delete result. Docker is faked; the 10.6 screenshot fallback to the host screendump is tested too.
"""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock

import pytest
from vmctl_core.agentwire import AgentError
from vmctl_core.instance import VMInstance

from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    catalog = tmp_path / "catalog.yaml"
    catalog.write_text(
        "bases:\n"
        "- {id: winxp-fresh, path: a.qcow2, os: windows-xp, agent: true}\n"
        "- {id: osx-tiger, path: b.qcow2, os: mac-os-x-tiger, agent: true}\n"
        "- {id: macos-10.6-snowleopard, path: c.qcow2, os: macos-10.6, agent: true}\n"
    )
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(catalog))
    c = ResearchController()
    c.registry.create_project("p")
    return c


class FakeDocker:
    """``docker`` that hangs on ``compose down`` and leaves the exited pywb container."""

    def __init__(self, rm_works: bool = True):
        self.containers = {"wbc-pywb-project_p"}
        self.rm_works = rm_works
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if "compose" in argv:
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        if argv[1:3] == ["ps", "-a"]:
            return subprocess.CompletedProcess(argv, 0, "\n".join(sorted(self.containers)), "")
        if argv[1:3] == ["rm", "-f"] and self.rm_works:
            self.containers -= set(argv[3:])
        return subprocess.CompletedProcess(argv, 0, "", "")


def _stack_was_up(ctl):
    cf = ctl.wbc._compose_file("p")
    cf.parent.mkdir(parents=True, exist_ok=True)
    cf.write_text("services: {}\n")


def _route(ctl):
    ctl.wbc.dyn.mkdir(parents=True, exist_ok=True)
    route = ctl.wbc._route_file("p")
    route.write_text("http: {}\n")
    return route


def test_down_force_removes_after_hung_compose(ctl, monkeypatch):
    docker = FakeDocker()
    monkeypatch.setattr("rvmc.wbc.subprocess.run", docker)
    spawner = MagicMock()
    monkeypatch.setattr(ctl.wbc, "_spawner", lambda: spawner)
    route = _route(ctl)

    r = ctl.wbc.down("p", purge=True)

    assert r["ok"] is True
    assert not docker.containers
    compose = next(c for c in docker.calls if "compose" in c)
    assert compose[-4:] == ["down", "-t", "5", "-v"]
    assert [*ctl.wbc.docker, "volume", "rm", "-f", "project_p_wbc_p_redis"] in docker.calls
    spawner._teardown_net.assert_called_once_with("p")
    assert not route.exists()


def test_down_compose_is_bounded(ctl, monkeypatch):
    run = MagicMock(return_value=subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr("rvmc.wbc.subprocess.run", run)
    monkeypatch.setattr(ctl.wbc, "_spawner", lambda: MagicMock())

    ctl.wbc.down("p")

    assert run.call_args_list[0].kwargs["timeout"] == 60


def test_delete_project_surfaces_wbc_failure(ctl, monkeypatch):
    docker = FakeDocker(rm_works=False)
    monkeypatch.setattr("rvmc.wbc.subprocess.run", docker)
    for name in ("owui", "spawner", "libvirt_nets"):
        monkeypatch.setattr(ctl, name, MagicMock())
    monkeypatch.setattr(ctl.wbc, "_spawner", lambda: MagicMock())
    _stack_was_up(ctl)
    route = _route(ctl)

    out = ctl.delete_project("p", purge=True)

    assert out["wbc_cleanup_failed"]["ok"] is False
    assert "wbc-pywb-project_p" in out["wbc_cleanup_failed"]["error"]
    assert route.exists()  # kept so a retry can finish


def test_delete_project_clean_wbc_has_no_failure_key(ctl, monkeypatch):
    monkeypatch.setattr("rvmc.wbc.subprocess.run", FakeDocker())
    for name in ("owui", "spawner", "libvirt_nets"):
        monkeypatch.setattr(ctl, name, MagicMock())
    monkeypatch.setattr(ctl.wbc, "_spawner", lambda: MagicMock())
    _stack_was_up(ctl)

    out = ctl.delete_project("p", purge=True)

    assert "wbc_cleanup_failed" not in out


def _inst(ctl, base_id: str) -> None:
    ctl.registry.add_instance(
        VMInstance(
            id="abc",
            project_id="p",
            base_id=base_id,
            domain_name="rvmc-p-abc",
            overlay_path="/nonexistent/abc.qcow2",
            xml_path="/nonexistent/abc.xml",
        )
    )


def _agent_fails(monkeypatch, ctl):
    def fail(*a, **kw):
        raise AgentError("failed", "screencapture failed (no GUI session?)", {})

    monkeypatch.setattr(ctl, "_agent_client", fail)
    monkeypatch.setattr(ctl, "_agent_endpoint", lambda inst: "/nonexistent.sock")


@pytest.mark.parametrize("base", ["macos-10.6-snowleopard", "osx-tiger"])
def test_osx_guest_screenshot_reports_agent_failure(ctl, monkeypatch, base):
    _inst(ctl, base)
    _agent_fails(monkeypatch, ctl)
    monkeypatch.setattr(ctl, "screenshot", lambda iid: b"\x89PNG host")

    with pytest.raises(AgentError):
        ctl.guest_screenshot("abc")


def test_windows_guest_screenshot_error_is_not_masked(ctl, monkeypatch):
    _inst(ctl, "winxp-fresh")
    _agent_fails(monkeypatch, ctl)
    monkeypatch.setattr(ctl, "screenshot", MagicMock())

    with pytest.raises(AgentError):
        ctl.guest_screenshot("abc")
    ctl.screenshot.assert_not_called()
