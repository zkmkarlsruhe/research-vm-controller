"""wbc gateway vs project net (2026-10-16).

1. ``wbc enable`` before a project's first VM start published the proxy on a gateway IP whose
   bridge (rvmc-p<idx>0) did not exist yet: bind failed, the container stayed in a restart loop.
   ``up()`` now creates the project net first and recreates a proxy container that is not running.
2. A standalone ``WbcProxy`` (no controller hook) derives the project gateway itself instead of
   falling back to virbr0.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from rvmc.config import RvmcConfig
from rvmc.wbc import WbcProxy


def _proc(rc: int = 0, out: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], rc, stdout=out, stderr="")


@pytest.fixture
def wbc(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_TRAEFIK_DYNAMIC_DIR", str(tmp_path / "dyn"))
    w = WbcProxy(RvmcConfig())
    calls: list[str] = []
    w.nets._nets = MagicMock()
    w.nets._nets.ensure.side_effect = lambda pn: calls.append(f"net:{pn.name}")
    w._compose = MagicMock(side_effect=lambda pid, *a: calls.append(" ".join(a)) or _proc())
    monkeypatch.setattr(w, "_spawner", lambda: MagicMock())
    w.calls = calls
    return w


def test_standalone_derives_the_project_gateway(wbc):
    assert wbc.gateway_for is None
    gw = wbc.guest_gateway_for("p")
    assert gw != "192.168.122.1"
    assert gw == wbc.nets.project_net("p").gateway


def test_up_creates_the_net_before_publishing(wbc, monkeypatch):
    monkeypatch.setattr(wbc, "proxy_running", lambda pid: True)
    r = wbc.enable_archiving("p")
    assert r["ok"] is True
    name = wbc.nets.project_net("p").name
    assert wbc.calls == [f"net:{name}", "up -d"]
    assert f"{wbc.nets.project_net('p').gateway}:" in wbc._compose_file("p").read_text()


def test_up_aborts_without_the_net(wbc):
    wbc.nets._nets.ensure.side_effect = RuntimeError("virsh net-start failed")
    r = wbc.up("p")
    assert r["ok"] is False and "virsh" in r["error"]
    wbc._compose.assert_not_called()


def test_up_recreates_a_proxy_that_is_not_running(wbc, monkeypatch):
    monkeypatch.setattr(wbc, "proxy_running", lambda pid: False)
    wbc.enable_archiving("p")
    assert wbc.calls[-1] == "up -d --force-recreate"


def test_shared_net_gateway_needs_no_project_net(wbc, monkeypatch):
    """Legacy project on virbr0 (controller hook says so): nothing to create."""
    wbc.gateway_for = lambda pid: "192.168.122.1"
    monkeypatch.setattr(wbc, "proxy_running", lambda pid: True)
    wbc.up("p")
    wbc.nets._nets.ensure.assert_not_called()


@pytest.mark.parametrize(
    ("out", "rc", "ok"),
    [
        ("running false 1\n", 0, True),
        ("restarting true 0\n", 0, False),
        ("running false 0\n", 0, False),
        ("created false 1\n", 0, False),
        ("", 1, False),
    ],
)
def test_proxy_running(wbc, monkeypatch, out, rc, ok):
    monkeypatch.setattr("rvmc.wbc.subprocess.run", lambda *a, **k: _proc(rc, out))
    assert wbc.proxy_running("p") is ok


def test_controller_shares_its_net_manager(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    from rvmc.controller import ResearchController

    c = ResearchController()
    assert c.wbc.nets is c.libvirt_nets


def test_proxy_runs_as_the_controller_user(wbc):
    """The proxy writes ca.crt/ca.key into the project's drive; as root those files block
    delete_project(purge=True) (lab host 2026-10-30)."""
    compose = yaml.safe_load(wbc._render_compose("p", wbc.get_config("p"), Path("/tmp/c.yaml")))
    assert compose["services"]["wbc"]["user"] == f"{os.getuid()}:{os.getgid()}"
    assert "user" not in compose["services"]["wbc-redis"]
