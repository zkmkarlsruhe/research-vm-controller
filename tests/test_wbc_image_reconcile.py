"""wbc image reconcile on rvmc start (2026-10-16).

A ``wbc_image`` pin bump (Renovate -> autodeploy -> rvmc restart) did not reach running stacks:
their proxy kept the old image until the project's gateway was restarted. ``reconcile_images``
recreates every RUNNING proxy whose ``.Config.Image`` is not the pin and leaves the rest alone.
"""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock

import pytest

from rvmc.config import RvmcConfig
from rvmc.wbc import WbcProxy

OLD = "harbor.zkm.de/mutech/wayback-cache-proxy:2026.10.16.107@sha256:" + "a" * 64
PIN = "harbor.zkm.de/mutech/wayback-cache-proxy:2026.10.19.124@sha256:" + "c" * 64


@pytest.fixture
def wbc(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_TRAEFIK_DYNAMIC_DIR", str(tmp_path / "dyn"))
    monkeypatch.setenv("RVMC_WBC_IMAGE", PIN)  # no default image: tests set it explicitly
    w = WbcProxy(RvmcConfig())
    w.nets._nets = MagicMock()
    monkeypatch.setattr(w, "_spawner", lambda: MagicMock())
    # fake docker: pid -> image of its running proxy (absent = not running); "up -d" puts the
    # rendered pin on the proxy unless the pid is marked failing.
    w.running: dict[str, str] = {}
    w.failing: set[str] = set()
    w.ups: list[str] = []

    def compose(pid, *a):
        w.ups.append(pid)
        if pid in w.failing:
            return subprocess.CompletedProcess([], 1, stdout="", stderr="pull access denied")
        w.running[pid] = w.image
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    w._compose = compose
    monkeypatch.setattr(w, "proxy_running", lambda pid: pid in w.running)
    monkeypatch.setattr(w, "proxy_image", lambda pid: w.running.get(pid))
    return w


def test_running_outdated_proxy_is_recreated_on_the_pin(wbc):
    wbc.running["p1"] = OLD
    port, gw = wbc.host_port("p1"), wbc.guest_gateway_for("p1")
    assert wbc.reconcile_images(["p1"]) == [{"pid": "p1", "ok": True, "old": OLD, "new": wbc.image}]
    assert wbc.running["p1"] == wbc.image
    compose = wbc._compose_file("p1").read_text()
    assert f"image: {wbc.image}" in compose
    assert f"{gw}:{port}:" in compose  # same published gateway/port as before


def test_same_tag_other_digest_counts_as_outdated(wbc):
    wbc.running["p1"] = wbc.image.split("@")[0] + "@sha256:" + "b" * 64
    assert wbc.reconcile_images(["p1"])[0]["ok"] is True
    assert wbc.ups == ["p1"]


def test_current_and_stopped_stacks_are_untouched(wbc):
    wbc.running["cur"] = wbc.image
    assert wbc.reconcile_images(["cur", "stopped"]) == []
    assert wbc.ups == []
    assert not wbc._compose_file("stopped").exists()


def test_failure_is_reported_and_the_rest_continue(wbc):
    wbc.running.update({"bad": OLD, "good": OLD})
    wbc.failing.add("bad")
    out = {r["pid"]: r for r in wbc.reconcile_images(["bad", "good"])}
    assert out["bad"]["ok"] is False and "pull access denied" in out["bad"]["error"]
    assert out["good"]["ok"] is True and wbc.running["good"] == wbc.image


def test_unset_image_disables_the_proxy(wbc, monkeypatch):
    """No RVMC_WBC_IMAGE: reconcile is skipped, enabling fails with a clear error, and a
    gateway up (VM start) reports it instead of rendering a compose without an image."""
    wbc.image = ""
    wbc.running["p1"] = OLD
    assert wbc.reconcile_images(["p1"]) == []
    with pytest.raises(RuntimeError, match="set RVMC_WBC_IMAGE"):
        wbc.enable_archiving("p1")
    assert wbc.is_enabled("p1") is False
    r = wbc.up("p1")
    assert r["ok"] is False and "github.com/zkmkarlsruhe/wayback-cache-proxy" in r["error"]
    assert wbc.ups == [] and not wbc._compose_file("p1").exists()


def test_unset_traefik_dir_refuses_to_write_routes(wbc, monkeypatch, tmp_path):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    wbc.cfg = wbc.cfg.model_copy(update={"traefik_dynamic_dir": None})
    wbc.dyn = None
    with pytest.raises(RuntimeError, match="RVMC_TRAEFIK_DYNAMIC_DIR"):
        wbc.enable_archiving("p1")
    assert wbc.up("p1")["ok"] is False
    assert wbc.ups == [] and list(cwd.iterdir()) == []
    assert wbc.status("p1")["route"] is False


def test_proxy_image_reads_config_image(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    w = WbcProxy(RvmcConfig())
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=OLD + "\n", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    assert w.proxy_image("p1") == OLD
    assert seen[0][-3:] == ["-f", "{{.Config.Image}}", "wbc-project_p1"]
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "No such object"),
    )
    assert w.proxy_image("p1") is None
