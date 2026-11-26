"""docker compose survives an rvmc restart (2026-10-16 lab host).

An autodeploy restart during ``wbc/enable`` killed the ``compose up`` child with rvmc's cgroup:
ok:false, no containers. ``run_compose`` puts the call in its own systemd scope (output to files,
project lock); the in-flight marker lets the next rvmc converge what the restart cut short.
"""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock

import pytest

from rvmc import spawner
from rvmc.config import RvmcConfig
from rvmc.wbc import WbcProxy


def test_no_scope_outside_a_user_unit(monkeypatch):
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    assert spawner._scope_prefix() == []


def test_scoped_compose_runs_in_own_scope_with_file_output(monkeypatch, tmp_path):
    scope = ["systemd-run", "--user", "--scope", "--quiet", "--collect"]
    monkeypatch.setattr(spawner, "_scope_prefix", lambda: scope)
    seen = {}

    def run(argv, *, stdout, stderr, text, timeout):
        seen.update(argv=argv, timeout=timeout)
        stdout.write("Container x Started\n")
        stderr.write("warn\n")
        return subprocess.CompletedProcess(argv, 3)

    monkeypatch.setattr(spawner.subprocess, "run", run)
    r = spawner.run_compose(["docker", "compose", "up", "-d"], tmp_path / "project_p", timeout=7)

    lock = str(tmp_path / "project_p" / ".compose.lock")
    assert seen["argv"] == [*scope, "flock", lock, "docker", "compose", "up", "-d"]
    assert seen["timeout"] == 7
    assert (r.returncode, r.stdout, r.stderr) == (3, "Container x Started\n", "warn\n")
    assert r.args == ["docker", "compose", "up", "-d"]


@pytest.fixture
def wbc(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_TRAEFIK_DYNAMIC_DIR", str(tmp_path / "dyn"))
    w = WbcProxy(RvmcConfig())
    w.nets._nets = MagicMock()
    monkeypatch.setattr(w, "_spawner", lambda: MagicMock())
    monkeypatch.setattr(w, "proxy_running", lambda pid: True)
    monkeypatch.setattr(w, "_containers_left", lambda pid: [])
    w.calls = []

    def compose(pid, *a, **k):
        assert w._inflight_file(pid).exists()  # marked while compose runs
        w.calls.append((pid, a[0]))
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    w._compose = compose
    return w


def _cut(w, pid):
    """What an rvmc killed inside up/down leaves behind."""
    w._compose_file(pid).parent.mkdir(parents=True, exist_ok=True)
    w._inflight_file(pid).write_text("x")


def test_up_and_down_clear_the_marker(wbc):
    assert wbc.enable_archiving("p")["ok"]
    assert not wbc._inflight_file("p").exists()
    assert wbc.down("p")["ok"]
    assert not wbc._inflight_file("p").exists()
    assert [c[1] for c in wbc.calls] == ["up", "down"]


def test_marker_cleared_when_up_raises(wbc, monkeypatch):
    monkeypatch.setattr(wbc, "_render_compose", MagicMock(side_effect=RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        wbc.up("p")
    assert not wbc._inflight_file("p").exists()


def test_resume_completes_a_cut_enable_and_tears_down_a_cut_disable(wbc):
    cfg = wbc.get_config("on")
    cfg["enabled"] = True
    wbc._put_config("on", cfg)  # enable persisted its intent, then rvmc died in compose up
    _cut(wbc, "on")
    _cut(wbc, "off")  # disable: enabled already False, rvmc died in compose down

    out = wbc.resume_inflight()

    assert out == [
        {"pid": "off", "converge": "down", "ok": True},
        {"pid": "on", "converge": "up", "ok": True},
    ]
    assert wbc.calls == [("off", "down"), ("on", "up")]
    assert not list(wbc.work.glob("project_*/wbc.inflight"))
    assert wbc.resume_inflight() == []
    # the records go to ctl._audit(who, action, target, **rec) at rvmc start
    assert not {"who", "action", "target"} & {k for r in out for k in r}


def test_resume_reports_a_failed_converge(wbc, monkeypatch):
    cfg = wbc.get_config("p")
    cfg["enabled"] = True
    wbc._put_config("p", cfg)
    _cut(wbc, "p")
    wbc._compose = lambda pid, *a, **k: subprocess.CompletedProcess([], 1, "", "pull denied")

    (r,) = wbc.resume_inflight()

    assert r["ok"] is False and r["converge"] == "up" and "pull denied" in r["error"]


def test_marker_carries_the_purge_intent(wbc, monkeypatch):
    monkeypatch.setattr(  # the purge's docker volume rm: no docker in CI
        "rvmc.wbc.subprocess.run", lambda a, **k: subprocess.CompletedProcess(a, 0, "", "")
    )
    seen = []
    inner = wbc._compose
    wbc._compose = lambda pid, *a, **k: (
        seen.append(json.loads(wbc._inflight_file(pid).read_text())),
        inner(pid, *a, **k),
    )[1]
    wbc._compose_file("p").parent.mkdir(parents=True, exist_ok=True)
    assert wbc.down("p", purge=True)["ok"]
    assert seen[0]["purge"] is True


@pytest.mark.parametrize(
    ("marker", "purged"),
    [('{"at": "2026-10-16T12:00:00", "purge": true}', True), ("2026-10-16T12:00:00", False)],
)
def test_resume_honours_a_cut_purge(wbc, monkeypatch, marker, purged):
    """A purged down (``down -v`` + redis volume rm) cut by a restart is finished WITH purge; a
    pre-JSON marker (bare timestamp) resumes as a plain down."""
    _cut(wbc, "p")
    wbc._inflight_file("p").write_text(marker)
    argv = []
    wbc._compose = lambda pid, *a, **k: (
        argv.append(a),
        subprocess.CompletedProcess([], 0, "", ""),
    )[1]
    runs = []
    monkeypatch.setattr(
        "rvmc.wbc.subprocess.run",
        lambda a, **k: runs.append(a) or subprocess.CompletedProcess(a, 0, "", ""),
    )

    (r,) = wbc.resume_inflight()

    assert r["ok"] and r["converge"] == "down" and r.get("purged", False) is purged
    assert ("-v" in argv[0]) is purged
    vol_rm = [a for a in runs if a[-3:-1] == ["rm", "-f"] and "volume" in a]
    assert vol_rm == (
        [[*wbc.docker, "volume", "rm", "-f", "project_p_wbc_p_redis"]] if purged else []
    )
    assert not wbc._inflight_file("p").exists()
