"""wbc auto-config after a boot, and a gateway teardown that reports failure (2026-10-15, a screensaver work).

1. The guest sync ran once right after ``be.start()`` with a 30 s guest call; the XP agent
   was not up yet and the error was swallowed. It now runs in a background thread once the agent
   answers (no time cap; a failing
   sync with the agent up is retried a few times, then audited).
2. ``restart`` skipped the wbc auto-config entirely; it now shares the power-start tail.
3. ``wbc.down()`` ignored the ``compose down`` exit code and reported ok while containers lived.
"""

from __future__ import annotations

import importlib
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

import rvmc.controller as controller_mod
from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    c = ResearchController()
    c.registry.create_project("p")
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
    monkeypatch.setattr(controller_mod.time, "sleep", lambda s: None)
    return c


def _audit_actions(ctl) -> list[str]:
    f = Path(ctl.config.state_dir) / "audit.log"
    return [json.loads(line)["action"] for line in f.read_text().splitlines()] if f.exists() else []


def _ca_pending(ctl, monkeypatch, **mock) -> MagicMock:
    """The guest still needs the project CA; returns the mocked install."""
    monkeypatch.setattr(ctl, "_wbc_prepare", lambda iid: ("ca",))
    install = MagicMock(**mock)
    monkeypatch.setattr(ctl, "wbc_install_guest_ca", install)
    return install


def test_ca_waits_for_agent_then_runs(ctl, monkeypatch):
    probes = MagicMock(side_effect=[RuntimeError("agent down"), RuntimeError("agent down"), {}])
    monkeypatch.setattr(ctl, "guest_call", probes)
    install = _ca_pending(ctl, monkeypatch)

    ctl._wbc_autoconfig_after_start("abc").join(5)

    assert probes.call_count == 3
    install.assert_called_once_with("abc", by="auto")
    assert "wbc_ca_install_failed" not in _audit_actions(ctl)


def test_agent_wait_has_no_cap_and_audits_waiting_once(ctl, monkeypatch):
    """A Win10 clone's first boot outlasted the old 300 s window: keep waiting, flag it once."""
    monkeypatch.setattr(ctl, "_WBC_AUTOCONFIG_WINDOW", 0.0)
    probes = MagicMock(side_effect=[RuntimeError("agent down")] * 20 + [{}])
    monkeypatch.setattr(ctl, "guest_call", probes)
    install = _ca_pending(ctl, monkeypatch)

    ctl._wbc_autoconfig_after_start("abc").join(5)

    install.assert_called_once_with("abc", by="auto")
    acts = _audit_actions(ctl)
    assert acts.count("wbc_autoconfig_waiting") == 1
    assert "wbc_ca_install_failed" not in acts


def test_sync_failure_with_agent_up_is_retried_then_audited(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "guest_call", MagicMock(return_value={}))
    install = _ca_pending(ctl, monkeypatch, side_effect=RuntimeError("permission denied"))

    ctl._wbc_autoconfig_after_start("abc").join(5)

    assert install.call_count == ctl._WBC_AUTOCONFIG_TRIES
    assert _audit_actions(ctl)[-1] == "wbc_ca_install_failed"


def test_deleted_instance_ends_the_wait(ctl, monkeypatch):
    _ca_pending(ctl, monkeypatch)
    calls = {"n": 0}

    def probe(*a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            monkeypatch.setattr(
                ctl.registry, "get_instance", MagicMock(side_effect=KeyError("abc"))
            )
        raise RuntimeError("agent down")

    monkeypatch.setattr(ctl, "guest_call", probe)
    t = ctl._wbc_autoconfig_after_start("abc")
    t.join(5)

    assert not t.is_alive()
    assert calls["n"] == 2


def test_nothing_to_do_makes_no_guest_call(ctl, monkeypatch):
    call = MagicMock()
    monkeypatch.setattr(ctl, "guest_call", call)

    ctl._wbc_autoconfig_after_start("abc").join(5)

    call.assert_not_called()


@pytest.mark.parametrize("action", ["start", "restart"])
def test_start_and_restart_share_post_start(ctl, monkeypatch, action):
    be = MagicMock(**{"is_running.return_value": False})
    monkeypatch.setattr(ctl, "_be", lambda iid: (ctl.registry.get_instance(iid), be))
    for name in ("_audio_prestart", "_replumb_ppc_tap", "_set_token"):
        monkeypatch.setattr(ctl, name, MagicMock())
    after = MagicMock()
    monkeypatch.setattr(ctl, "_wbc_autoconfig_after_start", after)

    ctl.power_action("abc", action)

    after.assert_called_once_with("abc")


def _proc(rc: int = 0, out: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], rc, stdout=out, stderr="")


def test_down_reports_containers_that_survive_rm(ctl, monkeypatch):
    monkeypatch.setattr(ctl.wbc, "_compose", MagicMock(return_value=_proc(1)))
    monkeypatch.setattr(ctl.wbc, "_containers_left", lambda pid: ["wbc-redis-project_p"])
    monkeypatch.setattr("rvmc.wbc.subprocess.run", MagicMock(return_value=_proc(1)))
    teardown = MagicMock()
    monkeypatch.setattr(ctl.wbc, "_spawner", lambda: teardown)

    r = ctl.wbc.down("p")

    assert r["ok"] is False
    assert "wbc-redis-project_p" in r["error"]
    teardown._teardown_net.assert_not_called()  # route/net stay so a retry can finish


def test_containers_left_filters_wbc_names(ctl, monkeypatch):
    run = MagicMock(return_value=_proc(0, "wbc-redis-project_p\n"))
    monkeypatch.setattr("rvmc.wbc.subprocess.run", run)

    assert ctl.wbc._containers_left("p") == ["wbc-redis-project_p"]
    assert "name=^wbc-(redis-|pywb-)?project_p$" in run.call_args.args[0]


def test_disable_endpoint_surfaces_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "api-state"))
    monkeypatch.setenv("RVMC_AUTH_MODE", "local")
    monkeypatch.setenv("RVMC_AUTHENTIK_URL", "")
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    from fastapi.testclient import TestClient

    api.ctl.registry.create_project("p")
    monkeypatch.setattr(
        api.ctl, "wbc_disable", lambda pid: {"ok": False, "error": "containers left: x"}
    )

    r = TestClient(api.app, raise_server_exceptions=False).post("/api/v1/projects/p/wbc/disable")

    assert r.status_code == 502
    assert "containers left" in r.json()["detail"]


def test_transport_failure_during_sync_does_not_count_as_a_try(ctl, monkeypatch):
    """A probe that answers while the sync then finds the agent gone (lease lookup flapped,
    wbcrec-test 2026-10-16) keeps waiting instead of auditing a failure after 3 quick tries."""
    monkeypatch.setattr(ctl, "guest_call", MagicMock(return_value={}))
    gone = RuntimeError("agent unreachable: legacy-TCP guest IP unknown (not booted?)")
    install = _ca_pending(ctl, monkeypatch, side_effect=[gone] * 5 + [None])

    ctl._wbc_autoconfig_after_start("abc").join(5)

    assert install.call_count == 6
    assert "wbc_ca_install_failed" not in _audit_actions(ctl)


@pytest.mark.parametrize(
    ("last", "state", "resumed"),
    [
        (None, "running", ["abc"]),
        ("wbc_ca_install_failed", "running", ["abc"]),
        ("wbc_ca_install", "running", []),
        (None, "shut off", []),
    ],
)
def test_resume_after_rvmc_restart(ctl, monkeypatch, last, state, resumed):
    if last:
        ctl._audit("auto", last, "abc", project="p")
    be = MagicMock()
    be.state.return_value = state
    monkeypatch.setattr(ctl, "backend", lambda dom: be)
    started = MagicMock()
    monkeypatch.setattr(ctl, "_wbc_autoconfig_after_start", started)

    assert ctl.wbc_autoconfig_resume() == resumed
    assert started.call_count == len(resumed)
