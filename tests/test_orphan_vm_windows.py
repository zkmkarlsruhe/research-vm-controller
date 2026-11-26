"""Regression coverage for the 2026-07-25 orphan-VM fixes in ResearchController.

Two windows used to leak a live libvirt domain that the registry never tracked:

1. ``delete_project`` destroyed instances best-effort (log-only) then removed the project from the
   registry UNCONDITIONALLY — so if a ``destroy_instance`` hung (virsh TimeoutExpired) the domain
   stayed defined/running while its registry handle vanished. It now raises ``ProjectDeleteError``
   and keeps the project when any destroy fails.

2. ``start_instance`` registered the instance AFTER ``be.start()`` succeeded; an exception in that
   window left a running, unregistered domain. The rollback now also stop+undefines a
   started-but-unregistered domain.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

import rvmc.controller as controller_mod
from rvmc.controller import ProjectDeleteError, ResearchController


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
            base_id="win7",
            domain_name="rvmc-p-i1",
            overlay_path=str(tmp_path / "i1.qcow2"),
            xml_path=str(tmp_path / "i1.xml"),
        )
    )
    return c


# --- delete_project: a failed destroy must NOT drop the registry entry -------------------------


def test_delete_project_aborts_and_keeps_registry_when_destroy_hangs(ctl, monkeypatch):
    def hung_destroy(iid):
        raise subprocess.TimeoutExpired(cmd="virsh destroy", timeout=30)

    monkeypatch.setattr(ctl, "destroy_instance", hung_destroy)

    with pytest.raises(ProjectDeleteError):
        ctl.delete_project("p")

    # the project (and its instance handle) is STILL tracked — not orphaned
    assert "p" in ctl.registry.projects
    assert {i.id for i in ctl.registry.list_instances("p")} == {"i1"}


def test_delete_project_removes_project_when_destroys_succeed(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "destroy_instance", lambda iid: None)
    # neutralise the best-effort external cleanups so the test doesn't shell out
    monkeypatch.setattr(ctl.spawner, "down", lambda *a, **k: None)
    monkeypatch.setattr(ctl.owui, "unregister_project", lambda *a, **k: None)
    monkeypatch.setattr(ctl.wbc, "is_enabled", lambda *a, **k: False)
    monkeypatch.setattr(
        controller_mod, "client_from_config", lambda *_a, **_k: MagicMock(), raising=False
    )

    ctl.registry.create_project("q")
    tok = ctl.mcp_access_tokens.mint("p", "marc")["token"]
    keep = ctl.mcp_access_tokens.mint("q", "marc")["token"]
    out = ctl.delete_project("p")
    assert out["deleted"] == "p"
    assert "p" not in ctl.registry.projects
    # its API tokens go with it (a re-created "p" must not inherit them); others stay
    assert out["revoked_tokens"] == 1
    assert ctl.mcp_access_tokens.verify(tok, "p") is None
    assert ctl.mcp_access_tokens.verify(keep, "q") is not None


def test_orphan_tokens_of_deleted_projects_purged_on_start(ctl):
    """Tokens left by deletes before revoke-on-delete existed are unreachable through the
    API (revoke needs the project, 404) — the controller drops them at start."""
    ctl.mcp_access_tokens.mint("gone", "marc")
    live = ctl.mcp_access_tokens.mint("p", "marc")["token"]
    c2 = ResearchController()
    assert c2.mcp_access_tokens.list("gone") == []
    assert c2.mcp_access_tokens.verify(live, "p") is not None


def test_orphan_wbc_configs_of_deleted_projects_pruned_on_start(ctl):
    """wbc.json entries left by deletes before delete_project forgot them are dropped at start
    (audited); live projects keep their config."""
    import json

    ctl.wbc._put_config("gone", {"enabled": False})
    ctl.wbc._put_config("p", {"enabled": True, "warcs": ["w"]})
    c2 = ResearchController()
    assert json.loads(c2.wbc.state_file.read_text()) == {"p": {"enabled": True, "warcs": ["w"]}}
    log = (c2.wbc.state_dir / "audit.log").read_text()
    assert '"action": "wbc_config_pruned"' in log and '"projects": ["gone"]' in log


# --- start_instance: rollback a started-but-unregistered domain --------------------------------


def test_start_instance_rolls_back_started_domain_on_register_failure(ctl, monkeypatch):
    be = MagicMock()
    monkeypatch.setattr(ctl, "backend", lambda domain: be)
    # isolation is on by default: neutralise the per-project libvirt-net creation (no virsh
    # in CI) — this test exercises the domain rollback, not net lifecycle.
    monkeypatch.setattr(
        ctl.libvirt_nets,
        "ensure",
        lambda pid: SimpleNamespace(name="rvmc-p0", gateway="10.177.0.1"),
    )
    monkeypatch.setattr(ctl.webstore, "_ensure_dns_on", lambda *a: {"ok": True})
    base = MagicMock()
    base.hw.agent_channel = False
    base.hw.backend, base.hw.arch = "", "x86_64"  # a libvirt base (not the q800 process backend)
    monkeypatch.setattr(ctl, "catalog", lambda: MagicMock(get=lambda b: base))
    monkeypatch.setattr(ctl, "agent_sock_path", lambda d: str(d) + ".sock")
    monkeypatch.setattr(
        controller_mod,
        "clone_base",
        lambda *a, **k: (
            str(k.get("overlays_dir", "/tmp")) + "/ovl.qcow2",
            str(k.get("xml_dir", "/tmp")) + "/dom.xml",
        ),
    )
    # the failure under test: registration blows up AFTER the domain is started
    monkeypatch.setattr(
        ctl.registry, "add_instance", MagicMock(side_effect=RuntimeError("save failed"))
    )

    with pytest.raises(RuntimeError, match="save failed"):
        ctl.start_instance("p", "win7")

    assert be.start.called, "sanity: the domain was started"
    assert be.stop.called and be.undefine.called, "rollback must tear down the started domain"


# --- the API maps the abort to a 503, not a silent 500 or 409 ----------------------------------


def test_api_maps_project_delete_error_to_503():
    from rvmc.api import app

    handler = app.exception_handlers.get(ProjectDeleteError)
    assert handler is not None, (
        "ProjectDeleteError must be registered (FastAPI dispatches by exact type)"
    )
    import asyncio

    resp = asyncio.run(handler(None, ProjectDeleteError("still tracked; retry")))
    assert resp.status_code == 503
