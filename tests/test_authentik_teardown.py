"""remove_project_access must honour the group-DELETE status (a 403/500 used to report ok),
and delete_project must surface a failed Authentik cleanup without aborting the delete."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import rvmc.authentik as authentik_mod
from rvmc.authentik import AuthentikClient


class FakeAuthentik(AuthentikClient):
    """AuthentikClient with the HTTP layer replaced: GET group lookups return the
    configured groups, DELETE returns the configured status per group pk."""

    def __init__(self, groups: dict[str, int], delete_status: dict[int, int]):
        super().__init__(base="http://ak", token="t")
        self.groups = groups  # name -> pk
        self.delete_status = delete_status  # pk -> HTTP status
        self.deleted: list[int] = []

    def req(self, method, path, body=None):
        if method == "GET":
            name = path.split("?name=", 1)[1]
            pk = self.groups.get(name)
            return 200, {"results": [{"pk": pk, "name": name}] if pk else []}
        assert method == "DELETE"
        pk = int(path.rstrip("/").rsplit("/", 1)[1])
        self.deleted.append(pk)
        status = self.delete_status[pk]
        return status, ("" if status == 204 else {"detail": f"err {status}"})


def test_204_and_missing_group_is_ok():
    c = FakeAuthentik({"proj-x": 1}, {1: 204})
    assert c.remove_project_access("x")["ok"] is True
    assert c.deleted == [1]


def test_404_counts_as_already_gone():
    c = FakeAuthentik({"proj-x": 1, "proj-x-admin": 2}, {1: 404, 2: 204})
    assert c.remove_project_access("x")["ok"] is True


@pytest.mark.parametrize("status", [403, 500])
def test_error_status_is_not_ok(status):
    c = FakeAuthentik({"proj-x": 1, "proj-x-admin": 2}, {1: 204, 2: status})
    res = c.remove_project_access("x")
    assert res["ok"] is False
    assert res["failed"] == [
        {"group": "proj-x-admin", "status": status, "detail": f"{{'detail': 'err {status}'}}"}
    ]


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    from rvmc.controller import ResearchController

    c = ResearchController()
    c.registry.create_project("p")
    monkeypatch.setattr(c.spawner, "down", lambda *a, **k: None)
    monkeypatch.setattr(c.owui, "unregister_project", lambda *a, **k: None)
    monkeypatch.setattr(c.wbc, "gateway_needed", lambda *a, **k: False)
    monkeypatch.setattr(c.libvirt_nets, "teardown", lambda *a, **k: None)
    return c


def test_delete_project_surfaces_authentik_failure(ctl, monkeypatch):
    fake = FakeAuthentik({"proj-p": 1, "proj-p-admin": 2}, {1: 204, 2: 403})
    monkeypatch.setattr(authentik_mod, "client_from_config", lambda _cfg: fake)
    out = ctl.delete_project("p")
    assert "p" not in ctl.registry.projects  # best-effort: delete still completes
    assert out["authentik_cleanup_failed"]["failed"][0]["status"] == 403


def test_delete_project_clean_authentik_has_no_failure_key(ctl, monkeypatch):
    fake = FakeAuthentik({"proj-p": 1, "proj-p-admin": 2}, {1: 204, 2: 204})
    monkeypatch.setattr(authentik_mod, "client_from_config", lambda _cfg: fake)
    assert "authentik_cleanup_failed" not in ctl.delete_project("p")


def test_delete_project_unconfigured_authentik_is_not_a_failure(ctl, monkeypatch):
    monkeypatch.setattr(
        authentik_mod, "client_from_config", lambda _cfg: AuthentikClient(base="", token="")
    )
    assert "authentik_cleanup_failed" not in ctl.delete_project("p")


def test_delete_project_authentik_exception_is_surfaced(ctl, monkeypatch):
    boom = MagicMock()
    boom.remove_project_access.side_effect = RuntimeError("down")
    monkeypatch.setattr(authentik_mod, "client_from_config", lambda _cfg: boom)
    out = ctl.delete_project("p")
    assert out["authentik_cleanup_failed"] == {"ok": False, "reason": "exception", "detail": "down"}
