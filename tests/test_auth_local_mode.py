"""`auth_mode=local` (self-host single-user) access tests.

The default `authentik` mode requires an Authentik forward-auth header on every request
(headerless => 401) — proven in test_api_rbac.py. The opt-in `local` mode inverts that for
a solo self-hoster: NO auth headers, NO Authentik, every caller is the local owner who sees
and does everything. These tests pin that contract so the open-source local path can't
regress into either "still 401s" or "leaks the multi-tenant gate".

The module reloads config + api under RVMC_AUTH_MODE=local BEFORE importing the app (the app
instantiates a module-level controller at import time).
"""

import importlib
import os

import pytest


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-local-state")
    prev = {
        k: os.environ.get(k) for k in ("RVMC_STATE_DIR", "RVMC_AUTH_MODE", "RVMC_AUTHENTIK_URL")
    }
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_AUTH_MODE"] = "local"
    os.environ["RVMC_AUTHENTIK_URL"] = ""  # must never be consulted in local mode
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    yield api
    # restore env + module state so sibling test modules see the default mode again.
    for k, v in prev.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    importlib.reload(cfgmod)
    importlib.reload(api)


@pytest.fixture
def client(appmod):
    from fastapi.testclient import TestClient

    return TestClient(appmod.app, raise_server_exceptions=False)


def test_headerless_request_is_the_local_owner(client):
    """No auth headers at all — in authentik mode this is a 401; in local mode it is the
    owner."""
    r = client.get("/api/v1/me")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["username"] == "local"
    assert body["role"] == "owner"


def test_owner_reaches_the_global_admin_surface(client):
    """create_project is admin_user-gated (owner/global-admin only). The local owner passes
    with no headers, no groups, no Authentik."""
    r = client.post("/api/v1/projects", json={"id": "solo", "groups": []})
    assert r.status_code == 200, r.text
    assert r.json()["id"] == "solo"


def test_owner_sees_every_project_without_group_membership(client):
    """A project route is `me` + require_project gated. The local owner (empty groups) still
    sees the project — proving is_admin short-circuits the group check."""
    client.post("/api/v1/projects", json={"id": "art1", "groups": ["proj-art1"]})
    r = client.get("/api/v1/projects/art1")
    assert r.status_code == 200, r.text


def test_local_mode_never_calls_authentik(appmod, monkeypatch):
    """Belt-and-braces: resolving identity in local mode must not touch the Authentik client
    (no network, no config needed). Blow up if client_from_config is ever constructed."""
    import rvmc.authentik as ak

    def _boom(*a, **k):
        raise AssertionError("Authentik client must not be built in auth_mode=local")

    monkeypatch.setattr(ak, "client_from_config", _boom)
    from fastapi.testclient import TestClient

    c = TestClient(appmod.app, raise_server_exceptions=False)
    assert c.get("/api/v1/me").status_code == 200
