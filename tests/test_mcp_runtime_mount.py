"""A project created while the app runs must get its /mcp/<pid> endpoint (issue: OWUI chat).

The per-project MCP endpoints were mounted once, from the project list at import. A project
created afterwards got an OWUI tool-server connection pointing at an endpoint that did not
exist — /mcp/<pid> answered 404 and that project's chat silently had no tools until the next
restart. The provisioner now mounts it through the `on_project_created` hook.
"""

import importlib
import os

import pytest

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}
TOKEN = "test-mcp-token"


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-mount-state")
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_MCP_TOKEN"] = TOKEN
    os.environ["RVMC_AUTHENTIK_URL"] = ""
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    return api


def _initialize(client, pid: str) -> int:
    r = client.post(
        f"/mcp/{pid}/",
        json=INIT,
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/json, text/event-stream",
        },
    )
    return r.status_code


def test_hook_is_wired(appmod):
    # The API layer owns the ASGI mounts; the provisioner is the choke point every
    # in-process create passes through. Without this wiring the fix is dead code.
    assert appmod.ctl.provisioner.on_project_created is appmod._ensure_mcp_mount


def test_runtime_project_gets_a_mounted_endpoint(appmod):
    from fastapi.testclient import TestClient

    pid = "created-at-runtime"
    with TestClient(appmod.app, raise_server_exceptions=False) as client:
        assert _initialize(client, pid) == 404  # nothing mounted for it yet

        appmod.ctl.registry.create_project(pid)
        appmod.ctl.provisioner.on_project_created(pid)

        assert _initialize(client, pid) == 200
        # idempotent: a second call must not mount a duplicate route
        before = len(appmod.app.router.routes)
        appmod.ctl.provisioner.on_project_created(pid)
        assert len(appmod.app.router.routes) == before


def test_runtime_mount_precedes_the_global_endpoint(appmod):
    """Starlette matches routes in order and Mount("/mcp") also matches /mcp/<pid>/… ,
    so a runtime mount appended after it would never be reached."""
    from starlette.routing import Mount

    routes = appmod.app.router.routes
    idx = {
        r.path: i
        for i, r in enumerate(routes)
        if isinstance(r, Mount) and r.path.startswith("/mcp")
    }
    assert idx["/mcp/created-at-runtime"] < idx["/mcp"]
