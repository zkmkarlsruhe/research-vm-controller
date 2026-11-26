"""VM rename must reach the registry and survive a reload (issue #1).

The controller used to assign inst.name on the deep copy handed out by
registry.get_instance() and then call registry.save(), which wrote the unchanged
stored instance back to disk: the route returned 200, the response still carried
the old name, and the rename was gone after a reload. The rename now goes through
Registry.set_instance_name().
"""

import importlib
import os

import pytest
from vmctl_core.instance import VMInstance
from vmctl_core.project import Registry


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-rename-state")
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_AUTH_MODE"] = "local"  # single-user self-host: no auth headers needed
    os.environ["RVMC_AUTHENTIK_URL"] = ""
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    return api


@pytest.fixture
def world(appmod, monkeypatch):
    reg = appmod.ctl.registry
    reg.projects.clear()
    reg.create_project("demo")
    reg.add_instance(
        VMInstance(
            id="review-vm",
            project_id="demo",
            base_id="win7",
            domain_name="d-review-vm",
            overlay_path="/tmp/review-vm.qcow2",
            xml_path="/tmp/review-vm.xml",
        )
    )
    # instance_view() talks to libvirt for the VNC endpoint — the rename path doesn't
    # need a hypervisor, so keep the view to the two fields under test.
    monkeypatch.setattr(
        appmod.ctl, "instance_view", lambda inst, states=None: {"id": inst.id, "name": inst.name}
    )
    return reg


@pytest.fixture
def client(appmod):
    from fastapi.testclient import TestClient

    return TestClient(appmod.app, raise_server_exceptions=False)


def _reloaded_name(reg):
    return Registry(reg.state_dir).get_instance("review-vm").name


def test_rename_route_persists(client, world):
    r = client.post("/api/v1/instances/review-vm/rename", json={"name": "Exhibit A"})
    assert r.status_code == 200
    assert r.json()["name"] == "Exhibit A"
    assert world.get_instance("review-vm").name == "Exhibit A"
    assert _reloaded_name(world) == "Exhibit A"


def test_rename_route_trims_and_clears(client, world):
    client.post("/api/v1/instances/review-vm/rename", json={"name": "  Exhibit A  "})
    assert _reloaded_name(world) == "Exhibit A"

    r = client.post("/api/v1/instances/review-vm/rename", json={"name": "   "})
    assert r.status_code == 200
    assert r.json()["name"] is None
    assert _reloaded_name(world) is None


def test_controller_rename_persists(appmod, world):
    inst = appmod.ctl.rename_instance("review-vm", "Exhibit A", by="tester")
    assert inst.name == "Exhibit A"
    assert _reloaded_name(world) == "Exhibit A"
