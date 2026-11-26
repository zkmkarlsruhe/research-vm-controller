"""Two leaks found in the 2026-10-15 golden rebake.

1. ``destroy_instance`` removed only the main overlay + XML; the macOS aux overlays
   (``<domain>-aux<i>.qcow2``, written by vmctl_core.clone_base) stayed in overlays/ after a purge.
2. A shim plugin in the GLOBAL registry made every project ``gateway_needed``, so
   ``_wbc_autoconfig_instance`` wrote the project proxy into guests of a ``wbc: false`` project.
   The guest proxy is gone; the stale-proxy cleanup it needed is tested here.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    c = ResearchController()
    c.registry.create_project("p")
    return c


def _add(ctl, iid: str) -> VMInstance:
    od = ctl.registry.overlays_dir
    od.mkdir(parents=True, exist_ok=True)
    dom = f"rvmc-p-{iid}"
    inst = VMInstance(
        id=iid,
        project_id="p",
        base_id="macos-10.6-snowleopard",
        domain_name=dom,
        overlay_path=str(od / f"{dom}.qcow2"),
        xml_path=str(od / f"{dom}.xml"),
    )
    ctl.registry.add_instance(inst)
    for name in (f"{dom}.qcow2", f"{dom}.xml", f"{dom}-aux0.qcow2", f"{dom}-aux1.qcow2"):
        (od / name).write_bytes(b"")
    return inst


def test_destroy_removes_own_aux_overlays_only(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "backend", lambda domain: MagicMock())
    _add(ctl, "abc")
    _add(ctl, "abcd")  # name starts with the first domain's name: must survive
    od = ctl.registry.overlays_dir
    (od / "rvmc-p-abc-aux0.qcow2.bak").write_bytes(b"")  # not an aux overlay name

    ctl.destroy_instance("abc")

    assert sorted(p.name for p in od.iterdir()) == [
        "rvmc-p-abc-aux0.qcow2.bak",
        "rvmc-p-abcd-aux0.qcow2",
        "rvmc-p-abcd-aux1.qcow2",
        "rvmc-p-abcd.qcow2",
        "rvmc-p-abcd.xml",
    ]


def test_autoconfig_skips_gateway_for_wbc_off_project_with_global_shim(ctl, tmp_path, monkeypatch):
    shim = tmp_path / "plugins" / "legacy-shim"
    shim.mkdir(parents=True)
    (shim / "manifest.yaml").write_text('id: legacy-shim\nbackend_host: "192.168.29.29"\n')
    inst = _add(ctl, "abc")
    assert not ctl.wbc.is_enabled("p")
    call = MagicMock()
    monkeypatch.setattr(ctl.wbc, "ensure_gateway", call)
    monkeypatch.setattr(ctl, "guest_call", call)

    ctl._wbc_autoconfig_instance(inst.id)

    call.assert_not_called()


def test_delete_project_downs_leftover_gateway_stack(ctl, monkeypatch):
    assert not ctl.wbc.gateway_needed("p")
    cf = ctl.wbc._compose_file("p")
    cf.parent.mkdir(parents=True, exist_ok=True)
    cf.write_text("services: {}\n")
    down = MagicMock()
    monkeypatch.setattr(ctl.wbc, "down", down)
    for name in ("owui", "spawner", "libvirt_nets"):
        monkeypatch.setattr(ctl, name, MagicMock())

    ctl.delete_project("p")

    down.assert_called_once_with("p", purge=False)


def test_delete_project_drops_wbc_state_entry(ctl, monkeypatch):
    ctl.registry.create_project("q")
    ctl.wbc.set_config("p", target_date="20010911")
    ctl.wbc.set_config("q", target_date="19990101")
    for name in ("owui", "spawner", "libvirt_nets"):
        monkeypatch.setattr(ctl, name, MagicMock())
    monkeypatch.setattr(ctl.wbc, "down", MagicMock())

    ctl.delete_project("p")

    state = ctl.wbc._load_state()
    assert "p" not in state
    assert state["q"]["target_date"] == "19990101"
