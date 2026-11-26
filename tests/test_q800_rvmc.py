"""Q800 lifecycle and backend operations; VA1 integration lives in test_agentwire.py."""

from __future__ import annotations

from pathlib import Path

import pytest
from vmctl_core.backends import Q800Backend

from rvmc.controller import CapabilityUnsupported, ResearchController

CATALOG = """bases:
- id: q800-system753
  path: q800-753-agent-golden.qcow2
  os: system-7.5.3
  agent: true
  hw: {arch: m68k, machine: q800, backend: q800, nvram: q800-753-pram.qcow2,
       rom_checksum: F1ACAD13, memory_mb: 128, vcpus: 1, mac_screen: 640x480x8}
"""


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    bases = tmp_path / "bases"
    bases.mkdir()
    (bases / "catalog.yaml").write_text(CATALOG)
    (bases / "q800-753-agent-golden.qcow2").write_bytes(b"g")
    (bases / "q800-753-pram.qcow2").write_bytes(b"p")
    fake_img = tmp_path / "qemu-img"
    fake_img.write_text('#!/bin/sh\nfor a; do last=$a; done\n: > "$last"\n')
    fake_img.chmod(0o755)
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(bases / "catalog.yaml"))
    monkeypatch.setenv("VMCTL_QEMU_IMG_BIN", str(fake_img))
    started = []
    monkeypatch.setattr(Q800Backend, "start", lambda self, **kw: started.append(self.name))
    monkeypatch.setattr(Q800Backend, "is_running", lambda self: bool(started))
    monkeypatch.setattr(Q800Backend, "vnc_endpoint", lambda self: ("127.0.0.1", 6101))
    c = ResearchController()
    c.registry.create_project("p")
    c._started = started
    return c


def test_start_instance_uses_the_q800_backend(ctl):
    inst = ctl.start_instance("p", "q800-system753")
    assert ctl._started == [inst.domain_name]
    be = ctl.backend(inst.domain_name)
    assert isinstance(be, Q800Backend)
    spec = be.spec()
    assert spec["disk"] == inst.overlay_path and inst.xml_path.endswith(".q800.json")
    assert spec["pram"] == str(ctl.q800_dir(inst.domain_name) / "pram.qcow2")
    assert spec["rom_checksum"] == "F1ACAD13"
    view = ctl.instance_view(inst)
    assert view["vnc"] == "127.0.0.1:6101" and view["guest_os"].startswith("System 7")
    assert view["agent_runtime"]["language"] == "none"
    assert "agentbox" in view["log_sources"] and "breadcrumb" not in view["log_sources"]
    assert view["agent"] is None  # running, heartbeat has not polled it yet
    ctl.agent_health.ok(inst.id, 50.0)
    ctl.agent_health.miss(inst.id)
    assert ctl.instance_view(inst)["agent"] == "slow"  # one miss: answering lately
    ctl.agent_health.miss(inst.id)
    ctl.agent_health.miss(inst.id)
    assert ctl.instance_view(inst)["agent"] == "unreachable"
    # destroy removes the overlay, the definition and the per-instance dir (PRAM, sockets)
    ctl._started.clear()
    ctl.destroy_instance(inst.id)
    assert not Path(inst.overlay_path).exists() and not Path(inst.xml_path).exists()
    assert not ctl.q800_dir(inst.domain_name).exists()


def test_live_snapshots_are_allowed_on_q800(ctl, monkeypatch):
    inst = ctl.start_instance("p", "q800-system753")
    seen = []
    monkeypatch.setattr(Q800Backend, "snapshot_create", lambda self, n, **kw: seen.append(("c", n)))
    monkeypatch.setattr(Q800Backend, "snapshot_revert", lambda self, n: seen.append(("r", n)))
    ctl.snapshot_create(inst.id, "ready")
    ctl.snapshot_revert(inst.id, "ready")
    assert seen == [("c", "ready"), ("r", "ready")]


def test_screenshot_uses_qmp_not_the_agent(ctl, monkeypatch):
    inst = ctl.start_instance("p", "q800-system753")
    monkeypatch.setattr(Q800Backend, "screenshot", lambda self, screen=0: b"\x89PNG qmp")
    assert ctl.screenshot(inst.id) == b"\x89PNG qmp"


def test_start_failure_rolls_back_the_clone(ctl, monkeypatch):
    def boom(self, **kw):
        raise RuntimeError("qemu died")

    monkeypatch.setattr(Q800Backend, "start", boom)
    with pytest.raises(RuntimeError):
        ctl.start_instance("p", "q800-system753")
    assert not list((ctl.registry.overlays_dir).glob("*.qcow2"))
    assert not list((Path(ctl.config.state_dir) / "q800").glob("*"))


def test_xml_endpoints_refused_and_hardware_is_memory_only(ctl):
    inst = ctl.start_instance("p", "q800-system753")
    with pytest.raises(CapabilityUnsupported):
        ctl.get_xml(inst.id)
    hw = ctl.get_hardware(inst.id)
    assert hw["machine"] == "q800" and hw["memory_mb"] == 128
    res = ctl.set_hardware(inst.id, {"memory_mb": 256, "machine": "q800"})
    assert res["deferred"] == ["memory_mb"] and ctl.get_hardware(inst.id)["memory_mb"] == 256
    with pytest.raises(CapabilityUnsupported, match="vcpus"):
        ctl.set_hardware(inst.id, {"vcpus": 4})
    with pytest.raises(ValueError):
        ctl.set_hardware(inst.id, {"memory_mb": -1})
    assert ctl.get_hardware(inst.id)["memory_mb"] == 256  # previous value kept


def test_q800_uses_the_controllers_docker_command(ctl):
    assert ctl.mac_settings.docker_bin == ctl.config.docker_cmd
