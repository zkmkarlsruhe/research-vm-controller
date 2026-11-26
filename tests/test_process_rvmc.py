"""Process bases use the core runtime and portable bundle without libvirt or a guest agent."""

from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

import pytest
from vmctl_core import promotion
from vmctl_core.backends import BackendError, ProcessBackend, ProcessSpec
from vmctl_core.drive import ArtworkDrive

from rvmc.controller import CapabilityUnsupported, ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    bases = tmp_path / "bases"
    bases.mkdir()
    (bases / "disk.img").write_bytes(b"golden")
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name in ("Xvfb", "x11vnc", "emulator", "ffmpeg"):
        script = binaries / name
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, os, signal, sys, time\n"
            "from pathlib import Path\n"
            f"name = {name!r}\n"
            "if name == 'ffmpeg':\n"
            "    sys.stdout.buffer.write(b'\\x89PNG fake display')\n"
            "    sys.exit(0)\n"
            "if name == 'Xvfb':\n"
            "    ready = Path('display-' + sys.argv[1][1:])\n"
            "    ready.write_text(str(os.getpid()))\n"
            "    def stop(*args):\n"
            "        ready.unlink(missing_ok=True)\n"
            "        sys.exit(0)\n"
            "    signal.signal(signal.SIGTERM, stop)\n"
            "time.sleep(60)\n"
        )
        script.chmod(0o755)
    # Deliberately declares an agent and Mac hardware: process semantics must take precedence.
    (bases / "catalog.yaml").write_text(
        "bases:\n- id: process-work\n  path: disk.img\n  os: mac-os-9.2.2\n"
        "  agent: true\n  hw:\n    backend: process\n    arch: ppc\n"
        "    machine: mac99\n    sound: onboard\n"
        "    process:\n      argv: [emulator, disk.img]\n"
    )
    monkeypatch.setenv("PATH", f"{binaries}:{os.environ['PATH']}")
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(bases / "catalog.yaml"))
    c = ResearchController()
    c.registry.create_project("p")

    class PortProbe:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def bind(self, endpoint):
            if endpoint[1] == 5980:
                raise OSError("port in use")

    monkeypatch.setattr("rvmc.controller.socket.socket", PortProbe)
    # Fake Xvfb announces readiness in its own instance directory, without touching host X sockets.
    monkeypatch.setattr(
        "vmctl_core.backends.process._display_accepts_clients",
        lambda path: any((tmp_path / "state" / "process").glob(f"*/display-{Path(path).name[1:]}")),
    )
    monkeypatch.setattr("vmctl_core.backends.process.STOP_TIMEOUT_S", 0.5)

    def forbidden(*args, **kwargs):
        pytest.fail("process instance reached libvirt, networking, audio, or a guest agent")

    for method in (
        "_libvirt_states",
        "_clone_libvirt",
        "_project_network",
        "_ppc_bridge",
        "_wbc_autoconfig_after_start",
        "_hw_persistent_xml",
        "audio_daemon_ok",
        "audio_ensure_sink",
        "audio_remove_sink",
        "_agent_client",
    ):
        monkeypatch.setattr(c, method, forbidden)
    yield c
    for spec in (tmp_path / "state" / "process").glob("*/process.json"):
        ProcessBackend(spec.parent.name, instance_dir=spec.parent).stop()


def test_start_screen_and_unique_endpoints(ctl):
    first = ctl.start_instance("p", "process-work")
    be = ctl.backend(first.domain_name)
    assert isinstance(be, ProcessBackend) and be.is_running()
    assert ctl._is_process(first)
    assert be.spec.virtual_display and be.spec.vnc_port != 5980
    assert Path(first.overlay_path).read_bytes() == b"golden"
    assert first.xml_path.endswith(".process.json")
    assert ProcessSpec.model_validate_json(Path(first.xml_path).read_text()) == be.spec
    view = ctl.instance_view(first, {})
    assert view["state"] == "running"
    assert view["vnc"] == f"127.0.0.1:{be.spec.vnc_port}"
    assert view["agent"] is None and not view["agent_runtime"]["available"]
    assert "agent" not in view["capabilities"]
    assert view["debug"]["hear_network"] == view["debug"]["hear_audio"] == "none"
    info = ctl.vnc_info(first.id)
    assert info["token"] and info["token"] in info["path"]
    assert ctl.screenshot(first.id) == b"\x89PNG fake display"
    ctl.stop_instance(first.id)
    second = ctl.start_instance("p", "process-work")
    other = ctl.backend(second.domain_name)
    assert other.spec.display != be.spec.display and other.spec.vnc_port != be.spec.vnc_port
    ctl.power_action(first.id, "start")
    assert be.is_running() and other.is_running()


def test_power_and_cold_snapshots(ctl):
    inst = ctl.start_instance("p", "process-work")
    be = ctl.backend(inst.domain_name)
    with pytest.raises(BackendError, match="stop the emulator"):
        ctl.snapshot_create(inst.id, "ready")
    assert ctl.stop_instance(inst.id)["path"] == "process"
    ctl.snapshot_create(inst.id, "ready")
    assert ctl.snapshot_list(inst.id) == ["ready"]
    Path(inst.overlay_path).write_bytes(b"changed")
    ctl.power_action(inst.id, "start")
    ctl.snapshot_revert(inst.id, "ready")
    assert not be.is_running() and Path(inst.overlay_path).read_bytes() == b"golden"
    ctl.power_action(inst.id, "start")
    for action in ("reset", "restart"):
        old_pid = (be.instance_dir / "process.emulator.pid").read_text()
        ctl.power_action(inst.id, action)
        assert be.is_running()
        assert (be.instance_dir / "process.emulator.pid").read_text() != old_pid
    ctl.power_action(inst.id, "shutdown")
    assert not be.is_running()
    ctl.snapshot_delete(inst.id, "ready")
    assert ctl.snapshot_list(inst.id) == []


def test_agent_network_audio_and_xml_unavailable(ctl):
    inst = ctl.start_instance("p", "process-work")
    for call in (
        lambda: ctl.guest_call(inst.id, "list_processes"),
        lambda: ctl._agent_ping(inst),
    ):
        with pytest.raises(CapabilityUnsupported, match="no guest agent"):
            call()
    status = ctl.guest_status(inst.id, probe=True)
    assert status["state"] == "unavailable" and not status["reachable"]
    assert ctl.agent_health.view(inst.id) is None
    assert ctl.audio_source(inst.id) is None
    assert not ctl.audio_status(inst.id)["available"]
    assert ctl._wbc_prepare(inst.id) == ()
    ctl._heartbeat_pass()
    assert ctl.list_instances("p")[0]["state"] == "running"
    for call in (
        lambda: ctl.capture_start(inst.id),
        lambda: ctl.set_audio_capture(inst.id),
        lambda: ctl.get_xml(inst.id),
        lambda: ctl.set_xml(inst.id, "<domain/>"),
        lambda: ctl.revert_xml(inst.id),
        lambda: ctl.export_domain_xml(inst.id),
        lambda: ctl.get_hardware(inst.id),
        lambda: ctl.set_hardware(inst.id, {"memory_mb": 512}),
    ):
        with pytest.raises(CapabilityUnsupported, match="process"):
            call()
    assert not ctl._send_input_events(inst, [])["ok"]


def test_destroy_removes_runtime_spec_and_registration(ctl):
    inst = ctl.start_instance("p", "process-work")
    be = ctl.backend(inst.domain_name)
    ctl.destroy_instance(inst.id)
    assert not be.is_running()
    assert not Path(inst.overlay_path).exists() and not Path(inst.xml_path).exists()
    assert not ctl.process_dir(inst.domain_name).exists()
    assert ctl.registry.list_instances() == []


@pytest.mark.parametrize("failure", ["clone", "start", "register", "token"])
def test_failure_rolls_back_everything(ctl, monkeypatch, failure):
    started = []
    original_start = ProcessBackend.start

    def start(self):
        started.append(self)
        original_start(self)
        if failure == "start":
            raise RuntimeError("failed start")

    monkeypatch.setattr(ProcessBackend, "start", start)
    if failure == "clone":

        def clone(*args, **kw):
            kw["instance_dir"].mkdir(parents=True)
            kw["spec_dir"].mkdir(parents=True, exist_ok=True)
            (kw["spec_dir"] / f"{kw['domain_name']}.process.json").write_text("partial")
            raise RuntimeError("failed clone")

        monkeypatch.setattr("rvmc.controller.clone_process", clone)
    elif failure == "register":
        original_add = ctl.registry.add_instance

        def add(inst):
            original_add(inst)
            raise RuntimeError("failed register")

        monkeypatch.setattr(ctl.registry, "add_instance", add)
    elif failure == "token":

        def token(*args):
            raise RuntimeError("failed token")

        monkeypatch.setattr(ctl, "_set_token", token)
    with pytest.raises(RuntimeError, match="failed"):
        ctl.start_instance("p", "process-work")
    assert all(not be.is_running() for be in started)
    assert ctl.registry.list_instances() == []
    assert not list((Path(ctl.config.state_dir) / "process").glob("*"))
    assert not list(ctl.registry.xml_dir.glob("*.process.json"))


def test_promote_sealed_process_bundle_and_pack_zip(ctl, monkeypatch, tmp_path):
    drive = ArtworkDrive.create(ctl.config.drives_root, "p")
    pdir = drive.plugin_dir / "sample-work"
    pdir.mkdir(parents=True)
    (pdir / "manifest.yaml").write_text(
        "id: sample-work\nname: Process work\nversion: 1.2.0\nlicense: MIT\n"
        "target: {base_id: process-work}\n"
    )
    (pdir / "plugin.py").write_text("def setup(registry): pass\n")
    drive.archive_dir.mkdir(parents=True, exist_ok=True)
    (drive.archive_dir / "capture.warc").write_bytes(b"archive")
    monkeypatch.setattr(ctl.savepoints, "create", lambda *a, **kw: {"commit": "abc123"})
    inst = ctl.start_instance("p", "process-work")
    with pytest.raises(RuntimeError, match="stop it before promoting"):
        ctl.promoter.promote("p", "sample-work")
    ctl.stop_instance(inst.id)
    ctl.snapshot_create(inst.id, "ready")
    # Executable media must stay executable through the exporter's unseal/augment/reseal cycle.
    be = ctl.backend(inst.domain_name)
    media = tmp_path / "media"
    media.write_bytes(b"executable media")
    media.chmod(0o755)
    (be.instance_dir / "runtime").symlink_to(media)
    be.spec.media = {"runtime": str(media)}
    be.spec.media_sha256 = {"runtime": promotion.sha256_file(media)}
    (be.instance_dir / "process.json").write_text(be.spec.model_dump_json())
    for _ in range(2):
        result = ctl.promoter.promote("p", "sample-work", include_archive=True, by="marc")
        assert result["profile"] == "process" and result["ready_snapshot"] == ""
    bundle = drive.exhibition_dir / result["bundle"]
    assert promotion.verify_bundle(bundle)["ok"]
    spec = ProcessSpec.model_validate_json((bundle / "vm/process.json").read_text())
    assert not spec.virtual_display and spec.display == ":0" and spec.vnc_port == 0
    assert (bundle / "vm/disk.img").read_bytes() == b"golden"
    assert not (bundle / "vm/runtime").is_symlink()
    assert (bundle / "vm/runtime").stat().st_mode & 0o777 == 0o555
    assert (bundle / "plugin/plugin.py").is_file()
    assert (bundle / "conservation/archive/capture.warc").read_bytes() == b"archive"
    provenance = promotion.read_yaml(bundle / promotion.PROVENANCE)
    assert provenance == {
        "origin_project": "p",
        "git_commit": "abc123",
        "exported_by": "marc",
        "exported_at": provenance["exported_at"],
        "license": "MIT",
    }
    assert drive.load().stage == "exhibition"
    listing = ctl.promoter.bundles("p", catalog_url="https://catalog.test")
    assert listing[0]["download_url"].endswith(f"/p/{bundle.name}/download.zip")
    archive = tmp_path / "bundle.zip"
    packed = promotion.pack_bundle_zip(bundle, archive)
    assert packed["profile"] == "process" and not packed["baked"]
    with zipfile.ZipFile(archive) as zf:
        assert zf.read(f"{bundle.name}/vm/disk.img") == b"golden"
        assert json.loads(zf.read(f"{bundle.name}/vm/process.json"))["media"] == {
            "runtime": "runtime"
        }
    assert promotion.verify_bundle(bundle)["ok"]


@pytest.mark.parametrize("name", ["", ".", "..", "../outside", "/tmp/outside"])
def test_snapshot_names_cannot_escape_instance(ctl, name):
    inst = ctl.start_instance("p", "process-work")
    ctl.stop_instance(inst.id)
    for operation in (ctl.snapshot_create, ctl.snapshot_revert, ctl.snapshot_delete):
        with pytest.raises(ValueError, match="snapshot name"):
            operation(inst.id, name)
