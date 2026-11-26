"""Provisioner step 0 (research/68): drive skeleton + drive_path stamping,
plus phase 2 — the per-project stores resolve into the drive."""

import io

from vmctl_core.drive import ArtworkDrive
from vmctl_core.project import Registry

from rvmc.config import RvmcConfig
from rvmc.provision import ProjectProvisioner


class _StubOwui:
    def register_project(self, pid, restart=False):
        return {"ok": False, "error": "stub"}


class _StubCtl:
    def __init__(self, tmp_path):
        self.config = RvmcConfig(_env_file=None, state_dir=tmp_path)
        self.registry = Registry(tmp_path)
        self.drives_root = tmp_path / "drives"
        self.owui = _StubOwui()

    def wbc_auto_enable_on(self):
        return False


def test_ensure_creates_drive_and_stamps_path(tmp_path):
    ctl = _StubCtl(tmp_path)
    report = ProjectProvisioner(ctl).ensure("aw1")

    assert report.created is True
    assert report.steps["drive"] == {
        "ok": True,
        "action": "created",
        "path": str(tmp_path / "drives" / "aw1"),
    }
    drive = tmp_path / "drives" / "aw1"
    assert (drive / "drive.yaml").exists()
    assert (drive / "artwork").is_dir()
    assert (drive / "work" / "plugin").is_dir()
    assert ctl.registry.get_project("aw1").drive_path == str(drive)
    # no explicit groups → the convention member group is seeded, never []
    assert ctl.registry.get_project("aw1").groups == ["proj-aw1"]


def test_ensure_reconciles_empty_groups_to_convention(tmp_path):
    # a pre-seed project sitting at groups=[] gets healed on the next ensure
    ctl = _StubCtl(tmp_path)
    ctl.registry.create_project("aw1")  # legacy: groups=[]
    report = ProjectProvisioner(ctl).ensure("aw1")
    assert report.steps["registry"]["action"] == "reconciled-groups"
    assert ctl.registry.get_project("aw1").groups == ["proj-aw1"]


def test_ensure_keeps_explicit_groups(tmp_path):
    ctl = _StubCtl(tmp_path)
    ProjectProvisioner(ctl).ensure("aw1", groups=["media-art-2026"])
    assert ctl.registry.get_project("aw1").groups == ["media-art-2026"]


def test_ensure_is_idempotent_on_the_drive(tmp_path):
    ctl = _StubCtl(tmp_path)
    prov = ProjectProvisioner(ctl)
    prov.ensure("aw1")
    marker = tmp_path / "drives" / "aw1" / "artwork" / "original.zip"
    marker.write_bytes(b"precious")

    report = prov.ensure("aw1")
    assert report.created is False
    assert report.steps["drive"]["action"] == "exists"
    assert marker.read_bytes() == b"precious"


def test_stores_resolve_into_the_drive(tmp_path):
    """Phase 2 (research/68 §3): uploads/datalink/notes land under the drive's
    work/ tree, not in per-subsystem state dirs."""
    from vmctl_core.capture import NetworkMonitor

    from rvmc.datalink import DataLinkStore
    from rvmc.notes_sync import NotesHub
    from rvmc.uploads import UploadStore

    drive = ArtworkDrive.create(tmp_path / "drives", "aw1")

    up = UploadStore(lambda pid: ArtworkDrive(tmp_path / "drives" / pid).uploads_dir)
    rec = up.add_stream("aw1", "artwork.zip", io.BytesIO(b"bytes"), by="marc")
    assert (drive.uploads_dir / rec["id"]).read_bytes() == b"bytes"
    assert (drive.uploads_dir / "uploads.json").exists()

    dl = DataLinkStore(lambda pid: ArtworkDrive(tmp_path / "drives" / pid).datalink_dir)
    dl.add("aw1", "readme.txt", b"hello")
    assert (drive.datalink_dir / "files" / "readme.txt").read_bytes() == b"hello"
    assert dl.iso_path("aw1") == drive.datalink_dir / "datalink.iso"

    hub = NotesHub(
        lambda pid: ArtworkDrive(tmp_path / "drives" / pid).notes_dir,
        read_notes=lambda pid: "",
        write_notes=lambda pid, text: None,
    )
    assert hub.doc_path("aw1") == drive.notes_dir / "notes.ybin"

    mon = NetworkMonitor(lambda iid: drive.captures_dir / "pcap")
    assert mon.pcap_path("abc123") == drive.captures_dir / "pcap" / "abc123.pcap"


def test_drive_failure_is_surfaced_not_fatal(tmp_path):
    ctl = _StubCtl(tmp_path)
    # a FILE where the drive dir should go -> mkdir fails -> step records the error
    ctl.drives_root.mkdir()
    (ctl.drives_root / "aw1").write_text("in the way")

    report = ProjectProvisioner(ctl).ensure("aw1")
    assert report.steps["drive"]["ok"] is False
    assert any(e.startswith("drive:") for e in report.errors)
    # the rest of the provisioning still ran
    assert report.steps["registry"]["ok"] is True
    assert ctl.registry.get_project("aw1").drive_path == ""
