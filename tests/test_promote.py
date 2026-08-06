"""Promotion exporter (research/68 phase 5): bundle assembly onto the drive."""

import pytest
from vmctl_core import promotion
from vmctl_core.catalog import AuxDisk, BaseImage, Catalog, Hardware
from vmctl_core.drive import ArtworkDrive
from vmctl_core.instance import VMInstance
from vmctl_core.project import Registry

from rvmc.config import RvmcConfig
from rvmc.promote import PromotionExporter


class _FakeBackend:
    def __init__(self, running=False, snaps=("ready",)):
        self._running, self._snaps = running, list(snaps)

    def is_running(self):
        return self._running

    def snapshot_list(self):
        return self._snaps


class _StubSpawner:
    def __init__(self, drives_root):
        self.drives_root = drives_root

    def plugins_dir(self, pid):
        return ArtworkDrive(self.drives_root / pid).plugin_dir


class _StubCtl:
    def __init__(self, tmp_path):
        self.config = RvmcConfig(
            _env_file=None, state_dir=tmp_path, catalog_path=tmp_path / "bases" / "catalog.yaml"
        )
        self.drives_root = tmp_path / "drives"
        self.registry = Registry(tmp_path)
        self.spawner = _StubSpawner(self.drives_root)
        self.backend = _FakeBackend()
        self.audits = []
        (tmp_path / "bases").mkdir()
        self._golden = tmp_path / "bases" / "winxp.qcow2"
        self._golden.write_bytes(b"GOLDEN")
        # a macOS golden + its OpenCore aux base (for the baked-multi promote path)
        (tmp_path / "bases" / "macos.qcow2").write_bytes(b"MACOS")
        self._opencore = tmp_path / "bases" / "opencore.qcow2"
        self._opencore.write_bytes(b"OPENCORE")

    def drive(self, pid):
        return ArtworkDrive(self.drives_root / pid)

    def catalog(self):
        macos_hw = Hardware(
            macos=True,
            loader="/usr/share/ovmf/OVMF.fd",
            aux_disks=[AuxDisk(path=str(self._opencore), bus="sata", boot=1)],
        )
        return Catalog(
            bases=[
                BaseImage(id="winxp-sp3", name="XP", path="winxp.qcow2", os="windows-xp"),
                BaseImage(
                    id="macos-sl", name="SL", path="macos.qcow2", os="macos-10.6", hw=macos_hw
                ),
            ]
        )

    def _be(self, iid):
        return self.registry.get_instance(iid), self.backend

    def _audit(self, who, action, target, **extra):
        self.audits.append((who, action, target))


def _mk_env(tmp_path, pid="aw1"):
    ctl = _StubCtl(tmp_path)
    drive = ArtworkDrive.create(ctl.drives_root, pid)
    pdir = drive.plugin_dir / "sample-work"
    pdir.mkdir(parents=True)
    (pdir / "manifest.yaml").write_text(
        "id: sample-work\nname: A sample work\nversion: 1.2.0\nlicense: MIT\n"
        "target: {os: windows-xp, base_id: winxp-sp3}\n"
    )
    (pdir / "plugin.py").write_text("def setup(registry): pass\n")

    ctl.registry.create_project(pid)
    overlay = tmp_path / "overlays" / "rvmc-aw1-abc.qcow2"
    overlay.parent.mkdir(exist_ok=True)
    overlay.write_bytes(b"DELTA")
    xml = tmp_path / "xml" / "rvmc-aw1-abc.xml"
    xml.parent.mkdir(exist_ok=True)
    xml.write_text("<domain/>")
    ctl.registry.add_instance(
        VMInstance(
            id="abc",
            name="xp",
            project_id=pid,
            base_id="winxp-sp3",
            domain_name="rvmc-aw1-abc",
            overlay_path=str(overlay),
            xml_path=str(xml),
        )
    )
    return ctl, PromotionExporter(ctl), drive


def test_promote_thin_bundle(tmp_path):
    ctl, exp, drive = _mk_env(tmp_path)
    out = exp.promote("aw1", "sample-work", by="marc")
    assert out["bundle"] == "sample-work-1.2.0" and out["profile"] == "thin"
    assert out["ready_snapshot"] == "ready"

    b = drive.exhibition_dir / "sample-work-1.2.0"
    assert (b / "plugin" / "plugin.py").read_text().startswith("def setup")
    assert (b / "vm" / "overlay.qcow2").read_bytes() == b"DELTA"
    assert (b / "vm" / "domain.template.xml").exists()
    assert not (b / "vm" / "base.qcow2").exists()  # thin: base by reference
    by = promotion.read_yaml(b / promotion.BUNDLE_YAML)
    assert by["plugin"]["version"] == "1.2.0"
    assert by["vm"]["artifact"]["ready_snapshot"] == "ready"
    assert promotion.verify_bundle(b)["ok"] is True

    m = drive.load()
    assert m.stage == "exhibition"
    assert m.exhibition.bundles == ["sample-work-1.2.0"]
    assert m.workbench.instances[0].base_id == "winxp-sp3"
    assert ("marc", "promote", "aw1") in ctl.audits


def test_promote_macos_records_aux_disks(tmp_path):
    ctl = _StubCtl(tmp_path)
    pid = "mac1"
    drive = ArtworkDrive.create(ctl.drives_root, pid)
    pdir = drive.plugin_dir / "sl-work"
    pdir.mkdir(parents=True)
    (pdir / "manifest.yaml").write_text(
        "id: sl-work\nname: SL work\nversion: 1.0.0\nlicense: MIT\n"
        "target: {os: macos-10.6, base_id: macos-sl}\n"
    )
    (pdir / "plugin.py").write_text("def setup(registry): pass\n")
    ctl.registry.create_project(pid)

    overlays = tmp_path / "overlays"
    overlays.mkdir()
    dom = "rvmc-mac1-abc"
    (overlays / f"{dom}.qcow2").write_bytes(b"MAIN-DELTA")
    (overlays / f"{dom}-aux0.qcow2").write_bytes(b"OPENCORE-DELTA")  # clone.py's aux naming
    xml = tmp_path / "xml" / f"{dom}.xml"
    xml.parent.mkdir()
    xml.write_text("<domain/>")
    ctl.registry.add_instance(
        VMInstance(
            id="abc",
            name="sl",
            project_id=pid,
            base_id="macos-sl",
            domain_name=dom,
            overlay_path=str(overlays / f"{dom}.qcow2"),
            xml_path=str(xml),
        )
    )

    exp = PromotionExporter(ctl)
    exp.promote(pid, "sl-work", by="marc")

    b = drive.exhibition_dir / "sl-work-1.0.0"
    # the OpenCore aux overlay traveled into the bundle
    assert (b / "vm" / "aux-0.qcow2").read_bytes() == b"OPENCORE-DELTA"
    by = promotion.read_yaml(b / promotion.BUNDLE_YAML)
    aux = by["vm"]["aux_disks"]
    assert len(aux) == 1
    assert aux[0]["overlay"] == "vm/aux-0.qcow2"
    assert aux[0]["base_path"] == str(ctl._opencore)
    assert aux[0]["base_sha"] == promotion.sha256_file(ctl._opencore)
    assert aux[0]["bus"] == "sata"
    # host firmware declared for the exhibition host (OVMF)
    assert by["vm"]["host_requires"] == ["/usr/share/ovmf/OVMF.fd"]
    assert promotion.verify_bundle(b)["ok"] is True


def test_bundles_catalog_download_url(tmp_path):
    _ctl, exp, _drive = _mk_env(tmp_path)
    exp.promote("aw1", "sample-work", by="marc")

    # no catalog configured -> no link key
    plain = exp.bundles("aw1")
    assert plain[0]["name"] == "sample-work-1.2.0"
    assert "download_url" not in plain[0]

    # catalog configured -> verified bundle carries the baked-zip download URL
    linked = exp.bundles("aw1", catalog_url="http://cat:8090/")
    assert linked[0]["download_url"] == (
        "http://cat:8090/api/v1/catalog/aw1/sample-work-1.2.0/download.zip"
    )


def test_promote_fat_includes_base(tmp_path):
    _, exp, drive = _mk_env(tmp_path)
    out = exp.promote("aw1", "sample-work", include_base=True)
    assert out["profile"] == "fat"
    b = drive.exhibition_dir / "sample-work-1.2.0"
    assert (b / "vm" / "base.qcow2").read_bytes() == b"GOLDEN"
    ref = promotion.read_yaml(b / "vm" / "base.ref.yaml")
    assert ref["sha256"] == promotion.sha256_file(b / "vm" / "base.qcow2")


def test_promote_refuses_running_vm(tmp_path):
    ctl, exp, drive = _mk_env(tmp_path)
    ctl.backend = _FakeBackend(running=True)
    with pytest.raises(RuntimeError, match="running"):
        exp.promote("aw1", "sample-work")
    assert not (drive.exhibition_dir / "sample-work-1.2.0").exists()  # no half-bundle


def test_promote_unknown_plugin(tmp_path):
    _, exp, _ = _mk_env(tmp_path)
    with pytest.raises(KeyError):
        exp.promote("aw1", "ghost")


def test_reexport_overwrites_and_bundles_list(tmp_path):
    _, exp, drive = _mk_env(tmp_path)
    exp.promote("aw1", "sample-work")
    exp.promote("aw1", "sample-work")  # supersedes, no dup ref
    assert drive.load().exhibition.bundles == ["sample-work-1.2.0"]
    assert exp.bundles("aw1") == [
        {"name": "sample-work-1.2.0", "ok": True, "files": exp.bundles("aw1")[0]["files"]}
    ]
