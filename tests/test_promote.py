"""Promotion exporter (research/68 phase 5): bundle assembly onto the drive."""

import subprocess
from pathlib import Path
from xml.sax.saxutils import quoteattr

import pytest
from vmctl_core import promotion
from vmctl_core.catalog import AuxDisk, BaseImage, Catalog, Hardware
from vmctl_core.drive import ArtworkDrive
from vmctl_core.instance import VMInstance
from vmctl_core.project import Registry

from rvmc.config import RvmcConfig
from rvmc.promote import PromotionExporter


def _qcow2(path, backing=None, size="1M"):
    args = ["qemu-img", "create", "-f", "qcow2"]
    if backing is not None:
        args += ["-F", "qcow2", "-b", str(backing)]
    subprocess.run([*args, str(path), size], check=True, capture_output=True)
    return path


def _domain(main, aux=None):
    disks = [main] if aux is None else [aux, main]
    return (
        "<domain><os><loader>/usr/share/ovmf/OVMF.fd</loader></os><devices>"
        + "".join(
            f"<disk device='disk'><source file={quoteattr(str(p))}/>"
            f"<target bus='sata'/><boot order='{i + 1}'/></disk>"
            for i, p in enumerate(disks)
        )
        + "</devices></domain>"
    )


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
        _qcow2(self._golden)
        # a macOS golden + its OpenCore aux base (for the baked-multi promote path)
        _qcow2(tmp_path / "bases" / "macos.qcow2")
        self._opencore = tmp_path / "bases" / "opencore.qcow2"
        _qcow2(self._opencore)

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
    _qcow2(overlay, ctl._golden)
    xml = tmp_path / "xml" / "rvmc-aw1-abc.xml"
    xml.parent.mkdir(exist_ok=True)
    xml.write_text(_domain(overlay))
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
    assert (b / "vm" / "overlay.qcow2").read_bytes() == Path(
        ctl.registry.get_instance("abc").overlay_path
    ).read_bytes()
    assert (b / "vm" / "domain.template.xml").exists()
    assert not (b / "vm" / "base.qcow2").exists()  # thin: base by reference
    by = promotion.read_yaml(b / promotion.BUNDLE_YAML)
    assert by["plugin"]["version"] == "1.2.0"
    assert by["vm"]["artifact"]["ready_snapshot"] == "ready"
    ref = promotion.read_yaml(b / "vm/base.ref.yaml")
    assert ref["sha256"] == promotion.sha256_file(ctl._golden)
    assert ref["path"] == ref["resolved_path"] == str(ctl._golden)
    assert ref["filename"] == ctl._golden.name
    assert ref["size"] == ctl._golden.stat().st_size
    assert by["vm"]["base"]["sha256"] == ref["sha256"]
    assert promotion.verify_bundle(b)["ok"] is True

    m = drive.load()
    assert m.stage == "exhibition"
    assert m.exhibition.bundles == ["sample-work-1.2.0"]
    assert m.workbench.instances[0].base_id == "winxp-sp3"
    assert ("marc", "promote", "aw1") in ctl.audits


@pytest.mark.parametrize("failure", [None, "missing-base", "missing-overlay", "nested"])
def test_promote_macos_records_aux_disks(tmp_path, monkeypatch, failure):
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
    main = _qcow2(overlays / f"{dom}.qcow2", tmp_path / "bases/macos.qcow2")
    aux_overlay = _qcow2(overlays / f"{dom}-aux0.qcow2", ctl._opencore)  # clone.py's aux naming
    xml = tmp_path / "xml" / f"{dom}.xml"
    xml.parent.mkdir()
    xml.write_text(_domain(main, aux_overlay))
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
    old_opencore = ctl._opencore
    ctl._opencore = _qcow2(tmp_path / "bases/opencore-new.qcow2", size="2M")
    # The catalog can even stop declaring aux disks; the instance XML remains authoritative.
    catalog = ctl.catalog()
    catalog.get("macos-sl").hw.aux_disks = []
    monkeypatch.setattr(ctl, "catalog", lambda: catalog)
    if failure == "missing-base":
        old_opencore.unlink()
    elif failure == "missing-overlay":
        aux_overlay.unlink()
    elif failure == "nested":
        old_opencore.unlink()
        _qcow2(old_opencore, ctl._opencore)
    if failure:
        with pytest.raises(RuntimeError, match="backing chain"):
            exp.promote(pid, "sl-work")
        assert not (drive.exhibition_dir / "sl-work-1.0.0").exists()
        return
    exp.promote(pid, "sl-work", by="marc")

    b = drive.exhibition_dir / "sl-work-1.0.0"
    # the OpenCore aux overlay traveled into the bundle
    assert (b / "vm" / "aux-0.qcow2").read_bytes() == aux_overlay.read_bytes()
    by = promotion.read_yaml(b / promotion.BUNDLE_YAML)
    aux = by["vm"]["aux_disks"]
    assert len(aux) == 1
    assert aux[0]["overlay"] == "vm/aux-0.qcow2"
    assert aux[0]["base_path"] == str(old_opencore)
    assert aux[0]["base_sha"] == promotion.sha256_file(old_opencore)
    assert aux[0]["base_sha"] != promotion.sha256_file(ctl._opencore)
    assert aux[0]["base"] == {
        "id": "macos-sl",
        "filename": old_opencore.name,
        "path": str(old_opencore),
        "resolved_path": str(old_opencore),
        "sha256": promotion.sha256_file(old_opencore),
        "size": old_opencore.stat().st_size,
    }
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
    ctl, exp, drive = _mk_env(tmp_path)
    out = exp.promote("aw1", "sample-work", include_base=True)
    assert out["profile"] == "fat"
    b = drive.exhibition_dir / "sample-work-1.2.0"
    assert (b / "vm" / "base.qcow2").read_bytes() == ctl._golden.read_bytes()
    ref = promotion.read_yaml(b / "vm" / "base.ref.yaml")
    assert ref["sha256"] == promotion.sha256_file(b / "vm" / "base.qcow2")


@pytest.mark.parametrize("include_base", [False, True])
@pytest.mark.parametrize("relative", [False, True])
def test_promote_pins_original_golden_after_catalog_rebake(
    tmp_path, monkeypatch, include_base, relative
):
    ctl, exp, drive = _mk_env(tmp_path)
    overlay = Path(ctl.registry.get_instance("abc").overlay_path)
    overlay.unlink()
    raw = tmp_path / "golden-a.raw"
    raw.write_bytes(b"A" * (1 << 20))
    subprocess.run(
        ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw), str(ctl._golden)],
        check=True,
        capture_output=True,
    )
    _qcow2(overlay, Path("../bases/winxp.qcow2") if relative else ctl._golden)
    golden_b = _qcow2(tmp_path / "bases/winxp-new.qcow2", size="2M")
    catalog = ctl.catalog()
    catalog.get("winxp-sp3").path = str(golden_b)
    monkeypatch.setattr(ctl, "catalog", lambda: catalog)

    exp.promote("aw1", "sample-work", include_base=include_base)
    bundle = drive.exhibition_dir / "sample-work-1.2.0"
    ref = promotion.read_yaml(bundle / "vm/base.ref.yaml")
    assert ref["id"] == "winxp-sp3"
    assert ref["path"] == ref["resolved_path"] == str(ctl._golden)
    assert ref["filename"] == ctl._golden.name
    assert ref["size"] == ctl._golden.stat().st_size
    assert ref["sha256"] == promotion.sha256_file(ctl._golden)
    assert ref["sha256"] != promotion.sha256_file(golden_b)
    # Exercise the consumer too: rebasing the copied relative header must preserve disk contents.
    baked = tmp_path / "baked.qcow2"
    promotion.bake_disk(bundle, baked, catalog_path=ctl.config.catalog_path)
    subprocess.run(
        ["qemu-img", "compare", str(overlay), str(baked)], check=True, capture_output=True
    )


@pytest.mark.parametrize("failure", ["missing", "nested", "standalone"])
def test_promote_refuses_invalid_backing_chain(tmp_path, failure):
    ctl, exp, drive = _mk_env(tmp_path)
    if failure == "missing":
        ctl._golden.unlink()
    elif failure == "nested":
        root = _qcow2(tmp_path / "bases/root.qcow2")
        ctl._golden.unlink()
        _qcow2(ctl._golden, root)
    else:
        overlay = Path(ctl.registry.get_instance("abc").overlay_path)
        overlay.unlink()
        _qcow2(overlay)
    with pytest.raises(RuntimeError, match="backing chain"):
        exp.promote("aw1", "sample-work")
    assert not (drive.exhibition_dir / "sample-work-1.2.0").exists()
    assert drive.load().stage != "exhibition"


@pytest.mark.parametrize("changed", ["base", "overlay", "embedded", "reference"])
def test_promote_refuses_changes_during_assembly(tmp_path, monkeypatch, changed):
    ctl, exp, drive = _mk_env(tmp_path)
    bundle = drive.exhibition_dir / "sample-work-1.2.0"

    def mutate(*args):
        path = {
            "base": ctl._golden,
            "overlay": bundle / "vm/overlay.qcow2",
            "embedded": bundle / "vm/base.qcow2",
            "reference": bundle / "vm/base.ref.yaml",
        }[changed]
        with path.open("ab") as f:
            f.write(b"\nsha256: changed\n")
        return {}

    monkeypatch.setattr(exp, "_provenance", mutate)
    with pytest.raises(RuntimeError, match=r"changed|mismatch|does not match"):
        exp.promote("aw1", "sample-work", include_base=True)
    assert not bundle.exists()
    assert drive.load().stage != "exhibition"


def test_promote_q800_stays_refused(tmp_path, monkeypatch):
    ctl, exp, drive = _mk_env(tmp_path)
    monkeypatch.setattr(ctl, "_is_q800", lambda inst: True, raising=False)
    with pytest.raises(RuntimeError, match=r"q800.*promotion is not supported"):
        exp.promote("aw1", "sample-work")
    assert not (drive.exhibition_dir / "sample-work-1.2.0").exists()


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


def test_promoted_bundle_is_sealed_read_only(tmp_path):
    """A promoted bundle is what an exhibition machine imports, possibly years later. Sealing it
    stops the ordinary in-place edits — a stray plugin write, a hand-fix — from invalidating its
    checksums long before anyone re-verifies. See vmctl_core.promotion.seal_bundle."""
    import os

    _, exp, drive = _mk_env(tmp_path)
    exp.promote("aw1", "sample-work")
    b = drive.exhibition_dir / "sample-work-1.2.0"

    assert {p.stat().st_mode & 0o777 for p in b.rglob("*") if p.is_file()} == {0o444}
    assert {p.stat().st_mode & 0o777 for p in [b, *b.rglob("*")] if p.is_dir()} == {0o555}
    if os.geteuid() != 0:  # root ignores file modes; CI runs as root
        with pytest.raises(PermissionError):
            (b / "plugin" / "plugin.py").write_text("tampered\n")
    assert promotion.verify_bundle(b)["ok"] is True


def test_reexport_supersedes_a_sealed_bundle(tmp_path):
    """Sealing must not make re-promoting impossible: the exporter unseals before it replaces."""
    _, exp, drive = _mk_env(tmp_path)
    exp.promote("aw1", "sample-work")
    b = drive.exhibition_dir / "sample-work-1.2.0"
    (b / "plugin" / "plugin.py").chmod(0o444)  # already sealed; be explicit about the precondition

    exp.promote("aw1", "sample-work")  # must not raise PermissionError
    assert promotion.verify_bundle(b)["ok"] is True
    assert drive.load().exhibition.bundles == ["sample-work-1.2.0"]
