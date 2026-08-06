"""Git save-points (PLAN §9): commit/list/restore over the drive workspace."""

from vmctl_core.drive import ArtworkDrive
from vmctl_core.project import Registry

from rvmc.savepoints import SavePoints


class _StubCtl:
    def __init__(self, tmp_path):
        self.drives_root = tmp_path / "drives"
        self.registry = Registry(tmp_path)
        self.audits = []

    def drive(self, pid):
        return ArtworkDrive(self.drives_root / pid)

    def _audit(self, who, action, target, **extra):
        self.audits.append((who, action, target))


def _mk(tmp_path, pid="aw1"):
    ctl = _StubCtl(tmp_path)
    ctl.registry.create_project(pid)
    drive = ArtworkDrive.create(ctl.drives_root, pid)
    (drive.plugin_dir / "plugin.py").write_text("v1")
    (drive.artwork_dir / "big.zip").write_bytes(b"x" * 100)  # must stay unversioned
    return ctl, SavePoints(ctl), drive


def test_create_list_and_ignores(tmp_path):
    ctl, sp, drive = _mk(tmp_path)
    out = sp.create("aw1", "first light", by="marc")
    assert out["clean"] is False and len(out["commit"]) == 40
    assert sp.list("aw1")[0]["label"] == "first light"
    # artwork/ ignored: a new bundle byte-change never dirties the repo
    (drive.artwork_dir / "big.zip").write_bytes(b"y" * 100)
    assert sp.create("aw1", "noop")["clean"] is True
    assert ("marc", "savepoint", "aw1") in ctl.audits


def test_restore_brings_workspace_back(tmp_path):
    _, sp, drive = _mk(tmp_path)
    first = sp.create("aw1", "v1")["commit"]
    (drive.plugin_dir / "plugin.py").write_text("v2 broken")
    sp.create("aw1", "v2")

    res = sp.restore("aw1", first, by="marc")
    assert (drive.plugin_dir / "plugin.py").read_text() == "v1"
    # nothing lost: the pre-restore state is a commit too
    assert res["safety_net"] in [s["commit"] for s in sp.list("aw1")]


def test_savepoint_json_records_instances(tmp_path):
    _ctl, sp, drive = _mk(tmp_path)
    sp.create("aw1", "x")
    import json

    rec = json.loads((drive.path / ".savepoint.json").read_text())
    assert rec["label"] == "x" and rec["instances"] == {}
