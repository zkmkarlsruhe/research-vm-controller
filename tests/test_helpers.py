"""Helpers resolver (research/68 phase 4): suggestions -> tools library -> drive
helpers/, plus the datalink graft-tree staleness."""

import json

from vmctl_core.drive import ArtworkDrive
from vmctl_core.tools import Tool, ToolsLibrary

from rvmc.datalink import DataLinkStore
from rvmc.helpers import HelperResolver


class _StubCtl:
    def __init__(self, tmp_path):
        self.drives_root = tmp_path / "drives"
        self.tools = ToolsLibrary(tmp_path / "tools")
        self.audits = []

    def drive(self, pid):
        return ArtworkDrive(self.drives_root / pid)

    def _audit(self, who, action, target, **extra):
        self.audits.append((who, action, target))


def _mk_env(tmp_path, pid="aw1"):
    ctl = _StubCtl(tmp_path)
    drive = ArtworkDrive.create(ctl.drives_root, pid)
    drive.analysis_dir.mkdir(parents=True, exist_ok=True)
    (drive.analysis_dir / "suggestions.json").write_text(
        json.dumps(
            {
                "suggested_base_vm": {"pick": "windows-xp"},
                "suggested_tools": [{"tool_id": "flash"}, {"tool_id": "unobtainium"}],
            }
        )
    )
    # one real library artifact
    f = ctl.tools.root / "winxp" / "flash" / "9.0" / "flash9.exe"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"MZflash")
    ctl.tools.register(
        Tool(
            id="flash-9-npapi",
            name="Flash 9",
            os="winxp",
            runtime="flash",
            version="9.0",
            variant="npapi",
            path="winxp/flash/9.0/flash9.exe",
            sha256="abc",
            os_compat=["windows-xp"],
        )
    )
    return ctl, HelperResolver(ctl), drive


def test_suggestions_match_library(tmp_path):
    _, res, _ = _mk_env(tmp_path)
    out = res.suggestions("aw1")
    assert out["base_os"] == "windows-xp"
    flash = next(t for t in out["tools"] if t["suggested"] == "flash")
    assert [c["id"] for c in flash["candidates"]] == ["flash-9-npapi"]
    ghost = next(t for t in out["tools"] if t["suggested"] == "unobtainium")
    assert ghost["candidates"] == []


def test_add_copies_artifact_and_provenance(tmp_path):
    ctl, res, drive = _mk_env(tmp_path)
    out = res.add("aw1", "flash-9-npapi", by="marc")
    assert out == {"id": "flash-9-npapi", "file": "flash9.exe", "sha256": "abc"}
    hdir = drive.helpers_dir / "flash-9-npapi"
    assert (hdir / "flash9.exe").read_bytes() == b"MZflash"
    prov = json.loads((hdir / "helper.json").read_text())
    assert prov["runtime"] == "flash"
    refs = drive.load().helpers
    assert [(h.id, h.source) for h in refs] == [("flash-9-npapi", "tools-library")]
    # idempotent re-add: still one ref
    res.add("aw1", "flash-9-npapi")
    assert len(drive.load().helpers) == 1
    assert ("marc", "helper_add", "aw1") in ctl.audits


def test_resolve_suggested_and_remove(tmp_path):
    _, res, drive = _mk_env(tmp_path)
    out = res.resolve_suggested("aw1")
    assert [a["id"] for a in out["added"]] == ["flash-9-npapi"]
    assert out["skipped"] == [{"suggested": "unobtainium", "reason": "no-candidate"}]
    assert res.suggestions("aw1")["tools"][0]["resolved"] == ["flash-9-npapi"]
    assert res.list("aw1")[0]["present"] is True

    res.remove("aw1", "flash-9-npapi")
    assert res.list("aw1") == []
    assert not (drive.helpers_dir / "flash-9-npapi").exists()


def test_datalink_hash_tracks_graft_trees(tmp_path):
    ctl, res, drive = _mk_env(tmp_path)
    dl = DataLinkStore(lambda pid: ArtworkDrive(ctl.drives_root / pid).datalink_dir)
    extra = {"helpers": drive.helpers_dir, "artwork": drive.artwork_dir}
    before = dl.folder_hash("aw1", extra)
    res.add("aw1", "flash-9-npapi")
    after = dl.folder_hash("aw1", extra)
    assert before != after
    assert dl.status("aw1", extra)["stale"] is True
