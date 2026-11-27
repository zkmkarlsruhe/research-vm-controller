"""Stage 1 analysis dispatch (research/68 §3.5): drive.yaml mirroring, drive-first
status, report reading — against a mocked autopsy HTTP service."""

import json
import os

import httpx
import pytest
from vmctl_core.catalog import BaseImage, Catalog
from vmctl_core.drive import ArtworkDrive

from rvmc.analysis import AnalysisService
from rvmc.config import RvmcConfig


class _StubCtl:
    def __init__(self, tmp_path):
        self.config = RvmcConfig(
            _env_file=None, state_dir=tmp_path, autopsy_url="http://autopsy.test"
        )
        self.drives_root = tmp_path / "drives"
        self.audits = []
        self._ai_key = None  # set by tests to simulate a project's cohort-group LiteLLM key

    def ai_key_for_project(self, pid):
        return self._ai_key

    def drive(self, pid):
        return ArtworkDrive(self.drives_root / pid)

    def catalog(self):
        return Catalog(
            bases=[
                BaseImage(id="winxp-sp3-ie6", name="XP", path="x.qcow2", os="windows-xp"),
                BaseImage(id="win7", name="7", path="y.qcow2", os="windows-7"),
                BaseImage(
                    id="win98",
                    name="98",
                    path="z.qcow2",
                    os="windows-98",
                    os_aliases=["windows-9x"],
                ),
            ]
        )

    def _audit(self, who, action, target, **extra):
        self.audits.append((who, action, target))


def _service(tmp_path, handler):
    ctl = _StubCtl(tmp_path)
    svc = AnalysisService(ctl)
    transport = httpx.MockTransport(handler)
    svc._client = lambda: httpx.Client(base_url="http://autopsy.test", transport=transport)
    return ctl, svc


def _mk_drive(ctl, pid="aw1", with_bundle=True):
    d = ArtworkDrive.create(ctl.drives_root, pid)
    if with_bundle:
        (d.artwork_dir / "bundle.zip").write_bytes(b"z" * 32)
    return d


def test_start_dispatches_and_marks_stage(tmp_path):
    def handler(request):
        assert request.url.path == "/jobs/drive"
        assert json.loads(request.content)["artwork_id"] == "aw1"
        return httpx.Response(
            202, json={"job_id": "aw1", "filename": "bundle.zip", "status": "queued"}
        )

    ctl, svc = _service(tmp_path, handler)
    d = _mk_drive(ctl)
    res = svc.start("aw1", by="marc")
    assert res["ok"] is True and res["filename"] == "bundle.zip"
    m = d.load()
    assert m.stage == "analysis"
    assert m.analysis.status == "queued" and m.analysis.job_id == "aw1"
    assert ("marc", "analysis_start", "aw1") in ctl.audits


def test_start_requires_drive_and_bundle(tmp_path):
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(500))
    assert "no drive" in svc.start("ghost")["error"]
    _mk_drive(ctl, with_bundle=False)
    assert "no artwork bundle" in svc.start("aw1")["error"]


def test_status_is_drive_first_and_mirrors_suggestion(tmp_path):
    # remote registry lost the job (autopsy restarted) -> 404; the drive decides
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(404))
    d = _mk_drive(ctl)
    d.analysis_dir.mkdir(parents=True, exist_ok=True)
    (d.analysis_dir / "manifest.json").write_text("{}")
    (d.analysis_dir / "suggestions.json").write_text(
        json.dumps({"suggested_base_vm": {"pick": "windows-xp"}})
    )

    out = svc.status("aw1")
    assert out["status"] == "done" and out["report_ready"] is True
    assert out["pdf_ready"] is False  # the PDF follows the record
    assert out["pdf_pending"] is False  # ...but autopsy does not say one is coming
    (d.analysis_dir / "report.pdf").write_bytes(b"%PDF-1.7")
    assert svc.status("aw1")["pdf_ready"] is True
    assert out["base_suggestion"] == "windows-xp"
    assert out["catalog_matches"] == ["winxp-sp3-ie6"]
    assert d.load().analysis.base_suggestion == "windows-xp"


def test_group_litellm_key_injected_into_dispatch(tmp_path):
    """Bring-your-own-AI: the project's cohort-group LiteLLM key rides the /jobs/drive payload as
    `llm_api_key`; with none resolved, the payload carries no key (autopsy uses its default)."""
    seen = {}

    def handler(request):
        seen["payload"] = json.loads(request.content)
        return httpx.Response(
            202, json={"job_id": "aw1", "filename": "bundle.zip", "status": "queued"}
        )

    ctl, svc = _service(tmp_path, handler)
    _mk_drive(ctl)

    # No key resolved → no llm_api_key in the dispatch.
    ctl._ai_key = None
    svc.start("aw1")
    assert "llm_api_key" not in seen["payload"]

    # Group carries a LiteLLM key → it rides the dispatch.
    ctl._ai_key = "sk-group-media-art-2026"
    svc.start("aw1")
    assert seen["payload"]["llm_api_key"] == "sk-group-media-art-2026"


def test_ai_key_resolver_reads_group_attribute_and_caches(tmp_path):
    """The real resolver: project.groups → first group with a `litellm_key` Authentik attribute →
    that key; result cached so a second lookup doesn't re-hit Authentik. Exercised on a light fake
    self (the full controller is too heavy to construct in a unit test)."""
    from types import SimpleNamespace

    from vmctl_core.project import Registry

    import rvmc.authentik as ak
    from rvmc.controller import ResearchController

    reg = Registry(tmp_path / "state")
    reg.create_project("aw1", groups=["proj-aw1", "media-art-2026"])

    calls = []

    class _FakeClient:
        def group_attribute(self, group, attr):
            calls.append((group, attr))
            return "sk-media-art" if group == "media-art-2026" and attr == "litellm_key" else None

    fake = SimpleNamespace(registry=reg, config=None, _ai_key_cache={})
    fake._group_litellm_key = ResearchController._group_litellm_key.__get__(fake)
    resolve = ResearchController.ai_key_for_project

    orig = ak.client_from_config
    ak.client_from_config = lambda _cfg: _FakeClient()
    try:
        assert resolve(fake, "aw1") == "sk-media-art"
        n = len(calls)
        assert resolve(fake, "aw1") == "sk-media-art"  # cached
        assert len(calls) == n  # no new Authentik reads
        assert resolve(fake, "nope") is None  # unknown project
    finally:
        ak.client_from_config = orig


def test_ai_key_falls_back_to_convention_group(tmp_path):
    # registry groups=[] (project created without an explicit list) — the resolver
    # still asks Authentik via the convention group proj-<pid>
    from types import SimpleNamespace

    from vmctl_core.project import Registry

    import rvmc.authentik as ak
    from rvmc.controller import ResearchController

    reg = Registry(tmp_path / "state")
    reg.create_project("aw2")  # groups=[]

    class _FakeClient:
        def group_attribute(self, group, attr):
            return "sk-conv" if group == "proj-aw2" and attr == "litellm_key" else None

    fake = SimpleNamespace(registry=reg, config=None, _ai_key_cache={})
    fake._group_litellm_key = ResearchController._group_litellm_key.__get__(fake)

    orig = ak.client_from_config
    ak.client_from_config = lambda _cfg: _FakeClient()
    try:
        assert ResearchController.ai_key_for_project(fake, "aw2") == "sk-conv"
    finally:
        ak.client_from_config = orig


def test_status_surfaces_preflight_pause(tmp_path):
    """STEP 1.5: autopsy holds at awaiting-confirmation with the preflight report inline — the
    service surfaces it (and mirrors the paused state) so the workbench can ask the researcher."""
    pf = {"message": "found an installer — proceed?", "installer_members": 8, "total_members": 10}

    def handler(request):
        return httpx.Response(200, json={"status": "awaiting-confirmation", "preflight": pf})

    ctl, svc = _service(tmp_path, handler)
    d = _mk_drive(ctl)
    out = svc.status("aw1")
    assert out["status"] == "awaiting-confirmation"
    assert out["awaiting_confirmation"] is True
    assert out["preflight"]["installer_members"] == 8
    assert d.load().analysis.status == "awaiting-confirmation"


def test_confirm_and_cancel_passthrough(tmp_path):
    """Confirm proceeds (autopsy requeues); cancel declines (terminal). Both mirror into drive.yaml."""
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path.endswith("/confirm"):
            return httpx.Response(200, json={"status": "queued", "resumed": True})
        return httpx.Response(200, json={"status": "failed", "cancelled": True})

    ctl, svc = _service(tmp_path, handler)
    d = _mk_drive(ctl)

    res = svc.confirm("aw1", by="marc")
    assert res["ok"] is True and res["resumed"] is True
    assert "/jobs/aw1/confirm" in seen
    assert d.load().analysis.status == "queued"
    assert ("marc", "analysis_confirm", "aw1") in ctl.audits

    res2 = svc.cancel("aw1", by="marc")
    assert res2["ok"] is True and res2["cancelled"] is True
    assert "/jobs/aw1/cancel" in seen
    assert d.load().analysis.status == "failed"


def test_report_reads_the_drive(tmp_path):
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(404))
    d = _mk_drive(ctl)
    adir = d.analysis_dir
    (adir / "kb").mkdir(parents=True, exist_ok=True)
    (adir / "manifest.json").write_text(json.dumps({"job_id": "aw1"}))
    (adir / "runbook.json").write_text("{}")
    (adir / "suggestions.json").write_text(json.dumps({"suggested_base_vm": {"pick": "windows-7"}}))
    (adir / "kb" / "00-overview.md").write_text("# overview")

    rep = svc.report("aw1")
    assert rep["manifest"]["job_id"] == "aw1"
    assert rep["kb_docs"] == ["00-overview.md"]
    assert rep["catalog_matches"] == ["win7"]
    assert svc.kb_doc("aw1", "00-overview.md") == "# overview"


def test_report_missing_raises(tmp_path):
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(404))
    _mk_drive(ctl)
    try:
        svc.report("aw1")
        raise AssertionError("expected KeyError")
    except KeyError:
        pass


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads through any file mode")
def test_report_unreadable_raises_loud(tmp_path):
    # a root-owned 0600 deliverable (old autopsy runs) must NOT render as an
    # empty report — it raises KeyError so the API 404s with the real cause
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(404))
    d = _mk_drive(ctl)
    adir = d.analysis_dir
    (adir / "kb").mkdir(parents=True, exist_ok=True)
    (adir / "manifest.json").write_text(json.dumps({"job_id": "aw1"}))
    (adir / "kb" / "00-overview.md").write_text("# overview")
    (adir / "manifest.json").chmod(0)
    (adir / "kb" / "00-overview.md").chmod(0)

    try:
        svc.report("aw1")
        raise AssertionError("expected KeyError")
    except KeyError as e:
        assert "unreadable" in str(e)
    try:
        svc.kb_doc("aw1", "00-overview.md")
        raise AssertionError("expected KeyError")
    except KeyError as e:
        assert "unreadable" in str(e)


@pytest.mark.parametrize(
    ("pick", "matches", "note"),
    [
        ("windows-9x", ["win98"], None),
        ("windows-98", ["win98"], None),
        ("dosbox", [], "no base in the catalog runs 'dosbox'"),
    ],
)
def test_catalog_matches_read_os_aliases_and_say_when_none_fits(tmp_path, pick, matches, note):
    ctl, svc = _service(tmp_path, lambda r: httpx.Response(404))
    adir = _mk_drive(ctl).analysis_dir
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "manifest.json").write_text("{}")
    (adir / "suggestions.json").write_text(json.dumps({"suggested_base_vm": {"pick": pick}}))
    rep = svc.report("aw1")
    assert rep["catalog_matches"] == matches and rep.get("catalog_note") == note
    st = svc.status("aw1")
    assert st["catalog_matches"] == matches and st.get("catalog_note") == note


def test_catalog_os_aliases_map_the_autopsy_classes(tmp_path):
    """The catalog is the one mapping: autopsy's class picks land on the bases that run them."""
    from vmctl_core.catalog import load_catalog

    path = tmp_path / "catalog.yaml"
    path.write_text(
        "bases:\n"
        "- {id: w98, path: a.qcow2, os: windows-98, os_aliases: [windows-9x]}\n"
        "- {id: tiger, path: b.qcow2, os: mac-os-x-tiger, os_aliases: [osx-legacy]}\n"
        "- {id: sl, path: c.qcow2, os: macos-10.6, os_aliases: [osx-legacy]}\n"
        "- {id: q800, path: d.qcow2, os: system-7.5.3}\n"
        "- {id: w11, path: e.qcow2, os: windows-11, os_aliases: [modern-browser]}\n"
    )
    cat = load_catalog(path)

    def ids(pick):
        return sorted(b.id for b in cat.bases if b.runs(pick))

    assert ids("windows-9x") == ["w98"]
    assert ids("osx-legacy") == ["sl", "tiger"]
    assert ids("System 7.5.3") == ["q800"]
    assert ids("modern-browser") == ["w11"]
    for none in ("windows-3.1", "dosbox", "linux-debian", "amiga-workbench"):
        assert ids(none) == []


def test_pdf_pending_while_autopsy_narrates_then_served(tmp_path):
    ctl, svc = _service(
        tmp_path, lambda r: httpx.Response(200, json={"status": "done", "artifacts": "provisional"})
    )
    adir = _mk_drive(ctl).analysis_dir
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "manifest.json").write_text("{}")
    st = svc.status("aw1")
    assert st["pdf_ready"] is False and st["pdf_pending"] is True
    with pytest.raises(KeyError):
        svc.pdf_path("aw1", "report.pdf")
    (adir / "report.pdf").write_bytes(b"%PDF-1.7")
    st = svc.status("aw1")
    assert st["pdf_ready"] is True and st["pdf_pending"] is False
    assert svc.pdf_path("aw1", "report.pdf") == adir / "report.pdf"
    (adir / "manifest.json").write_text("{}")
    with pytest.raises(KeyError):
        svc.pdf_path("aw1", "manifest.json")  # only the report PDFs
