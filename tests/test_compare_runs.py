"""compare_runs: two persisted verify_running runs diffed per channel. Verdict is at most
no_differences_observed (never "equivalent"); channels missing in a run land in not_compared."""

import json
from types import SimpleNamespace

import pytest
from vmctl_core.drive import ArtworkDrive

from rvmc import capabilities, debug, revival_runs
from rvmc.controller import ResearchController


def _run(**over):
    base = {
        "guest_alive": True,
        "processes": ["explorer.exe", "PLAY.exe"],
        "network": {"reached_hosts": ["a.example", "b.example"]},
        "endpoints": {"reached": ["a.example"]},
        "rendering": {"verdict": "alive"},
        "looks_alive": True,
        "ocr_text": "Welcome to the work\n  Start   12:34\n",
    }
    return {**base, **over}


def test_equal_runs_no_differences_observed():
    out = revival_runs.compare(_run(), _run())
    assert out["verdict"] == "no_differences_observed"
    assert out["differences"] == {} and out["not_compared"] == {}
    assert "equivalent" not in json.dumps(out)


def test_network_differs():
    b = _run(network={"reached_hosts": ["a.example", "c.example"]})
    out = revival_runs.compare(_run(), b)
    assert out["verdict"] == "differences_found"
    assert out["differences"] == {
        "network.reached_hosts": {"only_a": ["b.example"], "only_b": ["c.example"]}
    }


def test_missing_channel_is_not_compared():
    b = _run(ocr_text=None, guest_alive=False, processes=[])  # no OCR, no agent
    out = revival_runs.compare(_run(), b)
    assert out["not_compared"] == {
        "screen_text": "missing in run b",
        "processes": "missing in run b",
    }
    assert out["verdict"] == "no_differences_observed"  # never stronger, never "equivalent"


@pytest.mark.parametrize(
    "b, why",
    [
        ({"ocr_text": ""}, "ocr empty in run b"),  # snapshot written before ocr_status existed
        ({"ocr_text": " \n\t"}, "ocr empty in run b"),
        ({"ocr_text": None, "ocr_status": "empty"}, "ocr empty in run b"),
    ],
)
def test_empty_ocr_is_not_compared(b, why):
    out = revival_runs.compare(_run(), _run(**b))
    assert out["not_compared"] == {"screen_text": why}
    assert out["advisory_differences"] == {} and "screen_text" not in out["compared"]


def test_empty_and_missing_ocr_reasons_are_per_run():
    out = revival_runs.compare(_run(ocr_text=""), _run(ocr_text=None))
    assert out["not_compared"] == {"screen_text": "ocr empty in run a; missing in run b"}
    out = revival_runs.compare(_run(ocr_text=""), _run(ocr_text="  "))
    assert out["not_compared"] == {"screen_text": "ocr empty in run a and b"}


def test_clock_only_ocr_difference_is_no_difference():
    b = _run(ocr_text="Welcome to the  work\n\nStart 9:01 PM\n14.10.2026\n")
    a = _run(ocr_text="Welcome to the work\nStart 12:34\n01.01.1999\n")
    out = revival_runs.compare(a, b)
    assert "screen_text" not in out["differences"]
    assert out["verdict"] == "no_differences_observed"


def test_ocr_text_difference_is_advisory_only():
    b = _run(ocr_text="Welcome to the work\nError: QuickTime not found\n")
    out = revival_runs.compare(_run(ocr_text="Welcome to the work\n"), b)
    assert out["advisory_differences"]["screen_text"] == {"lines": ["+ Error: QuickTime not found"]}
    assert "screen_text" in out["compared"] and "screen_text" not in out["differences"]
    assert out["verdict"] == "no_differences_observed"  # OCR alone never decides
    assert "advisory" in out["notes"]


# real tesseract output, winxp-fresh Notepad, live test 2026-10-14 (notes/2026-10-14-p4-live-test)
OCR_A = "File Edt Format view Help\nALPHA 111."
OCR_B = "pad &)\nFle Edt Format View Hep\nBETA 222"
OCR_B2 = "B ocr - Notepad ()}\nFie Edt Format View Help\nBETA 222"
OCR_C = "File Edt Format view Help\nSTAND 23:36 14.10.2026"
OCR_D = "Fie Edt Format View Help\nBTAND 23:37 15.10.2026"


@pytest.mark.parametrize("a,b", [(OCR_B, OCR_B2), (OCR_C, OCR_D), (OCR_A, OCR_A)])
def test_ocr_noise_same_screen_no_difference(a, b):
    out = revival_runs.compare(_run(ocr_text=a), _run(ocr_text=b))
    assert out["advisory_differences"] == {} and out["differences"] == {}
    assert out["verdict"] == "no_differences_observed"


def test_ocr_real_change_detected():
    out = revival_runs.compare(_run(ocr_text=OCR_A), _run(ocr_text=OCR_B))
    lines = out["advisory_differences"]["screen_text"]["lines"]
    # "+ pad &)" too: taskbar fragment OCR'd in B only (a line A lacks, not a misread of one)
    assert lines == ["- ALPHA 111.", "+ pad &)", "+ BETA 222"]


@pytest.mark.parametrize("va,vb", [("uncertain", "alive"), ("dead", "uncertain")])
def test_rendering_uncertain_is_not_compared(va, vb):
    out = revival_runs.compare(_run(rendering={"verdict": va}), _run(rendering={"verdict": vb}))
    assert out["not_compared"] == {"liveness.rendering": "uncertain"}
    assert out["verdict"] == "no_differences_observed"


def test_rendering_alive_vs_dead_differs():
    out = revival_runs.compare(_run(), _run(rendering={"verdict": "dead"}))
    assert out["differences"] == {"liveness.rendering": {"a": "alive", "b": "dead"}}
    assert out["verdict"] == "differences_found"


@pytest.mark.parametrize(
    "bad", ["../revival", "..", "a/b", "20261014T120000.000000Z/../x", "", "x.json", None]
)
def test_run_id_rejects_path_traversal(tmp_path, bad):
    with pytest.raises(ValueError):
        revival_runs.run_path(tmp_path, bad)


def _fake_ctl(root, ocr_png=b"png"):
    return SimpleNamespace(
        drive=lambda pid: ArtworkDrive(root / pid),
        screenshot=lambda iid: ocr_png,
        savepoints=SimpleNamespace(head=lambda pid: "abc123"),
    )


def test_verify_running_persists_runs_and_compare_runs_reads_them(tmp_path, monkeypatch):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    monkeypatch.setattr(debug, "tesseract_path", lambda: None)  # OCR unavailable → ocr_text None
    fake = _fake_ctl(root)
    fake.compare_runs = lambda pid, a, b: ResearchController.compare_runs(fake, pid, a, b)

    ids = [
        ResearchController._save_revival_run(fake, "vm1", "aw1", _run(ocr_text=None))
        for _ in range(2)
    ]
    assert all(ids) and ids[0] != ids[1]
    snap = json.loads(
        revival_runs.run_path(ArtworkDrive(root / "aw1").work_dir, ids[0]).read_text()
    )
    assert snap["ocr_text"] is None and snap["run_id"] == ids[0]
    assert snap["savepoint"] == ""  # drive has no save-point repo yet

    out = capabilities.REGISTRY["compare_runs"].fn(
        fake, "aw1", SimpleNamespace(username="marc"), run_a=ids[0], run_b=ids[1]
    )
    assert next(iter(out)) == "untrusted"  # screen_text diff carries guest OCR text
    assert out["verdict"] == "no_differences_observed"
    assert out["not_compared"] == {"screen_text": "missing in run a and b"}
    with pytest.raises(KeyError):
        ResearchController.compare_runs(fake, "aw1", ids[0], "20000101T000000.000000Z")


def test_verify_running_never_fails_on_ocr_or_persist_error(tmp_path, monkeypatch):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")

    def _boom(*a, **k):
        raise RuntimeError("tesseract crashed")

    monkeypatch.setattr(debug, "ocr_png", _boom)
    run_id = ResearchController._save_revival_run(_fake_ctl(root), "vm1", "aw1", _run())
    snap = json.loads(
        revival_runs.run_path(ArtworkDrive(root / "aw1").work_dir, run_id).read_text()
    )
    assert snap["ocr_text"] is None


def _snap(root, run_id):
    return json.loads(
        revival_runs.run_path(ArtworkDrive(root / "aw1").work_dir, run_id).read_text()
    )


@pytest.mark.parametrize(
    "reads, text, status, shots",
    [
        (["ALPHA 111"], "ALPHA 111", "ok", 1),
        (["", "ALPHA 111"], "ALPHA 111", "ok", 2),  # blank frame mid-repaint, re-grab reads it
        (["", " \n"], None, "empty", 2),  # blank twice: stored as missing, not as ""
        ([None], None, "failed", 1),  # tesseract error/timeout: no retry
    ],
)
def test_snapshot_ocr_status_and_one_retry_on_empty(
    tmp_path, monkeypatch, reads, text, status, shots
):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    reads = iter(reads)
    monkeypatch.setattr(debug, "ocr_png", lambda png, **k: next(reads))
    monkeypatch.setattr("rvmc.controller.time.sleep", lambda s: None)
    fake = _fake_ctl(root)
    taken = []
    fake.screenshot = lambda iid: taken.append(iid) or b"png"
    snap = _snap(root, ResearchController._save_revival_run(fake, "vm1", "aw1", _run()))
    assert (snap["ocr_text"], snap["ocr_status"], len(taken)) == (text, status, shots)


def test_snapshot_ocr_status_unavailable_without_tesseract(tmp_path, monkeypatch):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    monkeypatch.setattr(debug, "tesseract_path", lambda: None)
    snap = _snap(root, ResearchController._save_revival_run(_fake_ctl(root), "vm1", "aw1", _run()))
    assert (snap["ocr_text"], snap["ocr_status"]) == (None, "unavailable")


def test_record_revival_writes_comparison(tmp_path):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    work = ArtworkDrive(root / "aw1").work_dir
    earlier = "20261014T100000.000000Z"
    p = revival_runs.run_path(work, earlier)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(_run(network={"reached_hosts": ["a.example"]})))
    now = "20261014T110000.000000Z"
    revival_runs.run_path(work, now).write_text(json.dumps(_run()))

    def _shot(iid, by="?"):
        raise RuntimeError("no display")

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: SimpleNamespace(project_id="aw1")),
        drive=lambda pid: ArtworkDrive(root / pid),
        screenshot_save=_shot,
        verify_running=lambda iid: {"looks_alive": True, "run_id": now},
        _audit=lambda *a, **k: None,
    )
    fake.compare_runs = lambda pid, a, b: ResearchController.compare_runs(fake, pid, a, b)
    ResearchController.record_revival(fake, "vm1", True, compared_with=earlier, by="marc")
    rec = json.loads((work / "revival.json").read_text())
    assert rec["comparison"]["run_a"] == earlier and rec["comparison"]["run_b"] == now
    assert rec["comparison"]["verdict"] == "differences_found"
    assert rec["comparison"]["differences"]["network.reached_hosts"]["only_b"] == ["b.example"]

    ResearchController.record_revival(fake, "vm1", True, compared_with="../../etc", by="marc")
    rec = json.loads((work / "revival.json").read_text())
    assert "invalid run id" in rec["comparison"]["error"]


@pytest.mark.parametrize(
    "procs, total",
    [
        ([f"p{i}.exe" for i in range(60)], 75),  # capped: total says more ran
        ([f"p{i}.exe" for i in range(60)], None),  # old snapshot without the count: cap reached
    ],
)
def test_truncated_process_list_is_not_compared(procs, total):
    b = _run(processes=procs, processes_total=total)
    out = revival_runs.compare(_run(processes_total=2), b)
    assert out["not_compared"] == {"processes": "truncated"}
    assert "processes" not in out["differences"]


def test_untruncated_process_lists_are_diffed():
    b = _run(processes=["explorer.exe"], processes_total=1)
    out = revival_runs.compare(_run(processes_total=2), b)
    assert out["differences"]["processes"] == {"only_a": ["PLAY.exe"], "only_b": []}


def test_snapshot_stores_untruncated_process_count(tmp_path, monkeypatch):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")
    monkeypatch.setattr(debug, "tesseract_path", lambda: None)
    run_id = ResearchController._save_revival_run(_fake_ctl(root), "vm1", "aw1", _run(), 75)
    snap = json.loads(
        revival_runs.run_path(ArtworkDrive(root / "aw1").work_dir, run_id).read_text()
    )
    assert snap["processes_total"] == 75


def test_read_only_token_cannot_reach_verify_running():
    """verify_running writes a run file, so a read-only MCP token must not get there: the
    instance guard refuses read-only tokens before the controller is called."""
    from rvmc.mcp_tools import build_mcp

    called = []
    ctl = SimpleNamespace(
        config=None,
        mcp_access_tokens=SimpleNamespace(is_read_only=lambda tok, pid: True),
        verify_running=lambda *a, **k: called.append(a) or {},
    )
    tool = build_mcp(ctl, "p1")._tool_manager.get_tool("verify_running")
    headers = {"authorization": "Bearer rvmctl_p1_readonly"}
    ctx = SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(headers=headers)))
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError, match="read-only"):  # the surface re-raises with the cause
        tool.fn("vm1", ctx)
    assert called == []
