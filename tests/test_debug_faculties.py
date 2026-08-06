"""The uniform agent DEBUG faculties (research/71): eyes (read_screen) / ears (read_logs) / eval
(launch_probe, check_running) + the per-guest availability matrix. Exercised on a light fake controller
(the real one is too heavy), plus the pure host helpers in rvmc.debug."""

from __future__ import annotations

from types import SimpleNamespace

from vmctl_core.guestos import Capability

from rvmc import debug
from rvmc.controller import ResearchController


# --- pure host helpers (rvmc.debug) ------------------------------------------
def test_scan_failure_text_flags_missing_and_libs():
    out = debug.scan_failure_text(
        "Starting...\nThe program can't start because MSVCR71.dll is missing.\nBye"
    )
    assert any("missing" in ln.lower() for ln in out["flagged_lines"])
    assert "MSVCR71.dll" in out["candidate_missing"]


def test_scan_failure_text_empty_is_clean():
    assert debug.scan_failure_text("") == {"flagged_lines": [], "candidate_missing": []}


def test_ocr_png_none_on_empty_bytes():
    assert debug.ocr_png(b"") is None


# --- EYES: read_screen -------------------------------------------------------
def test_read_screen_ocrs_and_flags_missing(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    monkeypatch.setattr(
        debug, "ocr_png", lambda png, **k: "Error: MyPlugin.dll could not be found."
    )
    inst = SimpleNamespace(base_id="winxp", domain_name="d")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "winxp",
        screenshot=lambda iid: b"PNGDATA",
        has_cap=lambda i, cap: False,  # no agent -> OCR only (the agentless / non-Windows floor)
    )
    out = ResearchController.read_screen(fake, "vm1")
    assert out["available"] is True
    assert "MyPlugin.dll" in out["text"]
    assert "MyPlugin.dll" in out["candidate_missing"]
    assert out["via"] == ["ocr"]


def test_read_screen_reports_no_ocr_when_tesseract_absent(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: None)
    inst = SimpleNamespace(base_id="dos", domain_name="d")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "dos",
        screenshot=lambda iid: b"x",
        has_cap=lambda i, cap: False,
    )
    out = ResearchController.read_screen(fake, "vm1")
    assert out["available"] is False and "tesseract" in out["why"]


# --- EARS: read_logs ---------------------------------------------------------
def test_read_logs_windows_event_log():
    inst = SimpleNamespace(base_id="winxp")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "winxp",
        guest_log_sources=lambda i: ["qemu", "win:System"],
        has_cap=lambda i, cap: cap == Capability.READ_EVENT_LOG,
        _is_mac9=lambda i: False,
        guest_event_log=lambda iid, log="System", count=50: {"events": [{"msg": "boot"}]},
    )
    out = ResearchController.read_logs(fake, "vm1")
    assert out["available"] is True and out["entries"] == [{"msg": "boot"}]


def test_read_logs_agentless_reports_none():
    inst = SimpleNamespace(base_id="dos")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "dos",
        guest_log_sources=lambda i: ["qemu"],
        has_cap=lambda i, cap: False,
        _is_mac9=lambda i: False,
    )
    out = ResearchController.read_logs(fake, "vm1")
    assert out["available"] is False and "why" in out


# --- EVAL: launch_probe ------------------------------------------------------
def test_launch_probe_flags_missing_dll():
    inst = SimpleNamespace(base_id="winxp")

    def guest_call(iid, tool, **k):
        if tool == "run_shell":
            return {"result": {"exit_code": 1, "stderr": "can't start: MSVCR71.dll is missing"}}
        return {"result": []}

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "winxp",
        has_cap=lambda i, cap: cap == Capability.AGENT,
        _is_mac9=lambda i: False,
        guest_call=guest_call,
    )
    out = ResearchController.launch_probe(fake, "vm1", "C:\\art\\play.exe")
    assert out["available"] is True and out["exit_code"] == 1
    assert "MSVCR71.dll" in out["candidate_missing"]


def test_launch_probe_agentless_unsupported():
    inst = SimpleNamespace(base_id="dos")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "dos",
        has_cap=lambda i, cap: False,
        _is_mac9=lambda i: False,
    )
    out = ResearchController.launch_probe(fake, "vm1", "play.exe")
    assert out["available"] is False and "agentless" in out["why"]


# --- EVAL: check_running (promote gate) --------------------------------------
def test_check_running_promotable_and_not():
    inst = SimpleNamespace(base_id="winxp")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _base_os=lambda i: "winxp",
        verify_running=lambda iid, ep="": {
            "looks_alive": True,
            "rendering": {"verdict": "alive"},
            "endpoints": {"missed": []},
        },
    )
    ok = ResearchController.check_running(fake, "vm1")
    assert ok["promotable"] is True and ok["renders"] == "alive" and ok["reasons"] == []

    fake.verify_running = lambda iid, ep="": {
        "looks_alive": False,
        "rendering": {"verdict": "dead"},
        "endpoints": {"missed": ["dead.example"]},
    }
    bad = ResearchController.check_running(fake, "vm1")
    assert bad["promotable"] is False and bad["reasons"]


# --- the per-guest debug matrix ----------------------------------------------
def test_debug_faculties_matrix_per_tier(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    inst = SimpleNamespace(base_id="x")

    win = SimpleNamespace(
        has_cap=lambda i, cap: cap in (Capability.AGENT, Capability.READ_EVENT_LOG),
        _is_mac9=lambda i: False,
    )
    m = ResearchController.debug_faculties(win, inst)
    assert (
        m["read_screen"] == "full" and m["read_logs"] == "event-log" and m["launch_probe"] == "full"
    )
    assert m["hear_network"] == "full" and m["visual_liveness"] == "full"

    dos = SimpleNamespace(has_cap=lambda i, cap: False, _is_mac9=lambda i: False)
    m = ResearchController.debug_faculties(dos, inst)
    assert m["read_screen"] == "ocr" and m["read_logs"] == "none" and m["launch_probe"] == "none"

    mac9 = SimpleNamespace(has_cap=lambda i, cap: cap == Capability.AGENT, _is_mac9=lambda i: True)
    m = ResearchController.debug_faculties(mac9, inst)
    assert (
        m["read_logs"] == "mac9"
        and m["launch_probe"] == "mac9-limited"
        and m["read_screen"] == "ocr"
    )
