"""The uniform agent DEBUG faculties (research/71): eyes (read_screen) / ears (read_logs) / eval
(launch_probe, check_running) + the per-guest availability matrix. Exercised on a light fake controller
(the real one is too heavy), plus the pure host helpers in rvmc.debug."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

from vmctl_core.agentwire import Reply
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


def test_ocr_png_none_on_tesseract_error(monkeypatch):
    """A non-zero tesseract exit has empty stdout: that is a failed call, not a blank screen."""
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    monkeypatch.setattr(
        debug.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout=b"", stderr=b"Error in pixReadStream"),
    )
    assert debug.ocr_png(b"png") is None


def _png_rgb(w: int, h: int) -> bytes:
    from vmctl_core.backends.libvirt_backend import ppm_to_png

    return ppm_to_png(b"P6\n%d %d\n255\n" % (w, h) + bytes(range(w * h * 3)))


def test_upscale_png_2x_doubles_pixels():
    big = debug.upscale_png_2x(_png_rgb(3, 2))
    assert big is not None
    w, h = struct.unpack(">II", big[16:24])
    assert (w, h) == (6, 4)
    raw = zlib.decompress(big[big.index(b"IDAT") + 4 : big.index(b"IEND") - 8])
    rows = [raw[i * 19 + 1 : (i + 1) * 19] for i in range(4)]
    assert rows[0] == rows[1] and rows[2] == rows[3]
    assert rows[0][:6] == bytes([0, 1, 2, 0, 1, 2]) and rows[2][:3] == bytes([9, 10, 11])


def test_upscale_png_2x_none_on_unsupported():
    assert debug.upscale_png_2x(b"png") is None
    png = bytearray(_png_rgb(2, 2))
    i = png.index(b"IDAT") + 4
    raw = bytearray(zlib.decompress(bytes(png[i : png.index(b"IEND") - 8])))
    raw[0] = 5  # no such scanline filter
    assert debug.upscale_png_2x(_rebuild(bytes(png), bytes(raw))) is None


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    return a if pa <= pb and pa <= pc else b if pb <= pc else c


def test_png_decode_all_filters():
    """Pillow / libpng frames (the mac9 path) use adaptive filters 1-4, not just filter 0."""
    w, h, bpp = 5, 5, 3
    rows = [bytes((x * 37 + y * 91 + x * y * 13) & 255 for x in range(w * bpp)) for y in range(h)]
    raw, prev = b"", bytes(w * bpp)
    for ft, row in enumerate(rows):
        enc = bytearray()
        for i, v in enumerate(row):
            a = row[i - bpp] if i >= bpp else 0
            c = prev[i - bpp] if i >= bpp else 0
            pred = (0, a, prev[i], (a + prev[i]) >> 1, _paeth(a, prev[i], c))[ft]
            enc.append((v - pred) & 255)
        raw += bytes([ft]) + bytes(enc)
        prev = row
    png = _rebuild(_png_rgb(w, h), raw)
    assert debug._png_decode(png) == (w, h, bpp, 2, rows)


_FIX = Path(__file__).parent / "fixtures" / "ocr"


def test_find_windows_on_lab_frames():
    """Real 640x480 frames: a Mac OS 9 alert (adaptive-filter PNG) and a Win98 MessageBox over a
    Notepad. Screen-wide menu bar / taskbar lines are not windows."""
    m9 = debug._png_decode((_FIX / "mac9-alert.png").read_bytes())
    assert m9 is not None
    assert debug.find_windows(m9) == [(101, 88, 538, 233)]
    w98 = debug._png_decode((_FIX / "win98-dialog.png").read_bytes())
    assert w98 is not None
    boxes = debug.find_windows(w98)
    assert (131, 189, 517, 309) in boxes  # the dialog
    assert all(b[2] - b[0] < 600 for b in boxes)


def test_find_windows_none_on_flat_screen():
    img = debug._png_decode(_png_rgb(4, 4))
    assert img is not None and debug.find_windows(img) == []


def test_ocr_png_windows_reads_crops_and_dedups(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    outs = iter(
        [b"start 7:40 PM\nalpha - Notepad", b"alpha - Notepad\nMSVCR71.dll was not", b"found."]
    )
    calls = []

    def run(args, **k):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout=next(outs), stderr=b"")

    monkeypatch.setattr(debug.subprocess, "run", run)
    monkeypatch.setattr(debug, "find_windows", lambda img: [(1, 1, 3, 3)])
    text = debug.ocr_png(_png_rgb(4, 4), windows=True)
    assert text == "start 7:40 PM\nalpha - Notepad\nMSVCR71.dll was not\nfound."
    assert len(calls) == 3
    assert "--psm" not in calls[1] and calls[2][-2:] == ["--psm", "11"]


def test_ocr_png_windows_off_by_default(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    calls = []

    def run(args, **k):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout=b"x", stderr=b"")

    monkeypatch.setattr(debug.subprocess, "run", run)
    monkeypatch.setattr(debug, "find_windows", lambda img: [(1, 1, 3, 3)])
    assert debug.ocr_png(_png_rgb(4, 4)) == "x" and len(calls) == 1


def test_scan_failure_text_german_dialog():
    out = debug.scan_failure_text(
        "Das Dokument konnte nicht geöffnet werden, da das Programm nicht gefunden wurde."
    )
    assert out["flagged_lines"]


def _rebuild(png: bytes, raw: bytes) -> bytes:
    ihdr = png[8:33]
    idat = zlib.compress(raw)
    chunk = struct.pack(">I", len(idat)) + b"IDAT" + idat
    chunk += struct.pack(">I", zlib.crc32(b"IDAT" + idat) & 0xFFFFFFFF)
    return png[:8] + ihdr + chunk + png[-12:]


def test_ocr_png_blank_retries_on_2x(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    outs = iter([b"", b"start 2:35PM"])
    calls = []

    def run(*a, **k):
        calls.append(a)
        return SimpleNamespace(returncode=0, stdout=next(outs), stderr=b"")

    monkeypatch.setattr(debug.subprocess, "run", run)
    assert debug.ocr_png(_png_rgb(4, 4)) == "start 2:35PM"
    assert len(calls) == 2


def test_ocr_png_text_at_1x_no_retry(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    calls = []

    def run(*a, **k):
        calls.append(a)
        return SimpleNamespace(returncode=0, stdout=b"ALPHA 111\n", stderr=b"")

    monkeypatch.setattr(debug.subprocess, "run", run)
    assert debug.ocr_png(_png_rgb(4, 4)) == "ALPHA 111"
    assert len(calls) == 1


# --- EYES: read_screen -------------------------------------------------------
def test_read_screen_ocrs_and_flags_missing(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: "/usr/bin/tesseract")
    seen: dict = {}
    monkeypatch.setattr(
        debug,
        "ocr_png",
        lambda png, **k: seen.update(k) or "Error: MyPlugin.dll could not be found.",
    )
    inst = SimpleNamespace(base_id="winxp", domain_name="d")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _is_mac68k=lambda i: False,
        _base_os=lambda i: "winxp",
        screenshot=lambda iid: b"PNGDATA",
        has_cap=lambda i, cap: False,  # no agent -> OCR only (the agentless / non-Windows floor)
    )
    out = ResearchController.read_screen(fake, "vm1")
    assert out["available"] is True
    assert "MyPlugin.dll" in out["text"]
    assert "MyPlugin.dll" in out["candidate_missing"]
    assert out["via"] == ["ocr"]
    assert seen.get("windows") is True  # read_screen also OCRs the window crops


def test_read_screen_reports_no_ocr_when_tesseract_absent(monkeypatch):
    monkeypatch.setattr(debug, "tesseract_path", lambda: None)
    inst = SimpleNamespace(base_id="dos", domain_name="d")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _is_mac68k=lambda i: False,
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
        _is_mac68k=lambda i: False,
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
        _is_mac68k=lambda i: False,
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
            return Reply({"exit": "1", "stderr": "can't start: MSVCR71.dll is missing"}, "-", None)
        return Reply({}, "rows", [])

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        _is_mac68k=lambda i: False,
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
        _is_mac68k=lambda i: False,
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
        _is_mac68k=lambda i: False,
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
        _is_process=lambda i: False,
        has_cap=lambda i, cap: cap in (Capability.AGENT, Capability.READ_EVENT_LOG),
        _is_mac9=lambda i: False,
        _is_mac68k=lambda i: False,
    )
    m = ResearchController.debug_faculties(win, inst)
    assert (
        m["read_screen"] == "full" and m["read_logs"] == "event-log" and m["launch_probe"] == "full"
    )
    assert m["hear_network"] == "full" and m["visual_liveness"] == "full"

    dos = SimpleNamespace(
        _is_process=lambda i: False,
        has_cap=lambda i, cap: False,
        _is_mac9=lambda i: False,
        _is_mac68k=lambda i: False,
    )
    m = ResearchController.debug_faculties(dos, inst)
    assert m["read_screen"] == "ocr" and m["read_logs"] == "none" and m["launch_probe"] == "none"

    mac9 = SimpleNamespace(
        _is_process=lambda i: False,
        has_cap=lambda i, cap: cap == Capability.AGENT,
        _is_mac9=lambda i: True,
        _is_mac68k=lambda i: False,
    )
    m = ResearchController.debug_faculties(mac9, inst)
    assert (
        m["read_logs"] == "mac9"
        and m["launch_probe"] == "mac9-limited"
        and m["read_screen"] == "ocr"
    )
