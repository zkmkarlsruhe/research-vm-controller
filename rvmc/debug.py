"""Host-side helpers behind the uniform agent DEBUG faculties (research/71-agent-debug-faculties.md).

The eyes/ears/eval tools live on the controller (they need the VM); this module holds the pure,
per-OS-agnostic logic they reuse — OCR of a framebuffer PNG and generic failure-text scanning — so it
unit-tests without libvirt. Never raises: a missing tool or a bad call returns ``None`` / empty, which
the caller reports as ``available: false``.
"""

from __future__ import annotations

import contextlib
import itertools
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zlib


def tesseract_path() -> str | None:
    """The host ``tesseract`` binary, or ``None`` when OCR is unavailable."""
    return shutil.which("tesseract")


def ocr_png(png: bytes, *, timeout: float = 30.0, windows: bool = False) -> str | None:
    """OCR a PNG framebuffer to text via the host ``tesseract``. Returns the text (possibly ``""``
    for a blank screen), or ``None`` when tesseract is absent or the call fails (incl. a non-zero
    exit, whose empty stdout must not pass as "no text"). Works on ANY guest — it reads pixels, not
    the guest OS. A blank read is retried once on a 2x upscale: small GUI fonts (XP taskbar, text
    over a photo wallpaper) can drop out of tesseract's layout analysis at 1x. Only as a fallback:
    always-2x was not better overall on 34 lab frames (2026-10-15: 10 frames better, 9 worse).

    ``windows=True`` also OCRs every window box found in the frame (``find_windows``) at 1x and at
    2x/``--psm 11`` and appends their lines (deduplicated). Full-screen OCR misses small window text
    (Notepad, a missing-DLL MessageBox, a Mac OS 9 alert) because the wallpaper dominates the layout
    analysis; on 14 lab frames (XP, 98, OS 9) known-text hits went 5/27 -> 24/27 and the DLL name
    0/4 -> 4/4, for +0.35 s median. The 1x crop keeps digits (``MSVCR71``) that 2x nearest-neighbour
    blurs; the 2x crop reads the small body text."""
    exe = tesseract_path()
    if not exe or not png:
        return None
    text = _tesseract(exe, png, timeout)
    if text == "":
        big = upscale_png_2x(png)
        if big is not None:
            text = _tesseract(exe, big, timeout) or text
    if windows and text is not None and (img := _png_decode(png)) is not None:
        parts = [text]
        for box in find_windows(img)[:_MAX_WINDOWS]:
            parts.append(_tesseract(exe, _png_crop(img, box, 1), timeout) or "")
            parts.append(_tesseract(exe, _png_crop(img, box, 2), timeout, psm=11) or "")
        if len(parts) > 1:
            lines = dict.fromkeys(ln.strip() for p in parts for ln in p.splitlines())
            text = "\n".join(ln for ln in lines if ln)
    return text


#: window crops OCRed per screen (2 tesseract calls each): bounds read_screen to ~+1.5 s.
_MAX_WINDOWS = 6


def _tesseract(exe: str, png: bytes, timeout: float, psm: int = 0) -> str | None:
    tmp: str | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(png)
            tmp = f.name
        args = [exe, tmp, "stdout", "-l", "eng"] + (["--psm", str(psm)] if psm else [])
        proc = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace").strip()


_PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _png_add(a: bytes, b: bytes) -> bytes:
    """Bytewise (a + b) mod 256, carry-free, on big ints (runs in C): the PNG Up filter."""
    n = len(a)
    lo, hi = int.from_bytes(b"\x7f" * n, "big"), int.from_bytes(b"\x80" * n, "big")
    x, y = int.from_bytes(a, "big"), int.from_bytes(b, "big")
    return (((x & lo) + (y & lo)) ^ ((x ^ y) & hi)).to_bytes(n, "big")


def _png_unfilter(ft: int, line: bytes, prev: bytes, bpp: int) -> bytes | None:
    if ft == 0:
        return line
    if ft == 2:
        return _png_add(line, prev) if line else line
    out = bytearray(line)
    if ft == 1:
        for c in range(bpp):
            out[c::bpp] = bytes(itertools.accumulate(line[c::bpp], lambda a, b: (int(a) + b) & 255))
        return bytes(out)
    if ft not in (3, 4):
        return None
    for i in range(len(out)):
        a = out[i - bpp] if i >= bpp else 0
        b = prev[i]
        if ft == 3:
            out[i] = (out[i] + ((a + b) >> 1)) & 255
            continue
        c = prev[i - bpp] if i >= bpp else 0
        p = a + b - c
        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
        out[i] = (out[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
    return bytes(out)


def _png_decode(png: bytes) -> tuple[int, int, int, int, list[bytes]] | None:
    """``(w, h, bpp, colour_type, rows)`` of an 8-bit RGB/RGBA non-interlaced PNG, stdlib only, all
    five scanline filters (vmctl-core ``ppm_to_png`` writes filter 0, the mac9 frames are adaptive).
    ``None`` for anything else."""
    if not png.startswith(_PNG_SIG):
        return None
    pos, ihdr, idat = 8, b"", []
    try:
        while pos + 8 <= len(png):
            n, tag = struct.unpack(">I4s", png[pos : pos + 8])
            data = png[pos + 8 : pos + 8 + n]
            pos += 12 + n
            if tag == b"IHDR":
                ihdr = data
            elif tag == b"IDAT":
                idat.append(data)
            elif tag == b"IEND":
                break
        w, h, depth, ctype, _comp, _filt, interlace = struct.unpack(">IIBBBBB", ihdr)
        raw = zlib.decompress(b"".join(idat))
    except (struct.error, zlib.error):
        return None
    if depth != 8 or ctype not in (2, 6) or interlace:
        return None
    bpp = 3 if ctype == 2 else 4
    stride = w * bpp
    if len(raw) < (stride + 1) * h:
        return None
    rows: list[bytes] = []
    prev = bytes(stride)
    for y in range(h):
        off = y * (stride + 1)
        line = _png_unfilter(raw[off], raw[off + 1 : off + 1 + stride], prev, bpp)
        if line is None:
            return None
        rows.append(line)
        prev = line
    return w, h, bpp, ctype, rows


def _png_crop(img: tuple[int, int, int, int, list[bytes]], box: tuple, k: int) -> bytes:
    """PNG of ``box`` = (x0, y0, x1, y1) from a decoded image, nearest-neighbour scaled by ``k``."""
    w, h, bpp, ctype, rows = img
    x0, y0, x1, y1 = max(0, box[0]), max(0, box[1]), min(w, box[2]), min(h, box[3])
    out = []
    for y in range(y0, y1):
        row = rows[y][x0 * bpp : x1 * bpp]
        if k > 1:
            wide = bytearray(len(row) * k)
            for c in range(bpp):  # extended-slice copies run in C: ~0.2 s for 1024x768 at 2x
                for j in range(k):
                    wide[j * bpp + c :: k * bpp] = row[c::bpp]
            row = bytes(wide)
        out.extend([b"\x00" + row] * k)
    hdr = struct.pack(">IIBBBBB", (x1 - x0) * k, (y1 - y0) * k, 8, ctype, 0, 0, 0)
    idat = zlib.compress(b"".join(out), 1)
    return (
        _PNG_SIG + _png_chunk(b"IHDR", hdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")
    )


def upscale_png_2x(png: bytes) -> bytes | None:
    """Nearest-neighbour 2x of an 8-bit RGB/RGBA PNG, stdlib only. ``None`` for anything else."""
    img = _png_decode(png)
    return _png_crop(img, (0, 0, img[0], img[1]), 2) if img else None


def find_windows(
    img: tuple[int, int, int, int, list[bytes]], min_w: int = 100, min_h: int = 40, tol: int = 12
) -> list[tuple[int, int, int, int]]:
    """Window / dialog boxes ``(x0, y0, x1, y1)`` read off the frame alone, so it works on every tier
    (agentless, Mac OS 9) with no guest call. A window's top and bottom border are long horizontal
    edges with the same left and right x; colours are compared at 3 bits per channel so wallpaper
    gradients and photo noise stay quiet. Screen-wide lines (menu bar, taskbar) are skipped (the
    full-screen pass reads those), boxes inside another box dropped. ~10-50 ms per frame.

    shortcut: an occluded back window only yields its unoccluded top part; good enough for the
    front window / modal dialog that carries the failure text. Guest-side rects would need an
    agent change (AutoIt WinGetPos) and a golden rebake."""
    w, h, bpp, _ctype, rows = img
    n = w * bpp
    mask = int.from_bytes(b"\xe0" * n, "big")
    run = re.compile(rb"[^\x00]{%d,}" % min_w)
    groups: dict[tuple[int, int], list[tuple[int, int, int]]] = {}
    prev = int.from_bytes(rows[0], "big") & mask
    for y in range(1, h):
        cur = int.from_bytes(rows[y], "big") & mask
        if cur != prev:
            x = (cur ^ prev).to_bytes(n, "big")
            px = bytes(a | b | c for a, b, c in zip(x[0::bpp], x[1::bpp], x[2::bpp], strict=False))
            for m in run.finditer(px):
                x0, x1 = m.span()
                if x1 - x0 >= 0.95 * w:
                    continue
                key = next(
                    (k for k in groups if abs(k[0] - x0) <= tol and abs(k[1] - x1) <= tol), (x0, x1)
                )
                groups.setdefault(key, []).append((x0, x1, y))
        prev = cur
    boxes = []
    for g in groups.values():
        y0, y1 = min(s[2] for s in g), max(s[2] for s in g)
        if y1 - y0 >= min_h:
            boxes.append((min(s[0] for s in g), y0 - 1, max(s[1] for s in g), y1 + 1))

    def inside(a: tuple, b: tuple) -> bool:
        return (
            a != b
            and a[0] >= b[0] - tol
            and a[1] >= b[1] - tol
            and a[2] <= b[2] + tol
            and a[3] <= b[3] + tol
        )

    return [b for b in boxes if not any(inside(b, o) for o in boxes)]


#: keywords an OS/app writes (dialog or stderr) when a dependency is missing — case-insensitive.
_MISS_KW = (
    "could not be found",
    "cannot find",
    "can't find",
    "not found",
    "is missing",
    "unable to load",
    "failed to load",
    "could not load",
    "could not open",
    "no such file",
    "was not found",
    "could not be located",
    "could not be opened",
    "nicht gefunden",  # German Mac OS 9 / Windows dialogs (the lab's OS 9 golden is German)
    "konnte nicht",
)
#: library / module-ish filenames the cause usually names.
_LIB_RE = re.compile(
    r"\b[\w.\-]{2,}\.(?:dll|ocx|vbx|so|dylib|cfm|shlb|framework|exe|class|jar)\b", re.I
)


def scan_failure_text(text: str) -> dict:
    """Generic (NOT artwork-specific): surface the lines that look like a failure cause + any library
    filenames they name. The agent JUDGES — this only points at the evidence. Empty when nothing
    matches."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    flagged = [ln for ln in lines if any(k in ln.lower() for k in _MISS_KW)]
    libs: list[str] = []
    seen: set[str] = set()
    for ln in flagged or lines:
        for m in _LIB_RE.findall(ln):
            if m.lower() not in seen:
                seen.add(m.lower())
                libs.append(m)
    return {"flagged_lines": flagged[:12], "candidate_missing": libs[:12]}


__all__ = ["find_windows", "ocr_png", "scan_failure_text", "tesseract_path", "upscale_png_2x"]
