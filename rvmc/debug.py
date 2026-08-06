"""Host-side helpers behind the uniform agent DEBUG faculties (research/71-agent-debug-faculties.md).

The eyes/ears/eval tools live on the controller (they need the VM); this module holds the pure,
per-OS-agnostic logic they reuse — OCR of a framebuffer PNG and generic failure-text scanning — so it
unit-tests without libvirt. Never raises: a missing tool or a bad call returns ``None`` / empty, which
the caller reports as ``available: false``.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import tempfile


def tesseract_path() -> str | None:
    """The host ``tesseract`` binary, or ``None`` when OCR is unavailable."""
    return shutil.which("tesseract")


def ocr_png(png: bytes, *, timeout: float = 30.0) -> str | None:
    """OCR a PNG framebuffer to text via the host ``tesseract``. Returns the text (possibly ``""``
    for a blank screen), or ``None`` when tesseract is absent or the call fails. Works on ANY guest —
    it reads pixels, not the guest OS."""
    exe = tesseract_path()
    if not exe or not png:
        return None
    tmp: str | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(png)
            tmp = f.name
        proc = subprocess.run(
            [exe, tmp, "stdout", "-l", "eng"], capture_output=True, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    return proc.stdout.decode("utf-8", "replace").strip()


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


__all__ = ["ocr_png", "scan_failure_text", "tesseract_path"]
