#!/usr/bin/env python3
"""Populate `os_compat` on the tools-box catalog.

The artifact catalog (`catalog.json`) lives on the deployment node under
`~/vmctl/state/tools/` — it is NOT in this repo. The `os_compat` field was added
to `vmctl_core.tools.Tool` with a default of `[]` (unclassified), so a freshly
loaded old catalog keeps working untouched. This script does the one-off
back-fill: it infers each artifact's compatible guest OS(es) from its `runtime`,
`variant`, and `name`, then writes the values back.

Run it ON THE NODE (the box that owns ~/vmctl/state) when it is safe to do so —
do NOT run it against a live catalog while the rvmc service is mid-write:

    # dry run — print what would change, touch nothing
    poetry run python scripts/populate_os_compat.py --dry-run

    # apply to the default node catalog (~/vmctl/state/tools/catalog.json)
    poetry run python scripts/populate_os_compat.py

    # or point at an explicit catalog dir / state dir
    poetry run python scripts/populate_os_compat.py --tools-root ~/vmctl/state/tools

Idempotent: only fills entries whose os_compat is empty, unless --force is given.
Inference is conservative — genuinely-ambiguous artifacts are left `[]`
(unclassified), which the API/UI still surface (they are not hidden).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Guest-OS labels — must match vmctl_core.tools.OS_TAXONOMY (and the base catalog).
WIN_LEGACY = ["windows-2000", "windows-xp"]
WIN_ALL = ["windows-2000", "windows-xp", "windows-7", "windows-8"]


def infer_os_compat(runtime: str, variant: str, name: str, os: str) -> list[str]:
    """Best-effort guest-OS compatibility for one artifact. [] = leave unclassified."""
    r = (runtime or "").lower()
    v = (variant or "").lower()
    n = (name or "").lower()
    blob = f"{r} {v} {n}"

    # OS-agnostic archive/extraction tools — run anywhere.
    if r in {"archive"} or any(
        k in blob for k in ("7-zip", "7zip", "winrar", "peazip", "info-zip", "unrar")
    ):
        return ["any"]

    # virtio-win / paravirtual drivers — Windows guests (the 0.1.96 ISO still has XP).
    if r in {"virtio-win", "drivers", "driver"} or "virtio" in blob:
        return WIN_ALL

    # Flash — Windows + Linux (Adobe shipped a Linux NPAPI plugin too).
    if r == "flash" or "flash" in blob:
        return ["windows-xp", "windows-7", "linux"]

    # Java JRE — cross-platform.
    if r == "java" or "java" in blob or "jre" in blob:
        return ["windows-xp", "windows-7", "linux", "mac-os-x"]

    # QuickTime — Windows + Mac.
    if r == "quicktime" or "quicktime" in blob:
        return ["windows-xp", "windows-7", "mac-os-x"]

    # Shockwave — Windows + Mac.
    if r == "shockwave" or "shockwave" in blob:
        return ["windows-xp", "windows-7", "mac-os-x"]

    # Silverlight — Windows + Mac.
    if r == "silverlight" or "silverlight" in blob:
        return ["windows-xp", "windows-7", "mac-os-x"]

    # Browsers: Firefox 52 ESR / Opera 12 Presto / IE8 / K-Meleon — XP-targeted here.
    if r == "browser" or any(
        k in blob for k in ("firefox", "opera", "internet explorer", "ie8", "k-meleon", "kmeleon")
    ):
        return ["windows-xp"]

    # MS redistributables: VC++ / .NET / DirectX — Windows.
    if r == "redist" or any(
        k in blob for k in ("vcredist", "vc++", ".net", "dotnet", "netfx", "directx")
    ):
        return WIN_LEGACY

    # Windows automation/utility tooling: AutoIt, AutoHotkey, Sysinternals, NirSoft, Notepad++.
    if r in {"autoit", "automation", "util"} or any(
        k in blob
        for k in (
            "autoit",
            "autohotkey",
            "sysinternals",
            "nirsoft",
            "nirlauncher",
            "scite",
            "notepad++",
            "npp",
        )
    ):
        return WIN_ALL

    # Pulse 3D, SVG viewer, Authorware web player, etc. — XP-era IE/Netscape plugins.
    if r in {"pulse3d", "svg-viewer", "authorware", "vrml", "beatnik", "realplayer"}:
        return ["windows-xp"]

    # Fallback: a clearly-Windows legacy `os` label still tells us something.
    if os in {"winxp", "win98", "win2k"}:
        return ["windows-xp"]

    return []  # genuinely unsure — leave unclassified (still shown).


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--tools-root",
        type=Path,
        default=None,
        help="catalog dir (default: $VMCTL_STATE/tools or ~/vmctl/state/tools)",
    )
    ap.add_argument("--dry-run", action="store_true", help="print changes, write nothing")
    ap.add_argument(
        "--force", action="store_true", help="re-infer even entries that already have os_compat"
    )
    args = ap.parse_args()

    try:
        from vmctl_core.tools import ToolsLibrary
    except ImportError:
        print("error: run inside the project venv (poetry run ...)", file=sys.stderr)
        return 2

    root = args.tools_root
    if root is None:
        import os as _os

        state = _os.environ.get("VMCTL_STATE")
        root = Path(state) / "tools" if state else Path.home() / "vmctl" / "state" / "tools"

    lib = ToolsLibrary(root)
    if not lib.tools:
        print(f"no tools found under {root} (nothing to do)")
        return 0

    changed = 0
    for t in lib.tools.values():
        if t.os_compat and not args.force:
            continue
        inferred = infer_os_compat(t.runtime, t.variant, t.name, t.os)
        if inferred and inferred != t.os_compat:
            print(f"  {t.id:<40} {t.os_compat or '[]'} -> {inferred}")
            t.os_compat = inferred
            changed += 1
        elif not inferred:
            print(f"  {t.id:<40} (left unclassified)")

    if args.dry_run:
        print(f"\ndry-run: would update {changed} of {len(lib.tools)} tools (no write)")
        return 0

    if changed:
        lib.save()
    print(f"\nupdated {changed} of {len(lib.tools)} tools -> {lib._catalog}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
