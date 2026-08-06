#!/usr/bin/env python3
"""Live-fetch sourced runtimes into the tools box, with full provenance.

Reads a sourcing manifest (default: research/11b-sourced-runtimes-2026-06-23.json),
downloads each `download_url`, and catalogs the binary via
`vmctl_core.tools.ToolsLibrary.add_file` — stamping the provenance the sourcing
agents recorded (source_page / download_url / found_by / found_via / verified /
verify_evidence) and seeding each tool's history log.

Robust by design:
  * A download that fails (dead URL, expired token, bootstrapper stub) does NOT
    abort the run — the entry is catalogued metadata-only with present=False
    (shows as "want" in the bench) and a `fetch-failed` history event, so the
    full provenance is preserved and the gap stays visible.
  * If the manifest carries a sha256, the freshly downloaded file is checked
    against it; a mismatch flips the entry to verified=False with a loud note.
  * Idempotent: an id already present (file on disk) is skipped unless --force.

Run it where the catalog lives (the deploy node owns ~/vmctl/state/tools), e.g.:

    # build into the node's real catalog
    poetry run python scripts/ingest_sourced_tools.py --tools-root ~/vmctl/state/tools

    # dry run — show what would be fetched, write nothing
    poetry run python scripts/ingest_sourced_tools.py --dry-run

    # build a throwaway local catalog to inspect, then rsync to the node
    poetry run python scripts/ingest_sourced_tools.py --tools-root /tmp/tools-box-build

Needs `curl` on PATH (handles archive.org 302 redirects + the Wayback id_ paths).
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_MANIFEST = (
    Path(__file__).resolve().parent.parent / "research" / "11b-sourced-runtimes-2026-06-23.json"
)

# add_file kwargs we forward straight from a manifest row (everything else is
# either derived — sha256/size/path — or handled specially).
PASSTHROUGH = (
    "id",
    "name",
    "os",
    "runtime",
    "version",
    "variant",
    "kind",
    "license",
    "stage",
    "notes",
    "os_compat",
    "source_page",
    "download_url",
    "found_by",
    "found_via",
    "verify_evidence",
)


def _curl(url: str, dest: Path, timeout: int) -> tuple[bool, str]:
    """Download url -> dest following redirects. Returns (ok, message)."""
    try:
        r = subprocess.run(
            ["curl", "-fsSL", "--max-time", str(timeout), "-o", str(dest), url],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return False, "curl not found on PATH"
    if r.returncode != 0:
        return False, f"curl exit {r.returncode}: {r.stderr.strip()[:200]}"
    if not dest.exists() or dest.stat().st_size == 0:
        return False, "empty download"
    return True, f"{dest.stat().st_size} bytes"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument(
        "--tools-root",
        type=Path,
        default=None,
        help="catalog dir (default: $VMCTL_STATE/tools or ~/vmctl/state/tools)",
    )
    ap.add_argument("--by", default="marc", help="operator recorded as added_by / event who")
    ap.add_argument("--timeout", type=int, default=180, help="per-file curl timeout (s)")
    ap.add_argument("--only", nargs="*", help="only ingest these tool ids")
    ap.add_argument("--force", action="store_true", help="re-fetch even if already present")
    ap.add_argument("--dry-run", action="store_true", help="print plan, touch nothing")
    args = ap.parse_args()

    import json

    try:
        from vmctl_core.tools import Tool, ToolsLibrary
    except ImportError:
        print("error: run inside the project venv (poetry run ...)", file=sys.stderr)
        return 2

    manifest = json.loads(args.manifest.read_text())
    rows = manifest.get("tools", [])
    if args.only:
        rows = [r for r in rows if r["id"] in set(args.only)]
    if not rows:
        print("no matching tools in manifest")
        return 0

    root = args.tools_root
    if root is None:
        import os as _os

        state = _os.environ.get("VMCTL_STATE")
        root = Path(state) / "tools" if state else Path.home() / "vmctl" / "state" / "tools"

    if args.dry_run:
        print(f"[dry-run] would build catalog at {root} from {len(rows)} manifest rows:")
        for r in rows:
            print(f"  {r['id']:<32} {r['download_url']}")
        return 0

    lib = ToolsLibrary(root)
    fetched, missing, skipped = [], [], []

    for r in rows:
        tid = r["id"]
        existing = lib.tools.get(tid)
        if existing and existing.present and not args.force:
            print(f"  · {tid}: already present — skip (use --force to re-fetch)")
            skipped.append(tid)
            continue

        meta = {k: r[k] for k in PASSTHROUGH if k in r}
        meta.setdefault("os_compat", [])
        want_sha = (r.get("sha256") or "").strip().lower()

        with tempfile.TemporaryDirectory(prefix="tool-fetch-") as tmp:
            dest = Path(tmp) / r["filename"]  # add_file uses src.name on disk
            print(f"  ↓ {tid}: {r['download_url']}")
            ok, msg = _curl(r["download_url"], dest, args.timeout)

            if not ok:
                # Catalog metadata-only so the provenance survives and the gap shows.
                print(f"    ✗ fetch failed ({msg}) — cataloguing present=False")
                now = time.strftime("%Y-%m-%dT%H:%M:%S")
                t = Tool(
                    id=tid,
                    name=r["name"],
                    os=r["os"],
                    runtime=r["runtime"],
                    version=r["version"],
                    variant=r.get("variant", ""),
                    kind=r.get("kind", "installer"),
                    license=r.get("license", ""),
                    stage=r.get("stage", "art"),
                    notes=r.get("notes", ""),
                    os_compat=list(r.get("os_compat", [])),
                    present=False,
                    source_page=r.get("source_page", ""),
                    download_url=r.get("download_url", ""),
                    found_by=r.get("found_by", ""),
                    found_via=r.get("found_via", ""),
                    verified=False,
                    verify_evidence=r.get("verify_evidence", ""),
                    added_by=args.by,
                    added_at=now,
                )
                for k, v in (r.get("enrich") or {}).items():
                    if v is not None and k in lib.EDITABLE:
                        setattr(t, k, list(v) if k in lib.LIST_FIELDS else v)
                t.log_event("fetch-failed", by=args.by, note=msg, url=r["download_url"])
                lib.register(t)
                missing.append(tid)
                continue

            got = _sha256(dest)
            sha_ok = (not want_sha) or got == want_sha
            t = lib.add_file(
                dest,
                by=args.by,
                move=True,
                verified=True,
                extra=r.get("enrich"),
                **meta,
            )
            if want_sha and not sha_ok:
                print(f"    ! sha256 MISMATCH: manifest {want_sha[:12]}… got {got[:12]}…")
                lib.update(
                    tid,
                    by=args.by,
                    verified=False,
                    verify_evidence=(t.verify_evidence + f" | SHA MISMATCH at ingest: got {got}"),
                )
            else:
                tag = "sha ok" if want_sha else "no manifest sha"
                print(f"    ✓ catalogued {t.size} bytes ({tag}, sha {got[:12]}…)")
            fetched.append(tid)

    print(f"\nDone -> {lib._catalog}")
    print(f"  fetched/verified: {len(fetched)} {fetched}")
    print(f"  catalogued as want (fetch failed): {len(missing)} {missing}")
    print(f"  skipped (already present): {len(skipped)} {skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
