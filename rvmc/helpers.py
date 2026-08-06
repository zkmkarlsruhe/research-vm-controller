"""Helpers resolver — stock the drive's ``helpers/`` from the tools library.

Phase 4 of the artwork drive (research/68 §3): the analysis stage names the
runtimes the artwork needs (``analysis/suggestions.json`` → ``suggested_tools``,
runtime names like "flash"/"shockwave"); this module matches them against the
ToolsLibrary catalog (research/65 metadata: runtime + os_compat + enrichment)
and copies artifact + provenance into ``<drive>/helpers/<tool_id>/`` so the
drive is SELF-CONTAINED — offline, portable, federation-ready. Each helper dir
carries a ``helper.json`` provenance snapshot (the catalog card at copy time),
and ``drive.yaml`` records the set (``HelperRef``).

The datalink ISO grafts ``helpers/`` (and ``artwork/``) onto the disc, so a
resolved helper reaches the guest on the next CD build with zero manual steps.
"""

from __future__ import annotations

import json
import logging
import shutil

from vmctl_core.drive import HelperRef

log = logging.getLogger(__name__)

_SOURCE = "tools-library"


class HelperResolver:
    def __init__(self, ctl) -> None:
        self.ctl = ctl

    # --- suggestions -> catalog candidates ---------------------------------
    def suggestions(self, pid: str) -> dict:
        """The analysis' suggested tools, each with its matching catalog candidates
        (filtered to the suggested base OS when known). Empty when no analysis yet."""
        drive = self.ctl.drive(pid)
        sug = _load_json(drive.analysis_dir / "suggestions.json")
        base_os = str((sug.get("suggested_base_vm") or {}).get("pick") or "")
        wanted = [str(t.get("tool_id") or "") for t in sug.get("suggested_tools") or []]
        resolved = {h.id for h in drive.load().helpers} if drive.exists else set()
        out = []
        for tid in [t for t in wanted if t]:
            cands = self._candidates(tid, base_os)
            out.append(
                {
                    "suggested": tid,
                    "candidates": [
                        {
                            "id": t.id,
                            "name": t.name,
                            "version": t.version,
                            "variant": t.variant,
                            "card": t.tool_card(),
                        }
                        for t in cands
                    ],
                    "resolved": [t.id for t in cands if t.id in resolved],
                }
            )
        return {"base_os": base_os, "tools": out}

    def _candidates(self, tid: str, base_os: str) -> list:
        lib = self.ctl.tools
        # runtime is the shared vocabulary between autopsy's guest-layer runtime
        # names and the tools catalog; fall back to free-text for odd spellings.
        cands = lib.list(os=base_os or None, runtime=tid, present=True)
        if not cands:
            cands = lib.list(os=base_os or None, q=tid, present=True)
        return cands

    # --- the set on the drive ------------------------------------------------
    def list(self, pid: str) -> list[dict]:
        drive = self.ctl.drive(pid)
        if not drive.exists:
            return []
        out = []
        for ref in drive.load().helpers:
            hdir = drive.helpers_dir / ref.id
            files = (
                [p.name for p in hdir.iterdir() if p.is_file() and p.name != "helper.json"]
                if hdir.is_dir()
                else []
            )
            out.append(
                {
                    "id": ref.id,
                    "source": ref.source,
                    "sha256": ref.sha256,
                    "files": files,
                    "present": bool(files),
                }
            )
        return out

    def add(self, pid: str, tool_id: str, *, by: str = "system") -> dict:
        """Copy one library tool into the drive: artifact + provenance snapshot,
        recorded in drive.yaml. Idempotent (re-add refreshes the copy)."""
        drive = self.ctl.drive(pid)
        if not drive.exists:
            raise KeyError(f"no drive for project {pid!r}")
        tool = self.ctl.tools.get(tool_id)  # KeyError -> 404
        src = self.ctl.tools.abs_path(tool_id)
        if not src.is_file():
            raise FileNotFoundError(f"tool {tool_id!r} is catalogued but its file is missing")

        hdir = drive.helpers_dir / tool.id
        hdir.mkdir(parents=True, exist_ok=True)
        dest = hdir / src.name
        if not dest.exists() or dest.stat().st_size != src.stat().st_size:
            try:
                dest.unlink(missing_ok=True)
                dest.hardlink_to(src)
            except OSError:
                shutil.copy2(src, dest)
        # the provenance snapshot travels WITH the drive (the receiving institute
        # gets the abandonware's origin trail, not just bytes)
        (hdir / "helper.json").write_text(json.dumps(tool.as_detail(), indent=2))

        m = drive.load()
        ref = HelperRef(id=tool.id, source=_SOURCE, sha256=tool.sha256)
        m.helpers = [h for h in m.helpers if h.id != tool.id] + [ref]
        drive.save(m)
        self.ctl._audit(by, "helper_add", pid, tool=tool.id)
        return {"id": tool.id, "file": src.name, "sha256": tool.sha256}

    def remove(self, pid: str, tool_id: str, *, by: str = "system") -> dict:
        drive = self.ctl.drive(pid)
        m = drive.load()
        if tool_id not in {h.id for h in m.helpers}:
            raise KeyError(f"helper {tool_id!r} not on the drive of {pid!r}")
        shutil.rmtree(drive.helpers_dir / tool_id, ignore_errors=True)
        m.helpers = [h for h in m.helpers if h.id != tool_id]
        drive.save(m)
        self.ctl._audit(by, "helper_remove", pid, tool=tool_id)
        return {"removed": tool_id}

    def resolve_suggested(self, pid: str, *, by: str = "system") -> dict:
        """One-shot: add the best (first) candidate for every suggested tool that
        has one. Returns what was added/skipped — the conservator can refine."""
        added, skipped = [], []
        for row in self.suggestions(pid)["tools"]:
            cands = row["candidates"]
            if not cands:
                skipped.append({"suggested": row["suggested"], "reason": "no-candidate"})
                continue
            try:
                added.append(self.add(pid, cands[0]["id"], by=by))
            except (KeyError, FileNotFoundError) as e:
                skipped.append({"suggested": row["suggested"], "reason": str(e)})
        return {"added": added, "skipped": skipped}


def _load_json(p) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
