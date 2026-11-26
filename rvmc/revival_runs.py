"""Revival runs: per-call snapshots of ``verify_running`` and a channel-wise comparison of two.

Each ``verify_running`` call persists its result (+ savepoint id + OCR text) to
``work/revival-runs/<run_id>.json`` — versioned with the save-point git, because a run is
provenance. ``compare`` diffs two runs per channel (network, processes, liveness, screen_text);
screen_text is advisory (fuzzy-matched OCR lines, never sets the verdict).

Comparison doctrine (after REA's ``processComparison``, morluto/rea, MIT): report observed
differences per channel and name what could NOT be compared. The strongest verdict is
``no_differences_observed`` — never "equivalent"; an unobserved channel proves nothing.
"""

from __future__ import annotations

import difflib
import json
import re
import string
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

RUNS_DIR = "revival-runs"
# run ids become filenames: a strict UTC-timestamp shape makes path traversal impossible
_RUN_ID_RE = re.compile(r"\d{8}T\d{6}\.\d{6}Z")

# clock/date-like digit runs (taskbar clock, menu-bar time, dates) differ between any two runs
_CLOCK_RE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AaPp]\.?[Mm]\.?)?")
_DATE_RE = re.compile(r"\b\d{1,4}[./-]\d{1,2}[./-]\d{1,4}\b")
_WS_RE = re.compile(r"\s+")

# OCR fuzzy line match: live XP noise (File/Fle/Fie, Help/Hep, cursor read as B) scored >= 0.93,
# a real text change (ALPHA 111 vs BETA 222) <= 0.36 — fixtures in tests/test_compare_runs.py
OCR_MATCH_RATIO = 0.8
ADVISORY = ("screen_text",)  # differences reported but never decide the verdict

PROCESS_CAP = 60  # verify_running keeps at most this many process names


def new_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")


def run_path(work_dir: Path, run_id: str) -> Path:
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"invalid run id {run_id!r} (expected e.g. 20261014T120000.000000Z)")
    return work_dir / RUNS_DIR / f"{run_id}.json"


def load_run(work_dir: Path, run_id: str) -> dict:
    p = run_path(work_dir, run_id)
    if not p.is_file():
        raise KeyError(f"no revival run {run_id!r}")
    return json.loads(p.read_text(encoding="utf-8"))


def normalize_screen_text(text: str) -> list[str]:
    """OCR text → comparable lines: clock/date digits masked, whitespace collapsed, blanks dropped."""
    out = []
    for line in text.splitlines():
        line = _DATE_RE.sub("<date>", _CLOCK_RE.sub("<time>", line))
        line = _WS_RE.sub(" ", line).strip()
        if line:
            out.append(line)
    return out


def _ocr_key(line: str) -> str:
    """Line → fuzzy-match key: lowercased, edge punctuation stripped, tokens < 3 chars dropped."""
    words = (w.strip(string.punctuation) for w in line.lower().split())
    return " ".join(w for w in words if len(w) >= 3)


def _has_match(key: str, others: list[str]) -> bool:
    # containment: OCR reads partial fragments of the same text ("pad" vs "ocr notepad")
    return any(
        key in o or o in key or difflib.SequenceMatcher(None, key, o).ratio() >= OCR_MATCH_RATIO
        for o in others
    )


def _screen_text_diff(va: list[str], vb: list[str]) -> dict | None:
    """Lines of either side without a fuzzy match on the other side (lines that key to nothing,
    e.g. pure punctuation or 1-2 char fragments, are ignored)."""
    ka = [(ln, _ocr_key(ln)) for ln in va]
    kb = [(ln, _ocr_key(ln)) for ln in vb]
    oa, ob = [k for _, k in ka if k], [k for _, k in kb if k]
    d = [f"- {ln}" for ln, k in ka if k and not _has_match(k, ob)]
    d += [f"+ {ln}" for ln, k in kb if k and not _has_match(k, oa)]
    return {"lines": d} if d else None


def _set_diff(a: Any, b: Any) -> dict | None:
    sa, sb = set(a), set(b)
    if sa == sb:
        return None
    return {"only_a": sorted(sa - sb), "only_b": sorted(sb - sa)}


def _processes_truncated(run: dict) -> bool:
    procs = run.get("processes") or []
    total = run.get("processes_total")  # absent in snapshots written without the count
    return total > len(procs) if isinstance(total, int) else len(procs) >= PROCESS_CAP


def _channels(run: dict) -> dict[str, Any]:
    """The comparable channels of one run; a channel that was not observed is absent."""
    ch: dict[str, Any] = {}
    net = run.get("network") or {}
    if isinstance(net.get("reached_hosts"), list):
        ch["network.reached_hosts"] = net["reached_hosts"]
    eps = run.get("endpoints") or {}
    if isinstance(eps.get("reached"), list):
        ch["network.endpoints_reached"] = eps["reached"]
    if run.get("guest_alive"):  # no agent → empty process list means "not observed", not "none"
        ch["processes"] = run.get("processes") or []
    if "looks_alive" in run:
        ch["liveness.looks_alive"] = run["looks_alive"]
    verdict = (run.get("rendering") or {}).get("verdict")
    if verdict:
        ch["liveness.rendering"] = verdict
    if isinstance(run.get("ocr_text"), str) and not _ocr_empty(run):
        ch["screen_text"] = normalize_screen_text(run["ocr_text"])
    return ch


def _ocr_empty(run: dict) -> bool:
    """OCR ran but read nothing — older snapshots stored that as ``""`` instead of ``None``."""
    text = run.get("ocr_text")
    return run.get("ocr_status") == "empty" or (isinstance(text, str) and not text.strip())


_ALL = (
    "network.reached_hosts",
    "network.endpoints_reached",
    "processes",
    "liveness.looks_alive",
    "liveness.rendering",
    "screen_text",
)


def compare(a: dict, b: dict) -> dict:
    """Channel-wise diff of two run snapshots. ``differences`` holds only hard channels that
    differ and alone set the verdict; ``advisory_differences`` holds screen_text (OCR is noisy);
    ``not_compared`` maps each skipped channel to why (missing, ocr empty, truncated, uncertain)."""
    ca, cb = _channels(a), _channels(b)
    differences: dict[str, Any] = {}
    advisory: dict[str, Any] = {}
    compared: list[str] = []
    not_compared: dict[str, str] = {}
    for name in _ALL:
        missing = [r for r, c in (("a", ca), ("b", cb)) if name not in c]
        if missing:
            runs = {"a": a, "b": b}
            empty = [r for r in missing if name == "screen_text" and _ocr_empty(runs[r])]
            absent = [r for r in missing if r not in empty]
            not_compared[name] = "; ".join(
                f"{why} in run " + " and ".join(rs)
                for why, rs in (("ocr empty", empty), ("missing", absent))
                if rs
            )
            continue
        if name == "processes" and (_processes_truncated(a) or _processes_truncated(b)):
            not_compared[name] = "truncated"  # a capped list would diff on the cut, not the run
            continue
        va, vb = ca[name], cb[name]
        if name == "liveness.rendering" and "uncertain" in (va, vb):
            not_compared[name] = "uncertain"  # unknown, not a state: only alive vs dead counts
            continue
        compared.append(name)
        if name == "screen_text":
            # shortcut: fuzzy per-line match (ratio + containment) misses small real edits inside
            # a line and suffix additions; advisory only — upgrade to region/word-box OCR if it must decide
            diff: Any = _screen_text_diff(va, vb)
        elif name.startswith("liveness."):
            diff = None if va == vb else {"a": va, "b": vb}
        else:
            diff = _set_diff(va, vb)
        if diff is not None:
            (advisory if name in ADVISORY else differences)[name] = diff
    return {
        "differences": differences,
        "advisory_differences": advisory,
        "compared": compared,
        "not_compared": not_compared,
        "verdict": "differences_found" if differences else "no_differences_observed",
        "notes": "screen_text is advisory (OCR misreads menus, fragments, cursor): its differences "
        "are listed in advisory_differences and do not set the verdict; network, processes and "
        "liveness decide. liveness.rendering 'uncertain' is unknown, not compared.",
    }
