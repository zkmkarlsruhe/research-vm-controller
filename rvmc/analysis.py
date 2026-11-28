"""Stage 1 — analysis: dispatch artwork-autopsy jobs on the project's drive.

The analysis stage of the artwork lifecycle (research/68 §3.5). autopsy runs as
its own service (compose profile ``autopsy`` in deploy/) with its storage backend
rooted at the SAME drives filesystem this controller owns
(``AUTOPSY_STORAGE__BACKEND=drive``, ``AUTOPSY_STORAGE__ROOT=<drives_root>``):

* **start** — POST ``/jobs/drive`` with ``artwork_id == project_id``; autopsy
  hardlinks the bundle out of ``artwork/`` into ``unpacked/`` and runs its
  intake/static/think loop there.
* **status** — poll autopsy's ``/jobs/<pid>``; because autopsy's job registry is
  in-process (lost on its restart), the DRIVE is the durable truth: a written
  ``analysis/manifest.json`` means done regardless of what the registry knows.
* **report** — read the deliverables straight off the drive
  (``analysis/{manifest,runbook,suggestions}.json`` + ``analysis/kb/*.md``); the
  ``suggested_base_vm.pick`` (an OS name) is matched against the base catalog to
  pre-fill the "start VM" choice.

Results are mirrored into ``drive.yaml`` (``analysis.status`` /
``base_suggestion`` + the ``stage`` marker) so the artwork's position in the
lifecycle survives without either service.
"""

from __future__ import annotations

import contextlib
import logging
from pathlib import Path

import httpx

from . import state_json

log = logging.getLogger(__name__)

_DONE = {"done", "done-partial", "complete"}
_FAILED = {"failed", "not_found"}


class AnalysisService:
    def __init__(self, ctl) -> None:
        self.ctl = ctl
        self.cfg = ctl.config

    @property
    def enabled(self) -> bool:
        return bool(getattr(self.cfg, "autopsy_url", ""))

    def _client(self) -> httpx.Client:
        return httpx.Client(base_url=self.cfg.autopsy_url.rstrip("/"), timeout=30)

    # --- start -------------------------------------------------------------
    def start(self, pid: str, *, filename: str | None = None, by: str = "system") -> dict:
        """Dispatch an autopsy run for the project's artwork. The bundle must
        already sit in the drive's ``artwork/`` (autopsy picks the largest file
        when ``filename`` is not given)."""
        if not self.enabled:
            return {"ok": False, "error": "autopsy not configured (RVMC_AUTOPSY_URL)"}
        drive = self.ctl.drive(pid)
        if not drive.exists:
            return {"ok": False, "error": f"no drive for project {pid!r}"}
        if not any(p.is_file() for p in drive.artwork_dir.iterdir()):
            return {"ok": False, "error": "no artwork bundle in artwork/ — upload one first"}

        m = drive.load()
        payload: dict = {"artwork_id": pid}
        if filename:
            payload["filename"] = filename
        # seed autopsy's HUMAN-authority priors from the drive's identity
        if m.artwork.title:
            payload["title"] = m.artwork.title
        if m.artwork.artist:
            payload["artist"] = m.artwork.artist
        # Bring-your-own-AI: hand autopsy the project's cohort-group LiteLLM key (mapped from the
        # group's Authentik ``litellm_key`` attribute). None → autopsy uses its server-default key.
        key = None
        with contextlib.suppress(Exception):  # never fail dispatch on an Authentik/lookup hiccup
            key = self.ctl.ai_key_for_project(pid)
        if key:
            payload["llm_api_key"] = key
        try:
            with self._client() as c:
                r = c.post("/jobs/drive", json=payload)
                r.raise_for_status()
                res = r.json()
        except httpx.HTTPError as e:
            return {"ok": False, "error": f"autopsy dispatch failed: {e}"}

        m.analysis.job_id = pid
        m.analysis.status = "queued"
        m.stage = "analysis"
        drive.save(m)
        self.ctl._audit(by, "analysis_start", pid, filename=res.get("filename"))
        return {"ok": True, **res}

    # --- status ---------------------------------------------------------------
    def status(self, pid: str) -> dict:
        """Live job status, drive-first: written deliverables beat the (volatile)
        autopsy job registry. Mirrors the outcome into drive.yaml."""
        drive = self.ctl.drive(pid)
        if not drive.exists:
            return {"status": "no-drive"}
        adir = drive.analysis_dir
        remote: dict = {}
        if self.enabled:
            try:
                with self._client() as c:
                    r = c.get(f"/jobs/{pid}")
                    if r.status_code == 200:
                        remote = r.json()
            except httpx.HTTPError as e:
                remote = {"error": str(e)}

        manifest_written = (adir / "manifest.json").exists()
        status = str(remote.get("status") or "")
        if manifest_written and status not in _FAILED:
            status = "done" if status in ("", "not_found", "queued") else status
        elif not status:
            m = drive.load()
            status = m.analysis.status or "none"

        out = {"status": status, "job_id": pid, "remote": remote, "report_ready": manifest_written}
        # The record is written (and the status terminal) before the LLM narration and the PDF
        # render; report.pdf lands minutes later.
        out["pdf_ready"] = (adir / "report.pdf").is_file()
        # autopsy marks that window "provisional"; without it a missing PDF is not coming.
        out["pdf_pending"] = (
            manifest_written and not out["pdf_ready"] and remote.get("artifacts") == "provisional"
        )
        # mirror the resolved state (+ base suggestion) into drive.yaml once
        m = drive.load()
        base_pick = self._base_pick(adir) if manifest_written else ""
        if m.analysis.status != status or (base_pick and m.analysis.base_suggestion != base_pick):
            m.analysis.status = status
            if base_pick:
                m.analysis.base_suggestion = base_pick
            drive.save(m)
        if base_pick:
            out["base_suggestion"] = base_pick
            out.update(self._catalog_fit(base_pick))
        # STEP 1.5 PAUSE: autopsy holds at ``awaiting-confirmation`` when the upload looks like it
        # bundles a runtime installer alongside the art. Surface the report so the workbench can put
        # the "is this only the artwork?" question to the researcher (never a rejection — it asks).
        if status == "awaiting-confirmation":
            out["awaiting_confirmation"] = True
            out["preflight"] = remote.get("preflight")
        return out

    # --- STEP 1.5 preflight: confirm (proceed) / cancel (decline) --------------
    def confirm(self, pid: str, *, by: str = "system") -> dict:
        """The researcher's YES: proceed past the preflight pause (an installer CAN be the artwork).
        autopsy drops the confirm marker + requeues the already-unpacked job."""
        if not self.enabled:
            return {"ok": False, "error": "autopsy not configured (RVMC_AUTOPSY_URL)"}
        try:
            with self._client() as c:
                r = c.post(f"/jobs/{pid}/confirm")
                r.raise_for_status()
                res = r.json()
        except httpx.HTTPError as e:
            return {"ok": False, "error": f"confirm failed: {e}"}
        drive = self.ctl.drive(pid)
        if drive.exists:
            m = drive.load()
            m.analysis.status = "queued"
            drive.save(m)
        self.ctl._audit(by, "analysis_confirm", pid)
        return {"ok": True, **res}

    def cancel(self, pid: str, *, by: str = "system") -> dict:
        """Cancel a running analysis (graceful partial) or DECLINE a preflight pause (end the run so
        the artwork's own files can be re-uploaded, not the bundled runtime)."""
        if not self.enabled:
            return {"ok": False, "error": "autopsy not configured (RVMC_AUTOPSY_URL)"}
        try:
            with self._client() as c:
                r = c.post(f"/jobs/{pid}/cancel")
                r.raise_for_status()
                res = r.json()
        except httpx.HTTPError as e:
            return {"ok": False, "error": f"cancel failed: {e}"}
        drive = self.ctl.drive(pid)
        if drive.exists:
            m = drive.load()
            m.analysis.status = str(res.get("status") or m.analysis.status)
            drive.save(m)
        self.ctl._audit(by, "analysis_cancel", pid)
        return {"ok": True, **res}

    # --- report -------------------------------------------------------------
    def report(self, pid: str) -> dict:
        """The deliverables, read straight off the drive."""
        drive = self.ctl.drive(pid)
        adir = drive.analysis_dir
        if not (adir / "manifest.json").exists():
            raise KeyError(f"no analysis report on the drive for {pid!r}")
        out = {
            "manifest": _load_json(adir / "manifest.json"),
            "runbook": _load_json(adir / "runbook.json"),
            "suggestions": _load_json(adir / "suggestions.json"),
            "kb_docs": sorted(p.name for p in (adir / "kb").glob("*.md")),
        }
        pick = self._base_pick(adir)
        if pick:
            out.update(self._catalog_fit(pick))
        return out

    def kb_doc(self, pid: str, name: str) -> str:
        """One rendered KB markdown doc (name-validated against the drive)."""
        if "/" in name or "\\" in name or ".." in name:
            raise KeyError(name)
        p = self.ctl.drive(pid).analysis_dir / "kb" / name
        if not p.is_file():
            raise KeyError(name)
        try:
            return p.read_text(encoding="utf-8")
        except PermissionError as e:
            raise KeyError(
                f"kb doc unreadable ({name}) — fix drive permissions (chown to the rvmc user)"
            ) from e

    #: The rendered reports a researcher downloads (written next to the record by autopsy).
    PDFS = ("report.pdf", "researcher-report.pdf")

    def pdf_path(self, pid: str, name: str) -> Path:
        """A report PDF on the drive (allow-listed name)."""
        p = self.ctl.drive(pid).analysis_dir / name
        if name not in self.PDFS or not p.is_file():
            raise KeyError(name)
        return p

    # --- helpers ----------------------------------------------------------------
    def _base_pick(self, adir: Path) -> str:
        sug = _load_json(adir / "suggestions.json")
        return str((sug.get("suggested_base_vm") or {}).get("pick") or "")

    def _catalog_fit(self, pick: str) -> dict:
        """``catalog_matches``: the base ids that run autopsy's pick (their ``os`` or
        ``os_aliases`` in catalog.yaml) — pre-fills 'start VM'. None found: ``catalog_note``
        says so, so an empty list never reads as "not computed"."""
        try:
            bases = self.ctl.catalog().bases
        except Exception as e:
            return {"catalog_matches": [], "catalog_note": f"base catalog unreadable: {e}"}
        matches = [b.id for b in bases if b.runs(pick)]
        out: dict = {"catalog_matches": matches}
        if not matches:
            out["catalog_note"] = f"no base in the catalog runs {pick!r}"
        return out


def _load_json(p: Path) -> dict:
    try:
        return state_json.load(p, {})
    except state_json.StateFileError as e:
        if not isinstance(e.__cause__, PermissionError):
            raise
        # a root-owned 0600 deliverable (pre-Jul-25 autopsy runs) must fail loud —
        # an empty {} here renders a "report ready" page with every card blank
        raise KeyError(
            f"analysis file unreadable ({p.name}) — fix drive permissions (chown to the rvmc user)"
        ) from e
