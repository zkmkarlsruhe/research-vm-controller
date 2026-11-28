"""Bug-report store — "Report a problem" (research/35 v1).

A researcher hits a problem in the SPA (a chat 400, an "(OWUI error …)" reply, a VM
that won't load) and clicks **Report a problem**. The SPA packages what it knows —
context, the *trail* of how they got there (a breadcrumb ring-buffer of route
changes + key actions + API calls and their responses/errors), the current chat
transcript, client errors — and POSTs it. The controller then enriches the bundle
**server-side** with a backend snapshot (the rvmc journal filtered to this
user/project/instance, the instance state, relevant container logs) and a VM
screenshot, so marc (admin) can reconstruct what the researcher did without being
there.

Storage is dead simple and append-only: one directory per report under
``<state_dir>/bugs/<id>/`` holding ``report.json`` (the whole bundle) and
``screenshot.png`` when a screenshot was captured. Listing reads the lightweight
index ``<state_dir>/bugs/index.json``; the full bundle is read on demand. No DB,
no migration — the same JSON-on-disk shape the rest of the controller uses.

This module owns *only* persistence + shaping; the backend enrichment (logs +
screenshot) lives in the controller (it owns libvirt + the log readers), keeping
this store free of controller deps so it stays trivially testable.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import state_json


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


class BugReportStore:
    """JSON-on-disk bug reports under ``<root>``.

    Layout::

        <root>/index.json          # [{id, created_at, by, role, project, instance, route, title}]
        <root>/<id>/report.json    # the full bundle (context + trail + chat + logs + ...)
        <root>/<id>/screenshot.png # optional VM screenshot captured on submit
    """

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._index_path = self.root / "index.json"
        self._index_lock = threading.Lock()

    # --- index -----------------------------------------------------------
    def _load_index(self) -> list[dict]:
        return state_json.load(self._index_path, [])

    def _save_index(self, rows: list[dict]) -> None:
        state_json.save(self._index_path, rows)

    def _summary(self, report: dict) -> dict:
        """The lightweight index row for a report (what the admin list shows)."""
        ctx = report.get("context", {})
        return {
            "id": report["id"],
            "created_at": report.get("created_at"),
            "by": ctx.get("user"),
            "role": ctx.get("role"),
            "project": ctx.get("project"),
            "instance": ctx.get("instance"),
            "route": ctx.get("route"),
            "title": report.get("title") or "",
            "has_screenshot": bool(report.get("screenshot")),
            "trail_len": len(report.get("trail") or []),
            "chat_len": len(report.get("chat") or []),
        }

    # --- write -----------------------------------------------------------
    def create(
        self,
        *,
        context: dict,
        trail: list[dict],
        chat: list[dict],
        client_errors: list[Any],
        title: str = "",
        note: str = "",
    ) -> dict:
        """Persist a new report from the SPA-supplied parts. Returns the stored
        bundle (without server-side backend enrichment yet — the controller adds
        that via :meth:`attach_backend`). ``context`` already carries
        user/role/project/instance/route/version/timestamp filled by the API."""
        rid = uuid.uuid4().hex[:12]
        report = {
            "id": rid,
            "created_at": _now_iso(),
            "title": (title or "").strip()[:200],
            "note": (note or "").strip(),
            "context": context,
            "trail": trail or [],
            "chat": chat or [],
            "client_errors": client_errors or [],
            "backend": None,  # filled by attach_backend (logs + state)
            "screenshot": None,  # filename once attach_screenshot stores it
        }
        with self._index_lock:
            rows = self._load_index()
            d = self.root / rid
            d.mkdir(parents=True, exist_ok=True)
            self._write(report)
            rows.insert(0, self._summary(report))  # newest first
            self._save_index(rows)
        return report

    def _write(self, report: dict) -> None:
        (self.root / report["id"] / "report.json").write_text(json.dumps(report, indent=2))

    def attach_backend(self, rid: str, backend: dict) -> dict:
        report = self.get(rid)
        report["backend"] = backend
        self._write(report)
        return report

    def attach_screenshot(self, rid: str, data: bytes) -> str:
        """Store the VM screenshot PNG and record its filename on the report."""
        with self._index_lock:
            rows = self._load_index()
            d = self.root / rid
            d.mkdir(parents=True, exist_ok=True)
            (d / "screenshot.png").write_bytes(data)
            report = self.get(rid)
            report["screenshot"] = "screenshot.png"
            self._write(report)
            # reflect has_screenshot in the index row
            for r in rows:
                if r.get("id") == rid:
                    r["has_screenshot"] = True
            self._save_index(rows)
        return "screenshot.png"

    # --- read ------------------------------------------------------------
    def list(self) -> list[dict]:
        """Lightweight index rows, newest first (the admin list view)."""
        return self._load_index()

    def get(self, rid: str) -> dict:
        p = self.root / rid / "report.json"
        if not p.exists():
            raise KeyError(f"bug report {rid!r} not found")
        return json.loads(p.read_text())

    def screenshot_path(self, rid: str) -> Path | None:
        p = self.root / rid / "screenshot.png"
        return p if p.exists() else None
