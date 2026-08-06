"""Per-project file uploads — storage + index.

Files land in the project's artwork drive under ``work/uploads/`` (research/68),
stored under a generated id (so two uploads of the same filename never collide)
while the original name is preserved in a per-project ``uploads.json`` index
alongside sha256, size, uploader and timestamp. The store is layout-agnostic: it
gets a ``pid -> dir`` resolver, the drive layout stays defined in vmctl-core.
The controller owns audit-logging (reuses its ``_audit``) and the
push-into-a-running-guest step; this module is pure storage + metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(name: str) -> str:
    """A safe display name: strip any path components, collapse unsafe chars.

    The result is metadata only (the on-disk file is keyed by a generated id), but
    we keep it clean so it is safe to echo back / use as a default dest filename."""
    name = (name or "").replace("\\", "/").split("/")[-1].strip()
    name = _SAFE.sub("_", name).strip("._") or "file"
    return name[:200]


@dataclass
class Upload:
    id: str
    name: str  # sanitized original filename (display)
    size: int
    sha256: str
    uploaded_at: str
    by: str  # uploader username


class UploadStore:
    def __init__(self, dir_for: Callable[[str], Path]) -> None:
        # dir_for(pid) -> the project's uploads dir (the drive's work/uploads/)
        self._dir_for = dir_for
        # Per-project mutex around the uploads.json read-modify-write: sync FastAPI
        # endpoints run in a threadpool, so two concurrent add/delete on the same
        # project could otherwise drop a record → an orphan (unindexed) blob.
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def _lock(self, pid: str) -> threading.Lock:
        with self._locks_guard:
            lk = self._locks.get(pid)
            if lk is None:
                lk = threading.Lock()
                self._locks[pid] = lk
            return lk

    # --- per-project paths ------------------------------------------------
    def _dir(self, pid: str) -> Path:
        d = Path(self._dir_for(pid))
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _index_path(self, pid: str) -> Path:
        return self._dir(pid) / "uploads.json"

    def blob_path(self, pid: str, uid: str) -> Path:
        return self._dir(pid) / uid

    # --- index ------------------------------------------------------------
    def _load(self, pid: str) -> list[dict]:
        p = self._index_path(pid)
        if not p.exists():
            return []
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            return []

    def _save(self, pid: str, items: list[dict]) -> None:
        self._index_path(pid).write_text(json.dumps(items, indent=2))

    def list(self, pid: str) -> list[dict]:
        return self._load(pid)

    def get(self, pid: str, uid: str) -> dict:
        for it in self._load(pid):
            if it["id"] == uid:
                return it
        raise KeyError(f"upload {uid!r} not found in project {pid!r}")

    # --- mutations --------------------------------------------------------
    def add(self, pid: str, filename: str, data: bytes, by: str) -> dict:
        uid = uuid.uuid4().hex[:12]
        rec = Upload(
            id=uid,
            name=sanitize_filename(filename),
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            uploaded_at=datetime.now().isoformat(timespec="seconds"),
            by=by,
        )
        self.blob_path(pid, uid).write_bytes(data)
        with self._lock(pid):
            items = self._load(pid)
            items.append(asdict(rec))
            self._save(pid, items)
        return asdict(rec)

    def add_stream(
        self,
        pid: str,
        filename: str,
        fileobj,
        by: str,
        *,
        max_bytes: int | None = None,
        chunk: int = 1 << 20,
    ) -> dict:
        """Stream a file-like ``fileobj`` (e.g. an UploadFile's spooled temp file) to
        the blob in chunks — hashing + sizing as it flows, never buffering the whole
        payload. Enforces ``max_bytes`` mid-stream (deleting the partial blob and
        raising ValueError if exceeded). The counterpart to :meth:`add` for large files."""
        uid = uuid.uuid4().hex[:12]
        blob = self.blob_path(pid, uid)
        h = hashlib.sha256()
        size = 0
        try:
            with blob.open("wb") as out:
                while True:
                    data = fileobj.read(chunk)
                    if not data:
                        break
                    if isinstance(data, str):  # text-mode file-like -> bytes
                        data = data.encode("utf-8")
                    size += len(data)
                    if max_bytes is not None and size > max_bytes:
                        raise ValueError(f"upload exceeds the max size ({max_bytes} bytes)")
                    h.update(data)
                    out.write(data)
        except Exception:
            # size-cap ValueError OR any OSError mid read/write/open: never leave a
            # partial blob orphaned on disk (it was never indexed).
            blob.unlink(missing_ok=True)
            raise
        rec = Upload(
            id=uid,
            name=sanitize_filename(filename),
            size=size,
            sha256=h.hexdigest(),
            uploaded_at=datetime.now().isoformat(timespec="seconds"),
            by=by,
        )
        try:
            with self._lock(pid):
                items = self._load(pid)
                items.append(asdict(rec))
                self._save(pid, items)
        except Exception:
            blob.unlink(missing_ok=True)  # index write failed → don't strand the blob
            raise
        return asdict(rec)

    def read(self, pid: str, uid: str) -> bytes:
        self.get(pid, uid)  # KeyError -> 404 if missing
        return self.blob_path(pid, uid).read_bytes()

    def delete(self, pid: str, uid: str) -> dict:
        with self._lock(pid):
            items = self._load(pid)
            rec = next((it for it in items if it["id"] == uid), None)
            if rec is None:
                raise KeyError(f"upload {uid!r} not found in project {pid!r}")
            self.blob_path(pid, uid).unlink(missing_ok=True)
            self._save(pid, [it for it in items if it["id"] != uid])
        return rec
