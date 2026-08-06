"""Host <-> guest data-link — a per-project shared folder surfaced to the guest.

The "CD hack": expose a per-project host folder (the artwork drive's
``work/datalink/``, research/68) to the guest as a **CD-ROM**. We build an ISO9660 (Joliet + Rock Ridge) image from the
folder on demand and insert it into the guest's IDE CD-ROM. This is the one
file-share *every* legacy guest reads with no extra drivers — Windows XP/9x, Mac
OS 9, old Linux — so it is the universal, read-only host->guest channel.

Direction matrix (host->guest RO is what this module guarantees everywhere):

  * **CD hack (this module)** — UNIVERSAL, read-only host->guest. Works on XP/9x/
    legacy with zero guest setup. ISO rebuilt on demand when the folder changes.
  * **virtiofs** — modern Linux guests only (needs virtiofsd + a virtio-fs aware
    kernel); read-write, no rebuild. Not XP/9x/OS9.
  * **SMB/CIFS share** — any networked guest that can mount a share; read-write,
    needs guest networking + credentials.

guest->host / read-write for legacy guests is handled file-by-file through the
in-guest agentbox (``guest_read_file`` / ``write_file``); :meth:`DataLinkStore.pull`
stores a guest-read blob back into the data-link folder so it shows up host-side.

This module is pure storage + ISO mechanics + metadata; the controller owns audit
logging, the libvirt ``insert_cd``/``eject_cd`` calls and the agent round-trip.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from vmctl_core.media import build_iso

from .uploads import sanitize_filename

# An ISO9660 volume label is at most 32 chars; we prefix per project so the guest
# sees a recognisable disc name.
_LABEL_PREFIX = "DATALINK"


def safe_name(name: str) -> str:
    """A safe in-folder filename — delegates to the shared sanitizer
    (was a byte-identical dup of uploads.sanitize_filename; research/49 A2)."""
    return sanitize_filename(name)


@dataclass
class DataLinkEntry:
    name: str
    size: int
    sha256: str
    modified_at: str
    source: str  # "host" (dropped in / uploaded) | "guest" (pulled out of the VM)


class DataLinkStore:
    """Per-project data-link folders + on-demand ISO build.

    Layout (inside the project's artwork drive, ``work/datalink/`` — research/68)::

        <dir>/files/        # the shared folder (what becomes the ISO)
        <dir>/datalink.iso  # last built image (inserted as the guest CD)
        <dir>/meta.json     # {"iso_sha256": <hash of folder>, "built_at": ...}

    The store is layout-agnostic: it gets a ``pid -> dir`` resolver, the drive
    layout stays defined in vmctl-core. The folder hash is content-addressed
    (names + bytes), so :meth:`build` is a no-op when nothing changed and the
    inserted CD stays valid.
    """

    def __init__(self, dir_for) -> None:
        # dir_for(pid) -> the project's data-link dir (the drive's work/datalink/)
        self._dir_for = dir_for
        # Per-project mutex around the meta.json read-modify-write: sync FastAPI
        # endpoints run in a threadpool, so concurrent add/delete could otherwise
        # drop a `sources` entry / expose a half-written meta.json.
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
    def _proj(self, pid: str) -> Path:
        d = Path(self._dir_for(pid))
        d.mkdir(parents=True, exist_ok=True)
        return d

    def files_dir(self, pid: str) -> Path:
        d = self._proj(pid) / "files"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def iso_path(self, pid: str) -> Path:
        return self._proj(pid) / "datalink.iso"

    def _meta_path(self, pid: str) -> Path:
        return self._proj(pid) / "meta.json"

    def _file_path(self, pid: str, name: str) -> Path:
        return self.files_dir(pid) / safe_name(name)

    # --- meta -------------------------------------------------------------
    def _load_meta(self, pid: str) -> dict:
        p = self._meta_path(pid)
        if not p.exists():
            return {}
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            return {}

    def _save_meta(self, pid: str, meta: dict) -> None:
        self._meta_path(pid).write_text(json.dumps(meta, indent=2))

    # --- content hash -----------------------------------------------------
    def folder_hash(self, pid: str, extra: dict | None = None) -> str:
        """Stable hash over the folder's filenames + bytes (sorted by name), plus —
        when ``extra`` graft trees are given — their relpath/size/mtime (cheap: the
        artwork bundle can be GBs; a byte-hash on every staleness check would hurt)."""
        h = hashlib.sha256()
        files = sorted(p for p in self.files_dir(pid).iterdir() if p.is_file())
        for p in files:
            h.update(p.name.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
        for name, root in sorted((extra or {}).items()):
            root = Path(root)
            for p in sorted(root.rglob("*")) if root.is_dir() else []:
                if p.is_file():
                    st = p.stat()
                    h.update(
                        f"{name}/{p.relative_to(root)}|{st.st_size}|{int(st.st_mtime)}".encode()
                    )
                    h.update(b"\0")
        return h.hexdigest()

    # --- listing ----------------------------------------------------------
    def list(self, pid: str) -> list[dict]:
        meta = self._load_meta(pid)
        sources = meta.get("sources", {})
        out: list[dict] = []
        for p in sorted(self.files_dir(pid).iterdir()):
            if not p.is_file():
                continue
            st = p.stat()
            out.append(
                asdict(
                    DataLinkEntry(
                        name=p.name,
                        size=st.st_size,
                        sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                        modified_at=datetime.fromtimestamp(st.st_mtime).isoformat(
                            timespec="seconds"
                        ),
                        source=sources.get(p.name, "host"),
                    )
                )
            )
        return out

    def status(self, pid: str, extra: dict | None = None) -> dict:
        """Folder state vs. the last-built ISO: how many files, whether the ISO is
        stale (folder or graft trees changed since the last build), when it was built."""
        meta = self._load_meta(pid)
        cur = self.folder_hash(pid, extra)
        iso = self.iso_path(pid)
        files = self.list(pid)
        return {
            "files": len(files),
            "bytes": sum(f["size"] for f in files),
            "iso_built": iso.exists(),
            "iso_built_at": meta.get("built_at"),
            "stale": (not iso.exists()) or meta.get("iso_sha256") != cur,
        }

    # --- mutations --------------------------------------------------------
    def add(self, pid: str, filename: str, data: bytes, source: str = "host") -> dict:
        name = safe_name(filename)
        self._file_path(pid, name).write_bytes(data)
        with self._lock(pid):
            meta = self._load_meta(pid)
            meta.setdefault("sources", {})[name] = source
            self._save_meta(pid, meta)
        st = self._file_path(pid, name).stat()
        return asdict(
            DataLinkEntry(
                name=name,
                size=st.st_size,
                sha256=hashlib.sha256(data).hexdigest(),
                modified_at=datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                source=source,
            )
        )

    def add_stream(
        self,
        pid: str,
        filename: str,
        fileobj,
        source: str = "host",
        *,
        max_bytes: int | None = None,
        chunk: int = 1 << 20,
    ) -> dict:
        """Stream a file-like ``fileobj`` to the data-link folder in chunks — hashing +
        sizing as it flows, never buffering the whole payload. Enforces ``max_bytes``
        mid-stream (deleting the partial file and raising ValueError if exceeded). The
        streaming counterpart to :meth:`add` for large host uploads."""
        name = safe_name(filename)
        dest = self._file_path(pid, name)
        h = hashlib.sha256()
        size = 0
        try:
            with dest.open("wb") as out:
                while True:
                    data = fileobj.read(chunk)
                    if not data:
                        break
                    if isinstance(data, str):  # text-mode file-like -> bytes
                        data = data.encode("utf-8")
                    size += len(data)
                    if max_bytes is not None and size > max_bytes:
                        raise ValueError(f"file exceeds the max size ({max_bytes} bytes)")
                    h.update(data)
                    out.write(data)
        except Exception:
            dest.unlink(missing_ok=True)  # never leave a partial blob (cap or I/O error)
            raise
        with self._lock(pid):
            meta = self._load_meta(pid)
            meta.setdefault("sources", {})[name] = source
            self._save_meta(pid, meta)
        st = dest.stat()
        return asdict(
            DataLinkEntry(
                name=name,
                size=st.st_size,
                sha256=h.hexdigest(),
                modified_at=datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                source=source,
            )
        )

    def read(self, pid: str, name: str) -> bytes:
        p = self._file_path(pid, name)
        if not p.is_file():
            raise KeyError(f"data-link file {name!r} not found in project {pid!r}")
        return p.read_bytes()

    def delete(self, pid: str, name: str) -> dict:
        name = safe_name(name)
        p = self._file_path(pid, name)
        if not p.is_file():
            raise KeyError(f"data-link file {name!r} not found in project {pid!r}")
        p.unlink()
        with self._lock(pid):
            meta = self._load_meta(pid)
            meta.get("sources", {}).pop(name, None)
            self._save_meta(pid, meta)
        return {"name": name}

    # --- ISO build --------------------------------------------------------
    def build(self, pid: str, force: bool = False, extra: dict | None = None) -> dict:
        """(Re)build the data-link folder into an ISO. ``extra`` graft trees (the
        drive's ``artwork/`` + ``helpers/``, research/68) land as subdirs on the
        disc — the artwork and its runtimes reach the guest with zero manual steps.
        No-op when nothing changed since the last build (unless ``force``)."""
        extra = {
            name: p
            for name, p in (extra or {}).items()
            if Path(p).is_dir() and any(Path(p).iterdir())
        }
        cur = self.folder_hash(pid, extra)
        meta = self._load_meta(pid)
        iso = self.iso_path(pid)
        if not force and iso.exists() and meta.get("iso_sha256") == cur:
            return {"iso": str(iso), "rebuilt": False, "files": len(self.list(pid))}
        # ISO9660 volume id allows only A-Z 0-9 '_'; safe_name keeps '.'/'-', so
        # collapse the rest here to keep strict mkisofs builds + the guest-visible
        # disc name consistent.
        raw = f"{_LABEL_PREFIX}_{safe_name(pid)}".upper()
        label = re.sub(r"[^A-Z0-9_]", "_", raw)[:32]
        build_iso(self.files_dir(pid), iso, label, extra=extra)
        meta["iso_sha256"] = cur
        meta["built_at"] = datetime.now().isoformat(timespec="seconds")
        self._save_meta(pid, meta)
        return {"iso": str(iso), "rebuilt": True, "files": len(self.list(pid))}
