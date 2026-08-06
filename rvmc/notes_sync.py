"""Real-time collaborative editing for per-project Notes (Yjs CRDT over WebSocket).

The per-project Notes used to be a plain ``PUT /api/v1/projects/{pid}/notes`` that
overwrote the whole field — last-write-wins, so two people editing at once clobbered
each other. This module replaces that with a **Yjs CRDT** synchronised over a
WebSocket, so concurrent edits merge without loss and every viewer sees changes in
near-real-time.

Design (deliberately reuses the controller's existing WS infra/pattern — the noVNC
screen + VM audio already run on FastAPI WebSockets; no external/SaaS service is added):

* One shared :class:`pycrdt.Doc` per project, holding a ``Text`` named ``notes``.
* The document is the authority. Every connected client is just a peer; the server
  relays + persists. Because it is a CRDT, merge is automatic and order-independent —
  that is what makes concurrent editing safe (no last-write-wins).
* We speak the standard **y-protocols** sync wire format (the same one ``y-websocket``
  uses) so the browser can use the unmodified ``yjs`` + ``y-protocols`` libraries:
  message type 0 = sync (sub 0 SyncStep1 / 1 SyncStep2 / 2 Update), 1 = awareness
  (relayed verbatim between peers for presence — the server does not interpret it).
* Persistence: the full Yjs update is written to the artwork drive
  (``work/notes/notes.ybin``, research/68) on a
  short debounce after each change, and the resolved plaintext is mirrored back into
  the registry's ``project.notes`` field (so the REST API, search, and any non-live
  reader keep working, and an existing ``registry.json`` ``notes`` value seeds a doc
  that has no ``.ybin`` yet).

Auth/scoping is enforced by the WS endpoint in ``api.py`` (a member of ``proj-<pid>``);
this module is transport-agnostic and never trusts the socket on its own.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from pycrdt import Doc, Text

if TYPE_CHECKING:  # avoid import cycle / hard dep at module import
    from fastapi import WebSocket

logger = logging.getLogger("rvmc.notes_sync")

# --- y-protocols message constants (must match the JS y-protocols package) ----
MSG_SYNC = 0
MSG_AWARENESS = 1

SYNC_STEP1 = 0  # payload: peer's state vector  (-> reply with our diff as STEP2)
SYNC_STEP2 = 1  # payload: an update computed against a state vector
SYNC_UPDATE = 2  # payload: an incremental update to apply + fan out

_ROOT = "notes"  # the shared Y.Text key; the client must use the same name


# --- lib0 variable-length integer + buffer codec (matches lib0/encoding) ------
def _write_var_uint(buf: bytearray, num: int) -> None:
    while True:
        if num < 0x80:
            buf.append(num)
            return
        buf.append(0x80 | (num & 0x7F))
        num >>= 7


def _read_var_uint(data: bytes, pos: int) -> tuple[int, int]:
    num = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        num |= (byte & 0x7F) << shift
        if byte < 0x80:
            return num, pos
        shift += 7


def _write_var_bytes(buf: bytearray, payload: bytes) -> None:
    _write_var_uint(buf, len(payload))
    buf.extend(payload)


def _read_var_bytes(data: bytes, pos: int) -> tuple[bytes, int]:
    length, pos = _read_var_uint(data, pos)
    return data[pos : pos + length], pos + length


def _msg_sync_step1(state_vector: bytes) -> bytes:
    buf = bytearray()
    _write_var_uint(buf, MSG_SYNC)
    _write_var_uint(buf, SYNC_STEP1)
    _write_var_bytes(buf, state_vector)
    return bytes(buf)


def _msg_sync_step2(update: bytes) -> bytes:
    buf = bytearray()
    _write_var_uint(buf, MSG_SYNC)
    _write_var_uint(buf, SYNC_STEP2)
    _write_var_bytes(buf, update)
    return bytes(buf)


def _msg_sync_update(update: bytes) -> bytes:
    buf = bytearray()
    _write_var_uint(buf, MSG_SYNC)
    _write_var_uint(buf, SYNC_UPDATE)
    _write_var_bytes(buf, update)
    return bytes(buf)


# --- per-project room ---------------------------------------------------------
class _NotesRoom:
    """One shared Yjs document + the set of connected client send-callbacks for a
    single project. Lives as long as anyone is connected (then it is dropped from the
    hub; the on-disk ``.ybin`` keeps the state)."""

    def __init__(self, pid: str, hub: NotesHub) -> None:
        self.pid = pid
        self._hub = hub
        self.doc: Doc = Doc()
        self.text = self.doc.get(_ROOT, type=Text)
        self.clients: set[WebSocket] = set()
        self._save_task: asyncio.Task | None = None
        self._loop = asyncio.get_event_loop()
        self._seed_from_disk()
        # Persist + mirror to the registry whenever the doc changes (any peer's edit).
        self.doc.observe(self._on_change)

    # -- seeding / persistence ------------------------------------------------
    def _seed_from_disk(self) -> None:
        path = self._hub.doc_path(self.pid)
        if path.exists():
            try:
                self.doc.apply_update(path.read_bytes())
                return
            except Exception as e:  # corrupt/old blob — fall back to registry text
                logger.warning("notes: could not load %s (%s); seeding from registry", path, e)
        # No (usable) CRDT blob yet: seed the Y.Text from the registry's plain notes
        # so existing notes are not lost on first live edit.
        seed = self._hub.registry_notes(self.pid)
        if seed:
            with self.doc.transaction():
                self.text += seed

    def _on_change(self, _event) -> None:
        # observe() fires inside the transaction; debounce the disk write + registry
        # mirror so a burst of keystrokes is one flush, not hundreds.
        # set_text_via_room() can trigger this from a sync REST handler running off the
        # loop thread (threadpool), where create_task is not thread-safe — schedule the
        # (re)arm on the loop's own thread, matching the broadcast at set_text_via_room().
        def _arm() -> None:
            if self._save_task is None or self._save_task.done():
                self._save_task = self._loop.create_task(self._debounced_save())

        self._loop.call_soon_threadsafe(_arm)

    async def _debounced_save(self) -> None:
        await asyncio.sleep(1.0)
        try:
            self._hub.persist(self.pid, self.doc.get_update(), str(self.text))
        except Exception as e:
            logger.warning("notes: persist failed for %s: %s", self.pid, e)

    def flush(self) -> None:
        """Force an immediate persist (used on the last client leaving)."""
        try:
            self._hub.persist(self.pid, self.doc.get_update(), str(self.text))
        except Exception as e:
            logger.warning("notes: final persist failed for %s: %s", self.pid, e)

    # -- client lifecycle -----------------------------------------------------
    def add(self, ws: WebSocket) -> None:
        self.clients.add(ws)

    def remove(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, message: bytes, *, exclude: WebSocket | None = None) -> None:
        dead = []
        for c in list(self.clients):
            if c is exclude:
                continue
            try:
                await c.send_bytes(message)
            except Exception:
                dead.append(c)
        for c in dead:
            self.clients.discard(c)

    # -- protocol -------------------------------------------------------------
    def initial_sync(self) -> bytes:
        """SyncStep1 we send to a freshly-connected client (our state vector), so it
        replies with whatever WE are missing."""
        return _msg_sync_step1(self.doc.get_state())

    async def handle(self, ws: WebSocket, data: bytes) -> None:
        """Process one inbound y-protocol message from ``ws`` and fan out as needed."""
        pos = 0
        msg_type, pos = _read_var_uint(data, pos)

        if msg_type == MSG_SYNC:
            sub, pos = _read_var_uint(data, pos)
            payload, pos = _read_var_bytes(data, pos)
            if sub == SYNC_STEP1:
                # peer sent its state vector — reply with the diff it lacks.
                diff = self.doc.get_update(payload)
                await ws.send_bytes(_msg_sync_step2(diff))
            elif sub in (SYNC_STEP2, SYNC_UPDATE):
                # peer sent an update — merge it, then relay to every OTHER peer.
                if payload:
                    self.doc.apply_update(payload)
                    await self.broadcast(_msg_sync_update(payload), exclude=ws)
        elif msg_type == MSG_AWARENESS:
            # presence (cursors / who's-online). The server doesn't model it; just
            # relay verbatim so peers see each other. Nice-to-have, never required.
            await self.broadcast(data, exclude=ws)
        # unknown message types are ignored (forward-compatible).


class NotesHub:
    """Process-wide registry of live notes rooms, backed by the project's artwork
    drive (``work/notes/notes.ybin``, research/68).

    Bridges to the controller via tiny callbacks so this module has no hard
    dependency on the controller/registry internals (and is trivially unit-testable):

    * ``dir_for(pid) -> Path``     the project's notes dir (the drive's work/notes/).
    * ``read_notes(pid) -> str``   seed text from the registry when no CRDT blob exists.
    * ``write_notes(pid, text)``   mirror the resolved plaintext back into the registry.
    """

    def __init__(self, dir_for, read_notes, write_notes) -> None:
        self._dir_for = dir_for
        self._read_notes = read_notes
        self._write_notes = write_notes
        self._rooms: dict[str, _NotesRoom] = {}
        self._lock = asyncio.Lock()

    def doc_path(self, pid: str) -> Path:
        # pid is validated/scoped by the caller (a real project id)
        d = Path(self._dir_for(pid))
        d.mkdir(parents=True, exist_ok=True)
        return d / "notes.ybin"

    def registry_notes(self, pid: str) -> str:
        try:
            return self._read_notes(pid) or ""
        except Exception:
            return ""

    def persist(self, pid: str, update: bytes, text: str) -> None:
        tmp = self.doc_path(pid).with_suffix(".ybin.tmp")
        tmp.write_bytes(update)
        tmp.replace(self.doc_path(pid))
        try:
            self._write_notes(pid, text)
        except Exception as e:
            logger.warning("notes: registry mirror failed for %s: %s", pid, e)

    async def room(self, pid: str) -> _NotesRoom:
        async with self._lock:
            room = self._rooms.get(pid)
            if room is None:
                room = _NotesRoom(pid, self)
                self._rooms[pid] = room
            return room

    async def drop_if_empty(self, pid: str) -> None:
        async with self._lock:
            room = self._rooms.get(pid)
            if room is not None and not room.clients:
                room.flush()
                self._rooms.pop(pid, None)

    def set_text_via_room(self, pid: str, text: str) -> bool:
        """If a live CRDT room exists for ``pid``, replace its text *through the doc* (so
        the change is a real CRDT edit that fans out to every connected editor and is
        persisted) and return True. Returns False when no room is live — the caller then
        writes the registry directly (the doc will seed from it next time it opens).

        Used by the legacy ``PUT .../notes`` so a non-collaborative save is not silently
        clobbered by the CRDT mirror, and live editors see it immediately."""
        room = self._rooms.get(pid)
        if room is None:
            return False
        cur = str(room.text)
        if cur == text:
            return True
        prev_len = len(cur)
        # Capture the update produced by this edit and apply it inside the doc; observe()
        # debounce-persists it, and we fan it out to connected editors so they converge.
        with room.doc.transaction():
            if prev_len:
                del room.text[0:prev_len]
            if text:
                room.text += text
        # Re-sync everyone by sending our state vector (clients reply with SyncStep2 and
        # converge). Scheduled on the room's event loop — this method may be called from a
        # sync REST handler running off the loop thread.
        msg = _msg_sync_step1(room.doc.get_state())
        room._loop.call_soon_threadsafe(lambda: room._loop.create_task(room.broadcast(msg)))
        return True

    def current_text(self, pid: str) -> str | None:
        """Best-effort live plaintext for a project (for the REST GET), reading the
        in-memory room if one exists, else the persisted blob, else None."""
        room = self._rooms.get(pid)
        if room is not None:
            return str(room.text)
        path = self.doc_path(pid)
        if path.exists():
            try:
                d: Doc = Doc()
                d.apply_update(path.read_bytes())
                return str(d.get(_ROOT, type=Text))
            except Exception:
                return None
        return None
