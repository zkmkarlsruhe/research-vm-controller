"""Per-user / per-project, revocable MCP access tokens (research/36 §4).

Lets an *external* coding agent (Claude Code / Cursor / an MCP SDK script the
conservator runs themselves) point at ``https://vmctl.example.org/mcp/<pid>/`` and
drive *their* project's VMs as *themselves*. The shared ``config.mcp_token`` and the
per-project HMAC token (``rvmc/mcp_token.py``) are the wrong handle to give a person:
they're project-wide, unrevocable and identify no user. A minted token fixes all three.

Design (mirrors ``OwuiKeys`` in ``rvmc/owui.py``):

* a minted token is an **opaque random handle** ``rvmctl_<pid>_<hex>`` — it carries no
  authority itself; the controller maps it back to ``(pid, username, scopes)``.
* only the **sha256 hash** is persisted (``state/mcp_access_tokens.json``); the plaintext
  is returned exactly ONCE at mint time and never stored.
* ``verify(token, pid)`` is a constant-time lookup bound to the mount's ``pid`` — a
  pid-A token is invalid on pid-B and on the global ``/mcp`` (which never passes a pid).
* identity is resolved by ``auth.user_from_mcp`` from the stored username, with groups
  re-derived LIVE from Authentik, so ``require_project`` / ``_guard`` run unchanged.

Scopes: ``["*"]`` (default) is full per-project surface; ``["read-only"]`` is rejected
by mutating tools (``_guard`` / ``start_vm`` / ``power_vm`` in ``rvmc/mcp_tools.py``).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from pathlib import Path

from . import state_json

logger = logging.getLogger(__name__)

_TS_FMT = "%Y-%m-%dT%H:%M:%S"


def _now() -> str:
    return time.strftime(_TS_FMT)


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def is_minted_token(token: str) -> bool:
    """Cheap shape check: minted tokens are ``rvmctl_<pid>_<hex>``. Lets callers skip
    the store entirely for the HMAC / shared-token paths."""
    return bool(token) and token.startswith("rvmctl_")


class McpAccessTokens:
    """File-backed store of minted MCP access tokens (one JSON file in state_dir).

    Rows store ``token_sha256`` only. ``mint`` returns the plaintext once; ``verify``
    does a constant-time, pid-bound lookup and bumps ``last_used``; ``list`` returns
    redacted rows; ``revoke`` deletes a row by id."""

    def __init__(self, config) -> None:
        self.cfg = config
        self._path = Path(config.state_dir) / "mcp_access_tokens.json"
        self._rows: list[dict] | None
        try:
            self._rows = self._load()
        except state_json.StateFileError as exc:
            logger.error("MCP access-token store disabled: %s", exc)
            self._rows = None

    # --- persistence -------------------------------------------------------
    def _load(self) -> list[dict]:
        data = state_json.load(self._path, [])
        rows = data.get("rows", data) if isinstance(data, dict) else data
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise state_json.StateFileError(f"Expected token rows in {self._path}")
        return rows

    def _available_rows(self) -> list[dict]:
        if self._rows is None:
            raise state_json.StateFileError(f"MCP access-token store unavailable: {self._path}")
        return self._rows

    def project_ids(self) -> set[str]:
        return {str(row["pid"]) for row in self._available_rows() if row.get("pid")}

    def _save(self) -> None:
        """Persist the row set. RAISES on failure — a swallowed write turned revoke() into a
        lie: the row vanished from memory, the caller was told the token was gone, and the
        on-disk copy kept authenticating until the next restart reloaded it."""
        state_json.save(self._path, {"rows": self._available_rows()})

    # --- mint / verify / list / revoke ------------------------------------
    def mint(
        self, pid: str, username: str, label: str = "", scopes: list[str] | None = None
    ) -> dict:
        """Create a token for ``username`` on ``pid``. Returns ``{id, token, ...}`` with
        the plaintext ``token`` shown ONCE — only its hash is persisted."""
        if not pid or not username:
            raise ValueError("pid and username are required")
        scopes = scopes or ["*"]
        plaintext = f"rvmctl_{pid}_{secrets.token_hex(20)}"
        tid = "tok_" + secrets.token_hex(6)
        row = {
            "id": tid,
            "hash": _sha256(plaintext),
            "pid": pid,
            "username": username,
            "label": label or "",
            "scopes": scopes,
            "created": _now(),
            "last_used": None,
        }
        rows = self._available_rows()
        rows.append(row)
        try:
            self._save()
        except Exception:
            rows.pop()  # never hand out a token we failed to persist
            raise
        return {**self._redact(row), "token": plaintext}

    def _find(self, token: str, pid: str) -> dict | None:
        """Constant-time, pid-bound lookup. Compares the presented hash against every
        row's stored hash for the requested pid (constant-time per row) and returns the
        matching row, or None."""
        if not is_minted_token(token) or not pid or self._rows is None:
            return None
        presented = _sha256(token)
        match: dict | None = None
        for row in self._rows:
            if row.get("pid") != pid:
                continue
            if hmac.compare_digest(presented, row.get("hash", "")):
                match = row
        return match

    def scopes_for(self, token: str, pid: str) -> list[str] | None:
        """Scopes of the minted token bound to ``pid``, or None if not a valid token."""
        row = self._find(token, pid)
        return list(row.get("scopes", ["*"])) if row else None

    def is_read_only(self, token: str, pid: str) -> bool:
        """True iff the token is minted and carries a read-only scope (no ``*``)."""
        scopes = self.scopes_for(token, pid)
        if scopes is None:
            return False
        return "read-only" in scopes and "*" not in scopes

    def verify(self, token: str, pid: str) -> dict | None:
        """Return the row (resolving identity) if ``token`` is a valid minted token for
        ``pid``; bumps ``last_used``. Bound to ``pid`` — a pid-A token fails on pid-B and
        on the global ``/mcp`` (which passes pid=None → falsy)."""
        row = self._find(token, pid)
        if row is None:
            return None
        row["last_used"] = _now()
        # last_used is bookkeeping, NOT authorisation: a failed write here must not turn into an
        # auth failure (a full disk would lock every token holder out). Log and carry on — unlike
        # mint/revoke, where the caller is told something durable happened.
        try:
            self._save()
        except Exception as e:
            logger.warning("mcp access-token store not written (last_used bump): %s", e)
        return row

    def resolve(self, token: str, pid: str) -> dict | None:
        """Like ``verify`` but does NOT bump ``last_used`` — for identity resolution in
        ``user_from_mcp`` (the gate's ``verify`` already recorded the use)."""
        return self._find(token, pid)

    @staticmethod
    def _redact(row: dict) -> dict:
        return {
            "id": row.get("id"),
            "pid": row.get("pid"),
            "username": row.get("username"),
            "label": row.get("label", ""),
            "scopes": row.get("scopes", ["*"]),
            "created": row.get("created"),
            "last_used": row.get("last_used"),
        }

    def list(self, pid: str, username: str | None = None) -> list[dict]:
        """Redacted rows for ``pid`` (never the hash/plaintext). If ``username`` is given,
        only that user's rows (members manage their own; admins pass None to see all)."""
        return [
            self._redact(r)
            for r in self._available_rows()
            if r.get("pid") == pid and (username is None or r.get("username") == username)
        ]

    def revoke(self, pid: str, tid: str) -> dict | None:
        """Delete the row ``tid`` (scoped to ``pid``). Returns the redacted row, or None
        if not found. Effect is immediate — the next ``verify`` fails."""
        rows = self._available_rows()
        for i, r in enumerate(rows):
            if r.get("id") == tid and r.get("pid") == pid:
                row = rows.pop(i)
                try:
                    self._save()
                except Exception:
                    rows.insert(i, row)  # keep memory and disk in agreement
                    raise
                return self._redact(row)
        return None

    def revoke_project(self, pid: str) -> int:
        """Delete every row bound to ``pid`` (project delete). Returns the count. A pid
        can be re-created, so a leftover row would silently authenticate on the new
        project; raises on a failed write like ``revoke``."""
        rows = self._available_rows()
        keep = [r for r in rows if r.get("pid") != pid]
        n = len(rows) - len(keep)
        if n:
            self._rows = keep
            try:
                self._save()
            except Exception:
                self._rows = rows
                raise
        return n
