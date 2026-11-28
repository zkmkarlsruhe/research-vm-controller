"""Register per-project MCP endpoints as OWUI tool-servers (research/21 §4).

OWUI's chat agent reaches the controller's `/mcp/<pid>` (Streamable-HTTP, native MCP)
to drive that project's VMs. We register the connection by mutating OWUI's config row
(`tool_server.connections` in the container's sqlite `webui.db`) — marc's proven pattern
(KB ask-marc MCP wiring) — then restart OWUI so it reloads (this stack runs OWUI on
sqlite, no Redis cache to bust).

Scoping: the connection gets a read grant for the OWUI group `proj-<pid>` in
`config.access_grants` (the OWUI >= 0.12 format; `has_connection_access` reads only that,
and a connection without grants is admin-only). The registrar creates the group when it is
missing: this OWUI runs with `ENABLE_OAUTH_GROUP_CREATION` off, so OIDC login only syncs
membership of groups that already exist (the Authentik `groups` claim carries
`proj-<pid>`, provision.py adds members there). Admins still see every connection
(BYPASS_ADMIN_ACCESS_CONTROL). Channel auth is the `X-RVMC-MCP-Token` (sent as `Authorization: Bearer`; the
controller's _McpGate accepts it); per-user RBAC is enforced controller-side regardless.
"""

from __future__ import annotations

import logging
import shlex
import subprocess
import threading
from pathlib import Path

from . import state_json

# Runs INSIDE the OWUI container. %(...)s filled by register_project / unregister_project.
#
# Schema-aware: OWUI ≥ v0.6 migrated `config` from a single JSON row (id, data, version)
# to one row per dotted key (key, value). We detect which is live and mutate
# `tool_server.connections` accordingly — writing the old schema on a migrated OWUI
# silently no-ops (SELECT data → "no such column"), which is how registration broke
# after an OWUI upgrade. Both branches are kept so the registrar works pre- and post-
# migration.
_INSERT = r"""
import sqlite3, json, time, uuid
c = sqlite3.connect("/app/backend/data/webui.db")
gids = []
created = False
try:
    for (gid,) in c.execute('SELECT id FROM "group" WHERE name=?', (%(group)r,)):
        gids.append(gid)
    if not gids and %(enable)s:
        # OIDC group-sync only fills groups that exist (group creation is off), so create
        # proj-<pid> here; members land in it on their next login.
        gcols = [r[1] for r in c.execute('PRAGMA table_info("group")')]
        now = int(time.time())
        owner = ""
        try:
            r = c.execute("SELECT id FROM user WHERE role='admin' ORDER BY created_at LIMIT 1").fetchone()
            owner = r[0] if r else ""
        except Exception:
            pass
        row = {"id": str(uuid.uuid4()), "user_id": owner, "name": %(group)r,
               "description": "vmctl project " + %(group)r + " (rvmc OIDC group)",
               "data": json.dumps({"config": {}}), "created_at": now, "updated_at": now}
        row = {k: v for k, v in row.items() if k in gcols}
        c.execute('INSERT INTO "group" (%%s) VALUES (%%s)' %% (", ".join(row), ", ".join("?" * len(row))),
                  list(row.values()))
        gids.append(row["id"])
        created = True
except Exception:
    pass
tid = %(tid)r

def _conn():
    # `path` is required by OWUI >= 0.11 (ToolServerConnection.path: str); unused for type mcp.
    # Without it GET /api/v1/configs/tool_servers 500s and logs every stored key in plaintext.
    conn = {"type": "mcp", "url": %(url)r, "path": "", "key": %(token)r, "auth_type": "bearer",
            "info": {"id": tid, "name": %(name)r,
                     "description": "Drive this project's research VMs: screen, power, snapshots, in-guest agent."},
            "config": {"enable": True}}
    if gids:
        # OWUI >= 0.12 reads only config.access_grants; no grants = admin-only.
        conn["config"]["access_grants"] = [
            {"principal_type": "group", "principal_id": g, "permission": "read"} for g in gids
        ]
    return conn

cols = [r[1] for r in c.execute("PRAGMA table_info(config)")]
if "key" in cols and "value" in cols:
    # New key/value schema: connections live in the row key='tool_server.connections'.
    row = c.execute("SELECT value FROM config WHERE key='tool_server.connections'").fetchone()
    try:
        conns = json.loads(row[0]) if row and row[0] else []
    except Exception:
        conns = []
    if not isinstance(conns, list):
        conns = []
    conns = [t for t in conns if t.get("info", {}).get("id") != tid]
    if %(enable)s:
        conns.append(_conn())
    val = json.dumps(conns)
    if row is None:
        c.execute("INSERT INTO config (key, value, updated_at) "
                  "VALUES ('tool_server.connections', ?, datetime('now'))", (val,))
    else:
        c.execute("UPDATE config SET value=?, updated_at=datetime('now') "
                  "WHERE key='tool_server.connections'", (val,))
    mode = "kv"
else:
    # Legacy single-row schema: config(id, data json, version).
    row = c.execute("SELECT id, data, version FROM config ORDER BY updated_at DESC LIMIT 1").fetchone()
    if row is None:                   # fresh OWUI (pre first-login): create the config row
        cfg_id, cfg, ver, new = 1, {}, 0, True
    else:
        cfg_id, cfg, ver, new = row[0], json.loads(row[1]), row[2], False
    ts = cfg.setdefault("tool_server", {}).setdefault("connections", [])
    ts[:] = [t for t in ts if t.get("info", {}).get("id") != tid]
    if %(enable)s:
        ts.append(_conn())
    if new:
        c.execute("INSERT INTO config (id, data, version, created_at, updated_at) "
                  "VALUES (?, ?, ?, datetime('now'), datetime('now'))", (cfg_id, json.dumps(cfg), ver))
    else:
        c.execute("UPDATE config SET data=?, updated_at=datetime('now') WHERE id=?", (json.dumps(cfg), cfg_id))
    mode = "legacy:" + ("newconfig" if new else "merged")
c.commit()
print("OWUI_TS", tid, ("scoped:" + ",".join(gids) + (" group-created" if created else "")) if gids else ("removed" if not %(enable)s else "UNSCOPED"), mode)
"""


class OwuiRegistrar:
    def __init__(self, config) -> None:
        self.cfg = config
        self.docker = shlex.split(config.docker_cmd)

    def _container(self) -> str | None:
        r = subprocess.run(
            [*self.docker, "ps", "--filter", "name=open-webui", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
        )
        names = [n for n in r.stdout.split() if n]
        return names[0] if names else None

    def _run(self, code: str, restart: bool) -> dict:
        c = self._container()
        if not c:
            return {"ok": False, "error": "open-webui container not running"}
        r = subprocess.run(
            [*self.docker, "exec", "-i", c, "python3", "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = (r.stdout + r.stderr).strip()
        ok = r.returncode == 0 and "OWUI_TS" in out
        if ok and restart:
            subprocess.run(
                [*self.docker, "restart", c], capture_output=True, text=True, timeout=120
            )
        return {"ok": ok, "detail": out[-400:]}

    def _code(self, pid: str, url: str, name: str, enable: bool) -> str:
        return _INSERT % {
            "group": f"proj-{pid}",
            "tid": f"VMCTL_{pid.upper()}",
            "url": url,
            "token": self.cfg.mcp_token,
            "name": name,
            "enable": "True" if enable else "False",
        }

    def _external_base(self) -> str:
        """Public controller base OWUI reaches the MCP channel through. Must be a host
        OWUI (a container) can actually resolve+reach: `host.docker.internal` is NOT it on
        multi-host docker daemons (it resolves to the *daemon* host, not this box — where
        the controller runs). The external `https://app.<domain>` always works: the Bearer
        MCP token trips Traefik's api-token router, which bypasses Authentik forward-auth
        and hits the controller directly (mirrors the `controller-api-token` route)."""
        eh = getattr(self.cfg, "authentik_external_host", "") or ""
        return (eh or f"https://app.{getattr(self.cfg, 'stack_domain', 'vmctl.local')}").rstrip("/")

    def register_project(self, pid: str, base_url: str | None = None, restart: bool = True) -> dict:
        """Register (or refresh) the project's /mcp/<pid> tool-server in OWUI."""
        url = f"{(base_url or self._external_base()).rstrip('/')}/mcp/{pid}/"
        return self._run(self._code(pid, url, f"vmctl · {pid}", True), restart)

    def unregister_project(self, pid: str, restart: bool = True) -> dict:
        return self._run(self._code(pid, "", f"vmctl · {pid}", False), restart)


# ---------------------------------------------------------------------------
# Per-user OWUI API keys (research/27 §D) — the svc-403 fix for the chat panel.
#
# OWUI has no impersonation: a chat (and its forwarded MCP identity) is owned by the
# authenticated API-key user. So the panel must call OWUI with the *real user's* key,
# not the shared svc key. OWUI is one-key-per-user (id `key_<uid>`); we resolve the
# user's OWUI row by email/name, READ their existing key if present (never rotate — that
# would break a key they made in OWUI's UI), else MINT one into webui.db (same in-
# container sqlite pattern as OwuiRegistrar). Resolved keys are cached in the state dir.

# Runs INSIDE the OWUI container. Resolves a user by email or name, returns/mints their
# api_key. Prints "OWUI_KEY <user_id> <key>" on success, "OWUI_KEY_NONE" if no such user.
_KEY_RESOLVE = r"""
import sqlite3, time, secrets
c = sqlite3.connect("/app/backend/data/webui.db")
ident = %(ident)r
row = c.execute(
    "SELECT id FROM user WHERE lower(email)=lower(?) "
    "OR lower(email)=lower(?) OR lower(name)=lower(?) OR lower(username)=lower(?) "
    "ORDER BY (lower(email)=lower(?)) DESC LIMIT 1",
    (ident, ident + "@%(domain)s", ident, ident, ident),
).fetchone()
if row is None:
    print("OWUI_KEY_NONE")
else:
    uid = row[0]
    kr = c.execute("SELECT key FROM api_key WHERE user_id=?", (uid,)).fetchone()
    if kr and kr[0]:
        print("OWUI_KEY", uid, kr[0])
    elif %(mint)s:
        key = "sk-" + secrets.token_hex(24)
        now = int(time.time())
        c.execute("INSERT OR REPLACE INTO api_key (id,user_id,key,created_at,updated_at) "
                  "VALUES (?,?,?,?,?)", ("key_" + uid, uid, key, now, now))
        c.commit()
        print("OWUI_KEY", uid, key)
    else:
        print("OWUI_KEY_NONE")
"""


class OwuiKeys:
    """Resolve/mint a per-user OWUI API key, cached in the state dir.

    `ensure_key(username)` returns the user's OWUI API key (minting one if the user
    exists in OWUI but has none), or None if the OWUI user doesn't exist yet (they must
    log into OWUI once via OIDC so the user row gets provisioned). Falls back to the
    shared service key only when explicitly asked (legacy stateless proxy)."""

    def __init__(self, config) -> None:
        self.cfg = config
        self.docker = shlex.split(config.docker_cmd)
        self._cache_path = Path(config.state_dir) / "owui-keys.json"
        self._cache_lock = threading.Lock()
        self._cache: dict | None
        try:
            cache = state_json.load(self._cache_path, {})
            if not isinstance(cache, dict):
                raise state_json.StateFileError(f"Expected key cache in {self._cache_path}")
            self._cache = cache
        except state_json.StateFileError as exc:
            logging.getLogger(__name__).error("OWUI key cache disabled: %s", exc)
            self._cache = None

    def _container(self) -> str | None:
        r = subprocess.run(
            [*self.docker, "ps", "--filter", "name=open-webui", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
        )
        names = [n for n in r.stdout.split() if n]
        return names[0] if names else None

    def _resolve_in_owui(self, username: str, mint: bool) -> str | None:
        c = self._container()
        if not c:
            return None
        # email domain to try if the SPA username is a bare login (e.g. "admin" -> admin@<domain>)
        domain = (self.cfg.stack_domain or "").strip()
        code = _KEY_RESOLVE % {
            "ident": username,
            "domain": domain,
            "mint": "True" if mint else "False",
        }
        r = subprocess.run(
            [*self.docker, "exec", "-i", c, "python3", "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = (r.stdout + r.stderr).strip()
        for line in out.splitlines():
            if line.startswith("OWUI_KEY "):
                parts = line.split()
                if len(parts) >= 3:
                    return parts[2]
        return None

    def ensure_key(self, username: str, mint: bool = True) -> str | None:
        """Return the per-user OWUI API key (cached → existing → minted), or None if the
        user has no OWUI account yet."""
        if not username:
            return None
        if self._cache is None:
            return self._resolve_in_owui(username, mint=mint)
        cached = self._cache.get(username)
        if cached:
            return cached
        key = self._resolve_in_owui(username, mint=mint)
        if key:
            with self._cache_lock:
                state_json.save(self._cache_path, {**self._cache, username: key})
                self._cache[username] = key
        return key

    def key_for(self, username: str) -> str:
        """The bearer key to use for `username`'s chat: their per-user key if resolvable,
        else the shared service key (legacy/degraded path — chats won't be owned by them
        and guarded MCP tools may 403; logged-but-never-fatal)."""
        return self.ensure_key(username) or (self.cfg.owui_api_key or "")
