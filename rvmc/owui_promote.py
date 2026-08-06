"""Auto-promoter — sync OWUI **UI** user roles from Authentik groups.

Works around OWUI #15551: OIDC users land `pending` and OWUI's own group→role mapping
is ignored, so a researcher can't use OWUI (no models/chat) until someone DB-promotes them.
The chat/MCP RBAC is already solved by the Authentik group lookup in `auth.user_from_mcp`;
this does the same for OWUI's UI role. Same in-container sqlite pattern as `rvmc.owui`
(OWUI reads the role per-request, so no restart is needed after an update).

Safety: only act when a user's Authentik groups **resolve** (non-empty). An Authentik
blip returns `[]` and is skipped — never mass-demoting — and the local `svc` service
account (no Authentik user) is likewise left untouched. Authentik is the source of truth:
rvmc-admin/-owner → OWUI admin; rvmc-users or any proj-<id> → OWUI user.
"""

from __future__ import annotations

import json
import logging
import shlex
import subprocess

logger = logging.getLogger(__name__)

_LIST = r"""
import sqlite3, json
c = sqlite3.connect("/app/backend/data/webui.db")
rows = c.execute("SELECT id, email, role FROM user").fetchall()
print("OWUI_USERS " + json.dumps([{"id": r[0], "email": r[1], "role": r[2]} for r in rows]))
"""

_APPLY = r"""
import sqlite3, json
changes = json.loads(%(changes)r)
c = sqlite3.connect("/app/backend/data/webui.db")
for u in changes:
    c.execute("UPDATE user SET role=? WHERE id=?", (u["role"], u["id"]))
c.commit()
print("OWUI_PROMOTE " + json.dumps({"updated": len(changes)}))
"""


def _owui_role(groups, config) -> str | None:
    """Map Authentik group names → an OWUI role, or None to leave the user unchanged.

    Consistent with the 3-tier RBAC: only a GLOBAL admin/owner (owner_groups /
    rvmc-admin) becomes an OWUI **admin**. A project-scoped admin (`proj-<pid>-admin`) is
    NOT a global OWUI admin — they get OWUI **user** (their elevated rights are
    per-project, enforced by the controller, not by OWUI's global admin flag). The
    `proj-` prefix check below already covers both `proj-<pid>` and `proj-<pid>-admin`."""
    gs = set(groups)
    if gs & (set(config.owner_groups) | set(config.admin_groups)):
        return "admin"
    if "rvmc-users" in gs or any(g.startswith("proj-") for g in gs):
        return "user"
    return None


class OwuiPromoter:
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

    def _exec(self, code: str) -> str | None:
        c = self._container()
        if not c:
            return None
        r = subprocess.run(
            [*self.docker, "exec", "-i", c, "python3", "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return (r.stdout + r.stderr).strip()

    def sync(self) -> dict:
        from .authentik import client_from_config

        out = self._exec(_LIST)
        if not out or "OWUI_USERS" not in out:
            return {
                "ok": False,
                "error": "owui container/db unavailable",
                "detail": (out or "")[-200:],
            }
        # Parse ONLY the JSON value after the sentinel — the in-container python may
        # emit a deprecation/sqlite warning on stderr, which _exec concatenates AFTER
        # the array; a plain json.loads would then raise "Extra data". raw_decode stops
        # at the end of the first complete JSON value and ignores any trailing text.
        payload = out.split("OWUI_USERS", 1)[1].lstrip()
        try:
            users, _ = json.JSONDecoder().raw_decode(payload)
        except ValueError:
            return {"ok": False, "error": "owui user list unparseable", "detail": payload[:200]}
        ak = client_from_config(self.cfg)
        if not ak.configured:
            return {"ok": False, "error": "authentik not configured"}
        changes = []
        for u in users:
            groups = ak.groups_for_user(email=u.get("email") or "")
            if not groups:  # unresolved (blip) or non-OIDC svc → skip
                continue
            target = _owui_role(groups, self.cfg)
            if target and target != u.get("role"):
                changes.append(
                    {"id": u["id"], "role": target, "email": u.get("email"), "from": u.get("role")}
                )
        if changes:
            self._exec(
                _APPLY
                % {"changes": json.dumps([{"id": c["id"], "role": c["role"]} for c in changes])}
            )
            logger.info(
                "owui-promoter: %s", [(c["email"], c["from"], "->", c["role"]) for c in changes]
            )
        return {
            "ok": True,
            "checked": len(users),
            "changed": [{"email": c["email"], "from": c["from"], "to": c["role"]} for c in changes],
        }


def sync_roles(config) -> dict:
    return OwuiPromoter(config).sync()


if __name__ == "__main__":
    from .config import RvmcConfig

    print(json.dumps(sync_roles(RvmcConfig()), indent=2))
