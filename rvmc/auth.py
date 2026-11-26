"""Authentication + RBAC.

Identity comes SOLELY from Authentik forward-auth: the outpost injects
`X-authentik-username` + `X-authentik-groups` (Traefik strips inbound copies at the edge),
and the role is derived from group membership. The app never sees passwords; there is no
dev shim, no dev cookie, and no dev-owner fallback.

Roles: researcher / admin / owner.

Three tiers (research auth-IA + the 3-tier RBAC spec):
* **owner** (super-admin, only marc) — GLOBAL. Sees + operates every project; all ops.
  Encoded by membership in a `owner_groups` group (``rvmc-owner``).
* **admin** — a *project admin* (teacher of a project). Project-SCOPED, NOT global: an
  admin of project X can fully manage X (settings, hard-reset, delete, and **onboard
  researchers into X**) but is 403 on project Y. Encoded **per project** by membership in
  ``proj-<pid>-admin``. The legacy GLOBAL ``rvmc-admin`` group is still honoured as a
  global admin (staff that oversee everything) for backward compatibility.
* **researcher** (user) — a project *member*. Project-SCOPED: operates only the projects
  whose group they're in (``proj-<pid>``), member-level (no settings/hard-reset/delete).
  ``rvmc-users`` is the OWUI-facing role marker (no project access by itself).

`role` on the :class:`User` is the user's GLOBAL/coarse role (owner, or global-admin,
else researcher) used for the unscoped UI summary and the global-only ops. The *per-project*
authority — "is this user an admin (or member) of project <pid>" — is resolved against
that project's groups via :func:`is_project_admin` / :func:`can_see_project`, so a global
admin and a project admin both pass for THEIR projects while a project admin is denied on
others. ``proj-<pid>-admin`` membership also implies ``proj-<pid>`` membership (an admin
of a project is a member of it) — enforced in :func:`can_see_project`.
"""

from __future__ import annotations

import hmac

from fastapi import HTTPException, status
from pydantic import BaseModel
from starlette.requests import HTTPConnection

from .config import RvmcConfig


class User(BaseModel):
    username: str
    groups: list[str] = []
    role: str = "researcher"


# The single principal in `auth_mode=local` (self-host, no auth). role="owner" makes
# is_admin() true, so can_see_project / is_project_admin pass for EVERY project with no
# group membership and no Authentik call — one user who owns the whole workbench.
LOCAL_USERNAME = "local"


def local_owner() -> User:
    return User(username=LOCAL_USERNAME, groups=[], role="owner")


# --- group-name conventions (single source of truth) -----------------------
# Per-project encoding (matches the bootstrap script + authentik.ensure_project_access):
#   proj-<pid>         -> project MEMBER (researcher/user) of <pid>
#   proj-<pid>-admin   -> project ADMIN (teacher) of <pid>  (implies member)
def project_group(pid: str) -> str:
    return f"proj-{pid}"


def project_admin_group(pid: str) -> str:
    return f"proj-{pid}-admin"


def role_for(groups: list[str], cfg: RvmcConfig) -> str:
    """The user's GLOBAL/coarse role for the unscoped summary + global-only ops.
    Project-scoped admin (``proj-<pid>-admin``) is NOT global, so it does NOT lift this
    to "admin" — use :func:`is_project_admin` for per-project authority. Only a
    owner group, or the legacy GLOBAL ``rvmc-admin``, count here."""
    gs = set(groups)
    if gs & set(cfg.owner_groups):
        return "owner"
    if gs & set(cfg.admin_groups):
        return "admin"
    return "researcher"


def _proxy_ok(headers, cfg: RvmcConfig) -> bool:
    """True iff the request carries the trusted-proxy shared secret in ``X-RVMC-Proxy``.

    The trusted Traefik hop injects ``X-RVMC-Proxy`` == ``cfg.proxy_secret`` via strip-ak's
    customRequestHeaders (overwriting any client-supplied copy), so a request that reached the
    app directly on :8000 (a tenant container, a LAN peer through the docker firewall range)
    lacks it. Fails closed: an empty ``cfg.proxy_secret`` returns False, so the header-only
    Authentik identity is NEVER trusted unless a secret is configured AND matches.

    ``headers`` may be a Starlette ``Headers`` object or a plain dict; both expose a
    case-insensitive-friendly ``.get`` here (Headers is already case-insensitive; for a plain
    dict we also try the lowercase key)."""
    if not cfg.proxy_secret:
        return False
    got = headers.get("x-rvmc-proxy")
    if got is None and not isinstance(headers, dict):
        got = headers.get("X-RVMC-Proxy")
    return hmac.compare_digest(cfg.proxy_secret.encode(), (got or "").encode())


def current_user(request: HTTPConnection, cfg: RvmcConfig) -> User:
    # Self-host single-user mode: no auth, every caller is the local owner (§config.auth_mode).
    if cfg.auth_mode == "local":
        return local_owner()
    # Trusted-proxy gate FIRST: the X-authentik-* identity below is only believable when the
    # request also carries the shared secret the trusted Traefik hop injects. A request that
    # reached :8000 directly (tenant container / LAN peer) cannot forge it, so its
    # X-authentik-* headers are rejected here before we read a single identity byte.
    if not _proxy_ok(request.headers, cfg):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="untrusted proxy")
    # Authentik forward-auth is the SOLE identity source. The only trusted identity is the
    # outpost-injected header (Traefik strips inbound X-authentik-* at the edge via the
    # `strip-ak` middleware, so a client cannot forge it). There is NO dev fallback, NO dev
    # cookie, NO dev-owner: an unknown/headerless request is 401, never silently promoted.
    username = (
        request.headers.get("x-authentik-username")
        or request.headers.get("x-forwarded-preferred-username")
        or request.headers.get("x-forwarded-user")
    )
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="not authenticated")
    # Authentik joins X-authentik-groups with "|"; tolerate "," too (other proxies/tests).
    _raw_groups = request.headers.get("x-authentik-groups", "").replace("|", ",")
    groups = [g.strip() for g in _raw_groups.split(",") if g.strip()]
    return User(username=username, groups=groups, role=role_for(groups, cfg))


# --- authorization helpers -------------------------------------------------
def is_admin(user: User) -> bool:
    """GLOBAL admin: owner, or the legacy global ``rvmc-admin``. These see EVERY
    project. A project-scoped admin (``proj-<pid>-admin``) is NOT global — it is False
    here; use :func:`is_project_admin` for the per-project authority."""
    return user.role in ("admin", "owner")


def can_see_project(user: User, project) -> bool:
    """A user can see a project if they are a global admin, OR a member of one of the
    project's groups, OR in one of the CONVENTION groups (``proj-<pid>`` /
    ``proj-<pid>-admin``). The convention groups count even when the registry's
    ``project.groups`` is empty — Authentik always creates them and onboarding adds
    researchers to ``proj-<pid>``, but a project created without an explicit groups
    list has ``groups=[]`` in the registry, which used to 403 every plain member."""
    if is_admin(user):
        return True
    gs = set(user.groups)
    if gs & set(project.groups):
        return True
    return project_group(project.id) in gs or project_admin_group(project.id) in gs


def is_project_admin(user: User, project) -> bool:
    """May this user ADMINISTER this specific project (settings, hard-reset, delete,
    onboard researchers)? True for global admins/owner and for a project-admin of THIS
    project (``proj-<pid>-admin``). False for a plain member, and for a project-admin of
    a *different* project — that is what keeps an admin from crossing project boundaries."""
    return is_admin(user) or project_admin_group(project.id) in set(user.groups)


def require_admin(user: User) -> None:
    """Global-admin gate (owner / global rvmc-admin) for GLOBAL ops only
    (create/list-all-projects, stack-wide settings, bug reports, host /etc/hosts)."""
    if not is_admin(user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="admin only")


def require_project(user: User, project) -> None:
    if not can_see_project(user, project):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="no access to this project"
        )


def require_project_admin(user: User, project) -> None:
    """Gate a per-project privileged op (VM settings/hard-reset/delete, onboarding).
    Passes for a global admin or a project-admin of THIS project; 403 otherwise — so a
    project-admin of another project (or a plain member) cannot reach it."""
    if not is_project_admin(user, project):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="project-admin only (you are not an admin of this project)",
        )


# Resolved-groups cache for the OWUI path (OWUI forwards identity but not groups, so we
# look the caller's groups up in Authentik by email/username). Keyed by email|username;
# short TTL so group changes propagate within a minute without an API call per tool use.
_AK_GROUP_CACHE: dict[str, tuple[float, list[str]]] = {}
_AK_GROUP_TTL = 60.0


def _authentik_groups(email: str, username: str, cfg: RvmcConfig) -> list[str]:
    import time

    key = (email or username or "").lower()
    if not key:
        return []
    hit = _AK_GROUP_CACHE.get(key)
    now = time.time()
    if hit and now - hit[0] < _AK_GROUP_TTL:
        return hit[1]
    try:
        from .authentik import client_from_config

        groups = client_from_config(cfg).groups_for_user(email=email, username=username)
    except Exception:
        # Authentik unreachable — return empty for THIS call but do NOT cache it, or a
        # transient outage would deny access for the full TTL. Next call retries live.
        return []
    _AK_GROUP_CACHE[key] = (now, groups)
    return groups


def token_candidates(headers: dict) -> list[str]:
    """Every header a caller may present an MCP token in, in the order the gate tries them.

    ONE definition, because the gate and the scope check disagreeing is a hole, not a detail:
    ``_McpGate`` accepted a minted token from either header while the read-only scope check read
    only ``Authorization``, so a read-only token in ``X-RVMC-MCP-Token`` passed the gate and then
    escaped its own scope. Any new place that consumes a token uses this.
    """
    h = {k.lower(): v for k, v in headers.items()}
    authz = (h.get("authorization") or "").strip()
    bearer = authz[7:] if authz[:7].lower() == "bearer " else ""
    return [t for t in (bearer, (h.get("x-rvmc-mcp-token") or "").strip()) if t]


def bearer_token(headers: dict) -> str:
    """The first token the request presents (``Authorization: Bearer …`` before
    ``X-RVMC-MCP-Token``, same order as the gate), or ""."""
    return next(iter(token_candidates(headers)), "")


def user_from_api_token(token: str, cfg: RvmcConfig, pid: str) -> User | None:
    """Resolve the real Authentik identity behind a minted **API token** (research/36 +
    research/46). The opaque ``rvmctl_<pid>_<hex>`` handle carries no authority itself: we
    look it up for ``pid``, take the stored username, then re-derive groups LIVE from
    Authentik (same cache as the OWUI/MCP path) so the existing ``require_project`` /
    ``require_admin`` rules apply unchanged. A token can only ever NARROW, never exceed, the
    user's current real access — if they leave the project's group the old token stops seeing
    it. This is the single resolver shared by the REST/OpenAPI dependency (``api.py``) and the
    MCP path (``user_from_mcp`` below), so both surfaces authorise a token identically.

    Returns the resolved ``User`` or ``None`` if the token is not a valid minted token for
    ``pid`` (wrong shape, wrong/other pid, revoked)."""
    if not pid or not token:
        return None
    from .mcp_access_tokens import McpAccessTokens, is_minted_token

    if not is_minted_token(token):
        return None
    row = McpAccessTokens(cfg).resolve(token, pid)
    if not row:
        return None
    uname = row["username"]
    groups = _authentik_groups("", uname, cfg)
    return User(username=uname, groups=groups, role=role_for(groups, cfg))


def user_from_mcp(headers: dict, cfg: RvmcConfig, pid: str | None = None) -> User:
    """Identity for an MCP tool call. The channel is already gated by _McpGate (token
    or forward-auth). Prefer verifiable Authentik outpost headers; fall back to the
    OWUI-forwarded identity (a hint — the controller still owns the instance→project→
    group mapping, so a tampered header can only narrow, never exceed, real access).

    OWUI (`ENABLE_FORWARD_USER_INFO_HEADERS=true`) sends `X-OpenWebUI-User-Name`
    (url-quoted), `-Email` and `-Role` (admin/user) — but NOT groups (verified vs OWUI
    0.9.6 utils/headers.py). So on the OWUI path we honor the forwarded **role**: a
    forwarded OWUI `admin` ⇒ our admin (admins/owner see all projects, mirroring the
    REST/UI rule), while group-derived role still applies for researchers. Security holds:
    a forged header can still only match the controller-owned project→group map; the
    forwarded admin only mirrors OWUI's own admin gate."""
    # Self-host single-user mode: no auth, every MCP caller is the local owner.
    if cfg.auth_mode == "local":
        return local_owner()
    from urllib.parse import unquote

    h = {k.lower(): v for k, v in headers.items()}
    username = h.get("x-authentik-username")
    groups_raw = h.get("x-authentik-groups")
    # The Authentik outpost path is trusted ONLY behind the trusted Traefik hop (X-RVMC-Proxy
    # == cfg.proxy_secret). A forged x-authentik-username arriving straight at :8000 from a
    # tenant container has no secret, so we DON'T trust it: skip this branch and fall through
    # to the self-authenticating OWUI / minted-bearer-token paths below (which carry their own
    # proof). The OWUI + token branches are intentionally NOT gated by this secret.
    if username and _proxy_ok(h, cfg):  # verifiable Authentik outpost path — role from groups only
        # The outpost joins groups with "|" (same normalisation as current_user).
        groups = [g.strip() for g in (groups_raw or "").replace("|", ",").split(",") if g.strip()]
        return User(username=username, groups=groups, role=role_for(groups, cfg))

    # OWUI server-to-server path (no Authentik header). Name is url-quoted by OWUI.
    # The forwarded identity is honoured ONLY on OWUI's own channel credential, the shared
    # MCP token (rvmc/owui.py registers every VMCTL_* connection with it). Any other gate
    # credential (a project code-server's HMAC bearer, a minted rvmctl_ token) is held by
    # researchers or artwork code, so their X-OpenWebUI-User-* headers would be a free
    # identity swap. This lets the edge pass the headers on the bearer route (strip-ak-token):
    # stripping them there is what made every OWUI tool call fail with "no caller identity".
    owui_channel = bool(cfg.mcp_token) and any(
        hmac.compare_digest(cfg.mcp_token.encode(), t.encode()) for t in token_candidates(h)
    )
    username = owui_channel and (h.get("x-openwebui-user-name") or h.get("x-openwebui-user-email"))
    if username:
        username = unquote(username)
    if not username:
        # research/36: external coding-agent path. The channel was opened by a minted
        # per-project access token (`rvmctl_<pid>_<hex>` as Bearer) — no Authentik/OWUI
        # header. Resolve the stored username for this pid, then re-derive groups LIVE
        # from Authentik (same cache as the OWUI path) so require_project / _guard apply
        # identically and a token can only narrow, never exceed, the user's real access.
        bearer = bearer_token(h)
        if pid and bearer:
            tok_user = user_from_api_token(bearer, cfg, pid)
            if tok_user:
                return tok_user
        raise PermissionError("mcp: no caller identity")
    # OWUI forwards identity but NOT groups — resolve the caller's real groups from
    # Authentik by email (preferred) / username. This is what gives a RESEARCHER access
    # to their project's MCP tools (their proj-<pid> group is in Authentik, not OWUI).
    # A forwarded groups header is never read: it would be a free role upgrade.
    email = unquote(h.get("x-openwebui-user-email", "") or "")
    groups = _authentik_groups(email, username, cfg)
    role = role_for(groups, cfg)
    # A forwarded OWUI admin is honoured ONLY behind the trusted hop. OWUI runs as a container
    # and reaches us through Traefik, so a genuine forward carries X-RVMC-Proxy; a request that
    # arrived directly on :8000 does not. Without this gate the header was a free role upgrade:
    # anything past _McpGate (the shared token, a project code-server's own bearer, a minted
    # token) could set two headers and become a GLOBAL admin — is_admin() opens every project,
    # while the surrounding code only ever reasoned about the GROUPS being untrusted.
    if (
        role == "researcher"
        and h.get("x-openwebui-user-role", "").strip().lower() == "admin"
        and _proxy_ok(h, cfg)
    ):
        role = "admin"
    return User(username=username, groups=groups, role=role)
