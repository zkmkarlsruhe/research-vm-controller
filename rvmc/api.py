"""rvmc web controller — REST + MCP, project-scoped with RBAC.

Every capability is exposed for humans (REST/OpenAPI + the SPA) AND for AI agents
(mounted Streamable-HTTP MCP at /mcp + the OpenAPI itself). Access is project-
scoped: researchers see only their group's projects and may run the research workflow
but not change VM settings, hard-reset, or delete — those are admin/owner only.
See auth.py + the auth-IA memory.
"""

# NOTE: no `from __future__ import annotations` here — FastMCP introspects the
# MCP tool signatures with issubclass(), which needs real classes, not strings.

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.responses import Response as RawResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.routing import Mount
from vmctl_core.guestos import Capability
from vmctl_core.plugins import PluginRegistry, PluginRequest, load_plugins

from . import agent_chat, auth, owui_promote
from .auth import User
from .config import RvmcConfig
from .controller import CapabilityUnsupported, ProjectDeleteError, ResearchController

logger = logging.getLogger(__name__)

config = RvmcConfig()
ctl = ResearchController(config)
plugins = PluginRegistry()
# Per-project registries: the plugin a user/AI authors lives in spawner.plugins_dir(pid)
# and is BOUND into its own registry here, served + state-readable under a project scope
# (/plugins/<pid>/... , /api/v1/projects/<pid>/plugins/...). The global `plugins` registry
# above (config.plugins_dir) is independent and stays working — that's the bind gap closed.
project_plugins: dict[str, PluginRegistry] = {}
_MCP_SERVERS: list = []  # FastMCP instances mounted below; their session managers
# are started in the app lifespan (required for streamable HTTP)
_MCP_MOUNTED: set[str] = set()  # pids (and "" for the global endpoint) already mounted
_MCP_TASKS: list = []  # one task per mounted server, running its session manager
_MCP_LOOP = None  # the app's event loop, so a sync request handler can start a manager on it


def reload_plugins() -> list[dict]:
    global plugins
    plugins = PluginRegistry()
    plugins.tools = ctl.tools  # read-only catalog handle for plugins (e.g. runtime-runner gaps)
    loaded = load_plugins(config.plugins_dir, plugins)
    return [
        {"id": p.manifest.id, "name": p.manifest.name, "version": p.manifest.version}
        for p in loaded
    ]


def bind_project_plugins(pid: str) -> dict:
    """Load/refresh THIS project's plugin(s) from spawner.plugins_dir(pid) into a fresh
    per-project registry and serve them. This is the missing "bind into the controller"
    step: a plugin the human/AI authored in the workspace becomes live (web/state/poll/
    signal under the project scope). Returns loaded ids + per-plugin errors/tracebacks so
    the author can fix their code without leaving the chat loop. Never raises."""
    import io
    import logging as _logging

    pdir = ctl.spawner.plugins_dir(pid)
    reg = PluginRegistry()
    reg.tools = ctl.tools  # read-only catalog handle (same as the global registry)
    # capture load-time errors (the loader logs + swallows them) so we can return them
    buf = io.StringIO()
    handler = _logging.StreamHandler(buf)
    handler.setLevel(_logging.ERROR)
    runtime_log = _logging.getLogger("vmctl_core.plugins.runtime")
    runtime_log.addHandler(handler)
    try:
        loaded = load_plugins(pdir, reg)
    except Exception as e:  # defensive — load_plugins shouldn't raise, but bind never does
        runtime_log.removeHandler(handler)
        return {"ok": False, "project": pid, "loaded": [], "errors": [str(e)]}
    runtime_log.removeHandler(handler)
    project_plugins[pid] = reg
    errors = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    return {
        "ok": not errors,
        "project": pid,
        "dir": str(pdir),
        "loaded": [
            {"id": p.manifest.id, "name": p.manifest.name, "version": p.manifest.version}
            for p in loaded
        ],
        "errors": errors,
    }


def _project_registry(pid: str) -> PluginRegistry:
    """The project's bound registry (empty one if nothing bound yet)."""
    return project_plugins.get(pid) or PluginRegistry()


# --- auth dependencies ------------------------------------------------------
# research/46: the EXTERNAL surface is the OpenAPI REST API, authed with a per-project
# API token (`Authorization: Bearer rvmctl_<pid>_<hex>` — the same minted handle that
# gates /mcp, now generalized to a general "API token"). The `me` dependency resolves the
# real Authentik user behind the token (groups re-derived live) and, when a token is used,
# CENTRALLY enforces the two extra constraints the bearer carries — both derived from the
# matched route, so every endpoint is covered with zero per-handler changes:
#   (1) project scope: the token's pid must match the route's project (path `{pid}`, or the
#       project of a path `{iid}`); a pid-A token is rejected on pid-B (403).
#   (2) read-only scope: a read-only token may call only safe (GET/HEAD) routes (403 else).
# This composes with the existing RBAC (`require_project` / `require_admin`): an external
# client gets EXACTLY the surface /mcp gives — never more.


class _ApiTokenCtx(BaseModel):
    """Marker that the caller authenticated with a minted API token (stashed on
    request.state for `_accessible_ids`)."""

    pid: str
    read_only: bool = False


def _token_pid(token: str) -> str | None:
    """The pid embedded in a minted token `rvmctl_<pid>_<hex>`. The pid itself may contain
    underscores, so split off the leading `rvmctl_` prefix and the trailing `_<hex>` only."""
    if not token.startswith("rvmctl_"):
        return None
    rest = token[len("rvmctl_") :]
    pid, _, _tail = rest.rpartition("_")
    return pid or None


def _route_pid(request: Request) -> str | None:
    """The project the matched route acts on, for the API-token scope check. A `{pid}` path
    param is the project directly; a `{iid}` path param resolves to its instance's project.
    Returns None for routes that name neither (e.g. /api/v1/instances, /me) — those are not
    pinned to one project, so the per-token list-narrowing in `_accessible_ids` applies."""
    pp = request.path_params or {}
    if "pid" in pp:
        return pp["pid"]
    if "iid" in pp:
        try:
            return ctl.registry.get_instance(pp["iid"]).project_id
        except Exception:
            return None
    return None


def me(request: Request) -> User:
    """Identity for a REST call. An `Authorization: Bearer rvmctl_…` API token takes
    precedence: it is resolved to the real Authentik user (groups re-derived live), then the
    project-scope + read-only constraints are enforced against the matched route. A bearer
    that *looks* like an API token but doesn't resolve is rejected (401) rather than silently
    falling back to forward/dev identity. Any other request resolves the normal way
    (Authentik forward-auth header in `auth_mode=authentik`; the local owner in
    `auth_mode=local`)."""
    if config.auth_mode == "local":
        return auth.current_user(request, config)
    bearer = auth.bearer_token(dict(request.headers))
    from .mcp_access_tokens import is_minted_token

    if is_minted_token(bearer):
        pid = _token_pid(bearer)
        tok_user = auth.user_from_api_token(bearer, config, pid) if pid else None
        if pid is None or tok_user is None:
            raise HTTPException(status_code=401, detail="invalid or revoked API token")
        read_only = ctl.mcp_access_tokens.is_read_only(bearer, pid)
        # (1) project scope — the token's pid must match the route's project.
        route_pid = _route_pid(request)
        if route_pid is not None and route_pid != pid:
            raise HTTPException(
                status_code=403, detail="API token is scoped to a different project"
            )
        # (2) read-only scope — a read-only token may not reach a state-changing route.
        if read_only and request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
            raise HTTPException(status_code=403, detail="this API token is read-only")
        request.state.api_token = _ApiTokenCtx(pid=pid, read_only=read_only)
        with suppress(Exception):
            ctl._audit(tok_user.username, "api_token_use", pid, via="rest", path=request.url.path)
        return tok_user
    return auth.current_user(request, config)


def admin_user(request: Request) -> User:
    """GLOBAL-admin gate (owner / global rvmc-admin) for stack-wide ops. A project-scoped
    API token can NEVER pass this, even if its owner is a global admin/owner: an external
    per-project token is strictly project-scoped and must not reach the global admin surface
    (tools-box CRUD, stack wbc defaults, plugin reload, bug-report read, /etc/hosts, OWUI
    role-sync, global project create). The owner can still drive these from the web app /
    their forward-auth session — only the bearer token is confined."""
    user = me(request)
    if getattr(request.state, "api_token", None) is not None:
        raise HTTPException(
            status_code=403,
            detail="this API token is project-scoped; global admin operations are not permitted",
        )
    auth.require_admin(user)
    return user


def _accessible_ids(request: Request, user: User) -> set[str]:
    ids = {p.id for p in ctl.list_projects() if auth.can_see_project(user, p)}
    # An API token is bound to a single project; an agent listing across projects only ever
    # sees that one (it cannot enumerate others, even if its user is an admin).
    ctx = getattr(request.state, "api_token", None)
    if ctx is not None:
        return ids & {ctx.pid}
    return ids


def _enforce_token_scope(request: Request, pid: str | None) -> None:
    """Cap a BODY-supplied project id against a minted API token's project scope. me()'s
    central check derives the scope from the matched ROUTE (`{pid}`/`{iid}` path params);
    routes that carry the target project in the request BODY instead (e.g. report_bug) are
    invisible to it, so a project-A token could name project B in the body and slip past. Call
    this with the resolved project id on any such route."""
    ctx = getattr(request.state, "api_token", None)
    if ctx is not None and pid is not None and pid != ctx.pid:
        raise HTTPException(status_code=403, detail="API token is scoped to a different project")


def _access_project(pid: str, user: User):
    proj = ctl.registry.get_project(pid)
    auth.require_project(user, proj)
    return proj


def _admin_project(pid: str, user: User):
    """Project-admin gate: caller must be a global admin/owner OR an admin of THIS
    project (``proj-<pid>-admin``). 403 for a plain member and for an admin of a
    *different* project. Used for the per-project privileged ops + onboarding."""
    proj = ctl.registry.get_project(pid)
    auth.require_project_admin(user, proj)
    return proj


def _access_instance(iid: str, user: User):
    inst = ctl.registry.get_instance(iid)
    auth.require_project(user, ctl.registry.get_project(inst.project_id))
    return inst


def _admin_instance(iid: str, user: User):
    """Project-admin gate for an instance — caller must be a global admin/owner or an
    admin of the instance's project. Replaces a bare global-admin check so a project's
    own teacher can run privileged VM ops (settings/hard-reset/destroy/xml/snapshots)."""
    inst = ctl.registry.get_instance(iid)
    auth.require_project_admin(user, ctl.registry.get_project(inst.project_id))
    return inst


# --- bodies -----------------------------------------------------------------
# A project id is interpolated verbatim into a Docker compose project + container names
# (project_<pid> / code-project_<pid> / wbc-project_<pid>), a Docker network (proj_<pid>), a
# Traefik router/service + path prefix, and an Authentik group (proj-<pid>). A space or special
# char produces invalid Docker/Traefik names and silently breaks the project's routers (the
# "Internet art and Ecosystems" bug — the compose up fails and the edge logs
# `invalid character " " in host name`). Reject a non-slug id at the API boundary instead of
# emitting a half-broken stack.
_PID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,49}")


def _validate_pid(v: str) -> str:
    if not _PID_RE.fullmatch(v or ""):
        raise ValueError(
            "project id must be a slug (1-50 chars of A-Z a-z 0-9 _ - , starting alphanumeric; "
            "no spaces or special characters — it becomes a Docker/Traefik/group name)"
        )
    return v


class CreateProject(BaseModel):
    id: str
    groups: list[str] = []

    @field_validator("id")
    @classmethod
    def _slug_id(cls, v: str) -> str:
        return _validate_pid(v)


class ProjectGroups(BaseModel):
    groups: list[str]


class AddMember(BaseModel):
    """Delegated onboarding: add a user to this project. Identify by username and/or
    email (email preferred for matching an existing OIDC user). ``as_admin`` makes them
    a co-admin of this project (proj-<pid>-admin) instead of a plain member."""

    username: str = ""
    email: str = ""
    name: str = ""
    as_admin: bool = False


class ProvisionRequest(BaseModel):
    """Admin provisioning body for POST /api/v1/admin/provision. ``members`` reuses the
    AddMember shape (username/email/name/as_admin). ``wbc`` is tri-state: True/False to
    force on/off, null to follow the stack-wide auto-enable default."""

    id: str
    groups: list[str] = []
    members: list[AddMember] = []
    wbc: bool | None = None

    @field_validator("id")
    @classmethod
    def _slug_id(cls, v: str) -> str:
        return _validate_pid(v)


class ProjectNotes(BaseModel):
    notes: str


class StartInstance(BaseModel):
    base_id: str


class PowerAction(BaseModel):
    action: str


class QmpBackstop(BaseModel):
    action: str  # screendump | sendkey | reset
    keys: list[str] = []
    confirm: bool = False


class RenameInstance(BaseModel):
    name: str = ""  # friendly display name; empty/whitespace clears it


class Settings(BaseModel):
    memory_mb: int | None = None
    vcpus: int | None = None
    autostart: bool | None = None


class SnapshotCreate(BaseModel):
    name: str


class SendKeys(BaseModel):
    keys: list[str]  # KEY_* names, e.g. ["KEY_LEFTCTRL","KEY_LEFTALT","KEY_DELETE"]


class IsoInsert(BaseModel):
    iso: str  # filename in the shared ISO library


class ChatMessage(BaseModel):
    role: str  # "user" | "assistant" | "system"
    content: str


class ChatBody(BaseModel):
    messages: list[ChatMessage]
    model: str = ""  # "" => OWUI's default
    instance_id: str = ""  # optional: the VM the user is looking at (focus)


class NewChat(BaseModel):
    title: str = ""
    model: str = ""
    instance_id: str = ""


class ChatTurn(BaseModel):
    content: str
    model: str = ""
    instance_id: str = ""


class PushFile(BaseModel):
    upload_id: str
    dest_path: str  # absolute path inside the guest, e.g. C:\\temp\\x.exe


class PushProjectFile(BaseModel):
    """Push any project file (unified /files portal) into a guest. ``source`` is one of
    upload/datalink/artwork; ``key`` is the upload id or the datalink/artwork name."""

    source: str
    key: str
    dest_path: str  # absolute path inside the guest, e.g. C:\\temp\\x.exe


# --- wbc (wayback-cache-proxy) request bodies --------------------------------
class WbcConfigBody(BaseModel):
    # all optional — only the supplied knobs are changed (PATCH-style)
    target_date: str | None = None  # YYYYMMDD snapshot to prefer (question 2)
    speed: str | None = None  # none|14.4k|28.8k|56k|isdn|dsl (question 2)
    speed_user_override: bool | None = None  # let the visitor pick speed
    access_mode: str | None = None  # open | allowlist
    live_fallback: bool | None = None  # append live Wayback to the chain (question 3)
    follow_redirects: bool | None = None  # follow archive redirects server-side (period clients)
    auto_proxy: bool | None = None  # auto-config the guest browser proxy on VM start
    https: bool | None = None  # MITM https with the trusted root CA
    transparent: bool | None = None  # DNAT raw-socket :80 to wbc (Director/Flash/Java clients)


class WbcOrderBody(BaseModel):
    order: list[str]  # WARC ids, highest priority first (question 3)


class WbcSpiderBody(BaseModel):
    url: str  # http(s):// seed to pre-crawl into the cache (question 4)
    depth: int = 1  # link depth to follow from the seed
    recrawl: bool = False  # clear the hot tier and re-fetch


# stack-wide auto-enable + the defaults new auto-enabled projects inherit (admin).
# All optional — PATCH-style; only supplied fields change.
class WbcGlobalBody(BaseModel):
    auto_enable: bool | None = None  # turn auto-enable on/off stack-wide
    target_date: str | None = None  # YYYYMMDD default snapshot for new projects
    speed: str | None = None  # none|14.4k|28.8k|56k|isdn|dsl
    speed_user_override: bool | None = None
    access_mode: str | None = None  # open | allowlist
    live_fallback: bool | None = None
    auto_proxy: bool | None = None  # default for auto-configuring the guest proxy
    https: bool | None = None  # default for MITM https with the trusted CA
    transparent: bool | None = None  # default for the transparent raw-socket :80 intercept


# --- app --------------------------------------------------------------------
async def _owui_role_sync_loop():
    """Periodically promote OWUI users to the role their Authentik groups imply
    (works around OWUI #15551). Best-effort; never raises out of the loop."""
    while True:
        try:
            await asyncio.sleep(config.owui_role_sync_interval)
            res = await asyncio.to_thread(owui_promote.sync_roles, config)
            if res.get("changed"):
                logger.info("owui-promoter: %s", res["changed"])
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.warning("owui-promoter failed: %s", e)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        ctl.vnc.ensure_running()
    except Exception as e:
        logger.warning("websockify not started: %s", e)
    # guest web store (research/69): serve + vmctl.local DNS record + :80 redirect,
    # all idempotent/best-effort inside start().
    try:
        ctl.webstore.start()
    except Exception as e:
        logger.warning("guest web store not started: %s", e)
    # outbound poll rung: open the API port to the guest bridges so a guest can reach
    # /agent/poll/* at its gateway (gated by poll_rung_fallback_enable; no-op otherwise).
    try:
        logger.info("agent poll input-accept: %s", ctl.ensure_poll_input_accept())
    except Exception as e:
        logger.warning("agent poll input-accept failed: %s", e)
    # transparent HTTP intercept (rvmc.transparent): the stack-wide listener + its
    # INPUT ACCEPT for raw-socket period clients (Director/Flash/Java). Idempotent /
    # best-effort; the per-instance DNAT is applied later on wbc proxy-apply.
    try:
        ctl.transparent.start()
    except Exception as e:
        logger.warning("transparent intercept not started: %s", e)
    # front-door router gateway (rvmc.router_gateway, P2): the in-process HTTP proxy a
    # router-flipped project's guest points at INSTEAD of wbc. Serves the plugin rung-0
    # directly (method+body native); wbc becomes a fetch rung for archive projects. Reuses
    # the transparent intercept's source-IP->project resolver. Best-effort; runs alongside
    # wbc (a project is flipped by router_apply_guest_proxy, reversible).
    if getattr(config, "router_gateway_enable", True):
        try:
            from .router_gateway import RouterGateway
            from .router_rungs import build_project_router

            def _wbc_fetch_for(pid: str):
                # archive projects: proxy a GET through the project's published wbc port.
                if not ctl.wbc.is_enabled(pid):
                    return None
                gw_ip, gw_port = ctl.wbc.guest_gateway_for(pid), ctl.wbc.host_port(pid)

                def fetch(flow):
                    import urllib.request

                    # Omit the DEFAULT port (:80 http / :443 https) from the reconstructed URL:
                    # wbc normalizes host:port literally, so `host:80` keys differently from `host`
                    # (the form a guest sends) and would miss the cache/archive. Only a non-default
                    # port is kept.
                    _default = 443 if flow.proto == "https" else 80
                    _hostport = (
                        flow.dst_host
                        if flow.dst_port == _default
                        else f"{flow.dst_host}:{flow.dst_port}"
                    )
                    url = f"{flow.proto}://{_hostport}{flow.path}"
                    opener = urllib.request.build_opener(
                        urllib.request.ProxyHandler(
                            {"http": f"{gw_ip}:{gw_port}", "https": f"{gw_ip}:{gw_port}"}
                        )
                    )
                    try:
                        with opener.open(url, timeout=20) as r:
                            ct = r.headers.get("Content-Type", "application/octet-stream")
                            return (getattr(r, "status", 200), ct, r.read())
                    except Exception:
                        return None

                return fetch

            def _router_for(pid: str):
                return build_project_router(_project_registry(pid), _wbc_fetch_for(pid))

            # Net-isolation: with per-project nets the router listens on 0.0.0.0 (so it
            # serves every project's gateway) and resolves the project from the DESTINATION
            # gateway a guest routed to (ctl.resolve_pid, dest-first + source-IP fallback);
            # otherwise it binds the single shared virbr0 gateway as before.
            _per_project = bool(getattr(config, "per_project_net", False))
            _gw = RouterGateway(
                bind_ip="0.0.0.0" if _per_project else config.wbc_guest_gateway,
                port=int(config.router_gateway_port),
                config=config,
                resolve_pid=ctl.resolve_pid,
                router_for=_router_for,
            )
            _gw.serve()
            ctl.router_gateway = _gw
        except Exception as e:
            logger.warning("router gateway not started: %s", e)
    try:
        reload_plugins()
    except Exception as e:
        logger.warning("plugin load failed: %s", e)
    # bind each project's authored plugin(s) so anything already in a project workspace
    # is live on boot (the AI/human re-binds on demand after editing). Best-effort.
    try:
        for _p in ctl.list_projects():
            res = bind_project_plugins(_p.id)
            if res.get("loaded"):
                logger.info("bound %d plugin(s) for project %s", len(res["loaded"]), _p.id)
    except Exception as e:
        logger.warning("project plugin bind failed: %s", e)
    role_task = None
    if config.owui_role_sync_interval and config.owui_url:
        role_task = asyncio.create_task(_owui_role_sync_loop())
    # Every mounted MCP server's session manager runs as its own task, startup-mounted and
    # runtime-mounted alike (a project created while the app runs mounts its endpoint then —
    # see _ensure_mcp_mount). One mechanism, so a runtime mount is not a second code path.
    global _MCP_LOOP
    _MCP_LOOP = asyncio.get_running_loop()
    for _srv in _MCP_SERVERS:
        await _start_mcp_session_manager(_srv)
    yield
    _MCP_LOOP = None
    for _t in _MCP_TASKS:
        _t.cancel()
    _MCP_TASKS.clear()
    if role_task:
        role_task.cancel()
    ctl.webstore.stop()
    with suppress(Exception):
        ctl.transparent.stop()
    with suppress(Exception):
        _rg = getattr(ctl, "router_gateway", None)
        if _rg is not None:
            _rg.stop()
    ctl.vnc.stop()


# security/47 (H4): the built-in interactive docs (/docs, /redoc) and the FULL internal
# OpenAPI (/openapi.json) expose the complete admin/global/internal API map. They are fine
# locally (dev auth) but must NOT be public. In any non-dev auth mode we disable them; the
# curated, external-only spec (/api/v1/openapi.external.json, registered below) stays
# available for bring-your-own coding agents. Flip back on for local debugging by running
# in dev mode, or set RVMC_EXPOSE_DOCS=1 explicitly.
_expose_docs = os.environ.get("RVMC_EXPOSE_DOCS") == "1"


class SurrogateSafeJSONResponse(JSONResponse):
    """JSON responses that survive surrogate-carrying strings.

    artwork-autopsy deliberately preserves undecodable member-name bytes — a
    classic-Mac / Shift-JIS work's cast + script names, smuggled in as lone
    ``surrogateescape`` code points — verbatim in ``manifest.json`` (its 2026-07-19
    round-trip decision, so on-disk paths stay resolvable). ``json.loads`` hands those
    surrogates straight back, and Starlette's default ``.encode("utf-8")`` then raises
    ``UnicodeEncodeError: surrogates not allowed`` — which our ValueError handler turns
    into a 400, so the WHOLE ``/analysis/report`` (and any other endpoint echoing manifest
    strings) fails, not just the offending field. Encode with ``backslashreplace`` so a
    lone surrogate degrades to a visible ``\\udcXX`` escape (the same contract as
    autopsy's ``utf8_safe``) instead of taking down the response.
    """

    def render(self, content: Any) -> bytes:
        return json.dumps(
            content,
            ensure_ascii=False,
            allow_nan=False,
            indent=None,
            separators=(",", ":"),
        ).encode("utf-8", "backslashreplace")


app = FastAPI(
    title="research-vm-controller",
    version="0.1.0",
    lifespan=lifespan,
    default_response_class=SurrogateSafeJSONResponse,
    docs_url="/docs" if _expose_docs else None,
    redoc_url="/redoc" if _expose_docs else None,
    openapi_url="/openapi.json" if _expose_docs else None,
    description=(
        "Project-scoped REST API for the ZKM research VM controller. **External clients "
        "and coding agents authenticate with a per-project API token** "
        "(`Authorization: Bearer rvmctl_<pid>_<hex>`, minted in the project's *Connect a "
        "coding agent* panel) and may then drive that project's VMs — lifecycle, in-guest "
        "commands, screenshots, network capture, plugins, uploads, logs — as the token's "
        "owner, scoped to the one project. A curated, external-only spec is served at "
        "`/api/v1/openapi.external.json`; admin/global/internal operations are excluded "
        "from it. (The legacy `/mcp` endpoint stays available for the in-app OWUI chat; "
        "external agents should use this REST API.)"
    ),
)

# research/46: the OpenAPI security scheme. External agents authenticate with an HTTP
# Bearer API token, so register it so `/docs` + `/openapi.json` document HOW to auth (the
# "Authorize" button) and every operation advertises that it accepts the bearer.
_BEARER_SCHEME = {
    "ApiToken": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "rvmctl_<pid>_<hex>",
        "description": (
            "Per-project API token minted in the project's *Connect a coding agent* panel "
            "(or via POST /api/v1/projects/{pid}/api-tokens). Send it as "
            "`Authorization: Bearer rvmctl_<pid>_<hex>`. The token is bound to one project "
            "and acts as its owner with their live Authentik access."
        ),
    }
}

# Tags external agents should use — everything else (admin/global/internal) is filtered out
# of the curated external spec. This is the same line research/36 §5 drew for /mcp: the
# per-project conservation surface, never the operator/admin surface.
_EXTERNAL_TAGS = {
    "instances",
    "guest",
    "screen",
    "snapshots",
    "network",
    "plugins",
    "uploads",
    "media",
    "datalink",
    "files",
    "logs",
    "catalog",
    "meta",
}
# Operation IDs to drop from the external spec even though their tag is external-facing:
# admin-only / hardware / destructive ops an external project agent must not see.
_EXTERNAL_EXCLUDE_OPS = {
    "destroy_instance",
    "delete_snapshot",
    "set_audio_capture",
    "get_domain_xml",
    "set_domain_xml",
    "revert_domain_xml",
    "export_domain_xml",
    "get_hardware",
    "set_hardware",
}


def _custom_openapi():
    """Full internal OpenAPI with the Bearer security scheme attached (used by /docs +
    /openapi.json). Cached on the app object after first build (FastAPI's own pattern)."""
    if app.openapi_schema:
        return app.openapi_schema
    from fastapi.openapi.utils import get_openapi

    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    schema.setdefault("components", {}).setdefault("securitySchemes", {}).update(_BEARER_SCHEME)
    # advertise the scheme as an accepted (optional) auth on every documented operation, so
    # the "Authorize" button + per-op padlock show in /docs without forcing it on the
    # forward-auth/dev paths (those send no bearer and still work).
    for methods in schema.get("paths", {}).values():
        for op in methods.values():
            if isinstance(op, dict):
                op.setdefault("security", [{"ApiToken": []}])
    app.openapi_schema = schema
    return schema


app.openapi = _custom_openapi  # type: ignore[method-assign]  # documented FastAPI override idiom


@app.exception_handler(KeyError)
async def _key_err(_: Request, e: KeyError):
    return JSONResponse(status_code=404, content={"detail": str(e)})


@app.exception_handler(ValueError)
async def _val_err(_: Request, e: ValueError):
    return JSONResponse(status_code=400, content={"detail": str(e)})


# research/32: a guest action the instance's OS doesn't support -> 422 with a clear
# message (subclass of RuntimeError, so this MUST be registered too — FastAPI
# dispatches by exact type, not MRO).
@app.exception_handler(CapabilityUnsupported)
async def _cap_err(_: Request, e: CapabilityUnsupported):
    return JSONResponse(status_code=422, content={"detail": str(e)})


# A project teardown that couldn't destroy an instance (hung virsh) deliberately kept the project
# in the registry — 503 so the operator retries rather than the delete silently orphaning a live VM.
# Registered explicitly (RuntimeError subclass; FastAPI dispatches by exact type, see above).
@app.exception_handler(ProjectDeleteError)
async def _del_err(_: Request, e: ProjectDeleteError):
    return JSONResponse(status_code=503, content={"detail": str(e)})


@app.exception_handler(RuntimeError)
async def _rt_err(_: Request, e: RuntimeError):
    return JSONResponse(status_code=409, content={"detail": str(e)})


# --- meta -------------------------------------------------------------------
@app.get("/api/v1/version", operation_id="version", tags=["meta"])
def version():
    """App name + version for the SPA footer (sourced from the FastAPI app metadata)."""
    return {"name": app.title, "version": app.version}


@app.get(
    "/api/v1/openapi.external.json",
    operation_id="external_openapi",
    tags=["meta"],
    include_in_schema=False,
)
def external_openapi():
    """research/46: the **curated external OpenAPI spec** for bring-your-own coding agents.
    It is the full spec filtered to the project-scoped operations an external agent should
    use (VM lifecycle, guest/run, screenshot, capture, plugins, uploads, logs) with the
    admin/global/internal operations removed, plus the Bearer security scheme. Point any
    OpenAPI-aware agent or client generator at this URL."""
    import copy

    full = _custom_openapi()
    spec = copy.deepcopy(full)
    keep: dict = {}
    for path, methods in spec.get("paths", {}).items():
        ops = {}
        for verb, op in methods.items():
            if not isinstance(op, dict):
                continue
            tags = set(op.get("tags", []))
            opid = op.get("operationId", "")
            if tags & _EXTERNAL_TAGS and opid not in _EXTERNAL_EXCLUDE_OPS:
                ops[verb] = op
        if ops:
            keep[path] = ops
    spec["paths"] = keep
    spec["info"] = {
        **spec.get("info", {}),
        "title": f"{app.title} — external API",
        "description": (
            "Curated external surface for coding agents. Authenticate with a per-project "
            "API token (`Authorization: Bearer rvmctl_<pid>_<hex>`). Every operation here "
            "acts on the token's own project, as the token's owner. Admin/global/internal "
            "operations are intentionally excluded — use the web app for those."
        ),
    }
    return JSONResponse(spec)


# --- auth -------------------------------------------------------------------
@app.get("/api/v1/me", operation_id="whoami", tags=["auth"])
def whoami(user: User = Depends(me)):
    return user.model_dump()


@app.post("/api/v1/auth/logout", operation_id="logout", tags=["auth"])
def logout():
    # Forward-auth: identity + session live in Authentik. The SPA redirects to Authentik's
    # invalidation flow to actually sign out; this stays as a harmless no-op for the client.
    return {"ok": True}


# --- catalog ----------------------------------------------------------------
@app.get("/api/v1/catalog", operation_id="list_catalog", tags=["catalog"])
def list_catalog(user: User = Depends(me)):
    return [
        {"id": b.id, "name": b.name, "os": b.os, "agent": b.agent, "notes": b.notes}
        for b in ctl.catalog().bases
    ]


# --- /etc/hosts helper (name resolution for the stack) ----------------------
@app.get("/api/v1/hosts", operation_id="hosts_preview", tags=["hosts"])
def hosts_preview(user: User = Depends(me)):
    """The /etc/hosts lines the stack needs (auth./chat./llm./app.<domain> -> host IP,
    plus per-project names). DNS is the deployer's job; this is the paste-it convenience
    helper. Any logged-in user may read it. Returns {block, path, ip, domain}."""
    return ctl.hosts_preview()


@app.post("/api/v1/hosts/apply", operation_id="hosts_apply", tags=["hosts"])
def hosts_apply(user: User = Depends(admin_user)):
    """Write the managed block into THIS host's /etc/hosts (admin only). Needs the
    controller to run as root; on a permission error returns ok=false with a clear
    'needs root / paste manually' message (use GET /api/v1/hosts)."""
    return ctl.hosts_apply()


# --- projects ---------------------------------------------------------------
@app.get("/api/v1/projects", operation_id="list_projects", tags=["projects"])
def list_projects(request: Request, user: User = Depends(me)):
    # _accessible_ids applies BOTH the RBAC visibility filter (can_see_project) AND the
    # API-token single-project narrowing: a per-project token must never enumerate other
    # projects, even when its user is a global admin/owner. (list_instances already does
    # this; list_projects must match or a project-scoped token leaks the full project map.)
    ids = _accessible_ids(request, user)
    return [
        {"id": p.id, "groups": p.groups, "instances": len(p.instances)}
        for p in ctl.list_projects()
        if p.id in ids
    ]


@app.post("/api/v1/projects", operation_id="create_project", tags=["projects"])
def create_project(body: CreateProject, user: User = Depends(admin_user)):
    # FULL idempotent provision: registry + Authentik (groups/proxy-app/outpost) + OWUI
    # tool-server + wbc (auto) in one op, so a UI/REST create is complete — no longer a
    # registry-only stub that needs a later code/start to lazily wire Authentik.
    rep = ctl.provisioner.ensure(body.id, groups=body.groups, by=user.username)
    if rep.steps.get("registry", {}).get("ok") is False:
        # registry itself failed (e.g. already exists) → mirror the prior 400/409 behaviour.
        raise HTTPException(
            status_code=409, detail=rep.steps["registry"].get("error", "create failed")
        )
    ctl._audit(user.username, "create_project", body.id, created=rep.created)
    p = ctl.registry.get_project(body.id)
    # Response stays backward-compatible ({id, groups}) and additionally carries the
    # structured provision report so a caller can see exactly which steps ran.
    return {"id": p.id, "groups": p.groups, "provision": rep.as_dict()}


# --- admin provisioning surface (idempotent, structured) --------------------
# These are GLOBAL-admin only (admin_user — a project-scoped API token can NEVER pass,
# even if its owner has the owner role) and expose the multi-subsystem provisioner: provision a
# new/existing project to a fully-correct state, heal a half-provisioned one, and inspect
# which steps are done/missing. They make "setting up a project" one explicit, visible op.
def _member_specs(members: list[AddMember]):
    from .provision import MemberSpec

    return [
        MemberSpec(username=m.username, email=m.email, name=m.name, admin=m.as_admin)
        for m in members
    ]


@app.post("/api/v1/admin/provision", operation_id="admin_provision", tags=["admin"])
def admin_provision(body: ProvisionRequest, user: User = Depends(admin_user)):
    """Idempotently provision a project to a fully-correct state (registry + Authentik +
    OWUI tool-server + wbc + members) and return a structured ProvisionReport. Safe to
    repeat — a second call on the same project reports created:false with no errors."""
    rep = ctl.provisioner.ensure(
        body.id,
        groups=body.groups,
        members=_member_specs(body.members),
        wbc=body.wbc,
        by=user.username,
    )
    ctl._audit(user.username, "admin_provision", body.id, created=rep.created, errors=rep.errors)
    return rep.as_dict()


@app.post(
    "/api/v1/admin/projects/{pid}/reconcile", operation_id="admin_reconcile_project", tags=["admin"]
)
def admin_reconcile_project(pid: str, user: User = Depends(admin_user)):
    """Heal an EXISTING project: re-run every provisioning step idempotently (fixes a
    half-provisioned project — e.g. one created before Authentik wiring existed). 404 if
    the project does not exist."""
    proj = ctl.registry.projects.get(pid)
    if proj is None:
        raise HTTPException(status_code=404, detail="project not found")
    rep = ctl.provisioner.ensure(pid, groups=list(proj.groups), by=user.username)
    ctl._audit(user.username, "admin_reconcile_project", pid, errors=rep.errors)
    return rep.as_dict()


@app.get(
    "/api/v1/admin/projects/{pid}/provision-status",
    operation_id="admin_provision_status",
    tags=["admin"],
)
def admin_provision_status(pid: str, user: User = Depends(admin_user)):
    """Which provisioning steps are done/missing for a project — registry groups,
    Authentik groups + proxy-app + flows presence, OWUI tool-server connection, wbc,
    and members. Surfaces a half-provisioned project (e.g. Authentik flows-not-found)."""
    if pid not in ctl.registry.projects:
        raise HTTPException(status_code=404, detail="project not found")
    return ctl.provisioner.status(pid)


@app.post("/api/v1/projects/{pid}/owui/register", operation_id="owui_register", tags=["workspace"])
def owui_register(pid: str, user: User = Depends(admin_user)):
    """(Re)register this project's /mcp tool-server in OWUI + reload (admin). Run after
    the first OIDC login so the proj-<pid> group exists and the connection is group-scoped."""
    ctl.registry.get_project(pid)
    return ctl.owui.register_project(pid, restart=True)


@app.post("/api/v1/admin/owui/sync-roles", operation_id="owui_sync_roles", tags=["admin"])
def owui_sync_roles(user: User = Depends(admin_user)):
    """Promote OWUI users to the role their Authentik groups imply (admin). Runs
    automatically on a timer too; this is the on-demand trigger (works around OWUI #15551
    so OIDC researchers get a usable OWUI role without a manual DB promote)."""
    return owui_promote.sync_roles(config)


@app.post("/api/v1/admin/docker/cleanup", operation_id="docker_cleanup", tags=["admin"])
def docker_cleanup(dry_run: bool = False, user: User = Depends(admin_user)):
    """Reap orphaned per-project containers/networks/volumes/route-files + prune dangling
    images (admin). On-demand trigger for the same sweep the ``rvmc-docker-janitor`` timer
    runs daily; ``reap_project_containers`` already reaps a project on delete, this is the
    safety net for whatever slipped through.

    ``dry_run=true`` returns the EXACT same plan without removing anything. CONSERVATIVE:
    never touches the live stack (compose projects ``vmctl``/``pm``), named data volumes,
    the VMs, the rvmc service, containers younger than ~30 min, or ``*helper*``/``*mac9*``
    siblings. Returns the structured reclaim summary (see research/59)."""
    return ctl.docker_cleanup(dry_run=dry_run)


@app.get("/api/v1/projects/{pid}", operation_id="get_project", tags=["projects"])
def get_project(pid: str, user: User = Depends(me)):
    p = _access_project(pid, user)
    # Prefer the live collaborative-notes text if a CRDT doc exists (it may be ahead of
    # the registry mirror by up to the debounce window); fall back to the stored field.
    notes = ctl.notes.current_text(pid)
    if notes is None:
        notes = p.notes
    return {"id": p.id, "groups": p.groups, "notes": notes, "instances": ctl.list_instances(pid)}


# --- API tokens (research/36 + research/46): per-user/per-project revocable tokens.
# Originally minted to gate /mcp/<pid>/; now generalized to the **API token** that
# authenticates the project-scoped OpenAPI REST API for external coding agents (Claude
# Code / Cursor / any OpenAPI-aware SDK). The SAME minted token works for both surfaces.
# Project-RBAC-gated: a member manages their OWN project's tokens; admins/owner manage all.
class MintApiToken(BaseModel):
    label: str = ""
    scopes: list[str] | None = None  # default ["*"]; pass ["read-only"] for a read-only token


class ApiTokenRow(BaseModel):
    """A minted token, redacted (no hash/plaintext). The `token` field is present ONLY on
    the mint response — the plaintext is shown exactly once and never stored."""

    id: str
    pid: str
    username: str
    label: str = ""
    scopes: list[str] = ["*"]
    created: str | None = None
    last_used: str | None = None
    token: str | None = None  # plaintext — mint response only


class RevokedToken(BaseModel):
    revoked: str


def _mint_token(pid: str, body: MintApiToken, user: User) -> ApiTokenRow:
    _access_project(pid, user)
    scopes = body.scopes if body.scopes else ["*"]
    out = ctl.mcp_access_tokens.mint(pid, user.username, label=body.label, scopes=scopes)
    ctl._audit(
        user.username, "api_token_mint", pid, token_id=out["id"], label=body.label, scopes=scopes
    )
    return ApiTokenRow(**out)  # includes plaintext "token" — shown once


def _list_tokens(pid: str, user: User) -> list[ApiTokenRow]:
    _access_project(pid, user)
    only = None if auth.is_admin(user) else user.username
    return [ApiTokenRow(**r) for r in ctl.mcp_access_tokens.list(pid, username=only)]


def _revoke_token(pid: str, tid: str, user: User) -> RevokedToken:
    _access_project(pid, user)
    if not auth.is_admin(user):
        owned = {r["id"] for r in ctl.mcp_access_tokens.list(pid, username=user.username)}
        if tid not in owned:
            raise HTTPException(status_code=403, detail="not your token")
    row = ctl.mcp_access_tokens.revoke(pid, tid)
    if row is None:
        raise HTTPException(status_code=404, detail="token not found")
    ctl._audit(user.username, "api_token_revoke", pid, token_id=tid)
    return RevokedToken(revoked=tid)


# Canonical (current) route family: "API tokens".
@app.post(
    "/api/v1/projects/{pid}/api-tokens",
    operation_id="mint_api_token",
    tags=["api-tokens"],
    response_model=ApiTokenRow,
)
def mint_api_token(pid: str, body: MintApiToken, user: User = Depends(me)):
    """Mint a revocable API token for this project. The plaintext `token` is returned
    ONCE. Present it as `Authorization: Bearer <token>` to the REST API (and /mcp)."""
    return _mint_token(pid, body, user)


@app.get(
    "/api/v1/projects/{pid}/api-tokens",
    operation_id="list_api_tokens",
    tags=["api-tokens"],
    response_model=list[ApiTokenRow],
)
def list_api_tokens(pid: str, user: User = Depends(me)):
    """Redacted list of this project's API tokens. Members see their own; admins all."""
    return _list_tokens(pid, user)


@app.delete(
    "/api/v1/projects/{pid}/api-tokens/{tid}",
    operation_id="revoke_api_token",
    tags=["api-tokens"],
    response_model=RevokedToken,
)
def revoke_api_token(pid: str, tid: str, user: User = Depends(me)):
    """Revoke (delete) an API token. Members may only revoke their own; admins any."""
    return _revoke_token(pid, tid, user)


# Backward-compat aliases: the original /mcp-tokens routes the SPA + earlier clients use.
# Same store, same behaviour — kept so existing minted tokens + callers keep working.
@app.post(
    "/api/v1/projects/{pid}/mcp-tokens",
    operation_id="mint_mcp_token",
    tags=["api-tokens"],
    response_model=ApiTokenRow,
    include_in_schema=False,
)
def mint_mcp_token(pid: str, body: MintApiToken, user: User = Depends(me)):
    """Deprecated alias of mint_api_token (kept for backward compatibility)."""
    return _mint_token(pid, body, user)


@app.get(
    "/api/v1/projects/{pid}/mcp-tokens",
    operation_id="list_mcp_tokens",
    tags=["api-tokens"],
    response_model=list[ApiTokenRow],
    include_in_schema=False,
)
def list_mcp_tokens(pid: str, user: User = Depends(me)):
    """Deprecated alias of list_api_tokens (kept for backward compatibility)."""
    return _list_tokens(pid, user)


@app.delete(
    "/api/v1/projects/{pid}/mcp-tokens/{tid}",
    operation_id="revoke_mcp_token",
    tags=["api-tokens"],
    response_model=RevokedToken,
    include_in_schema=False,
)
def revoke_mcp_token(pid: str, tid: str, user: User = Depends(me)):
    """Deprecated alias of revoke_api_token (kept for backward compatibility)."""
    return _revoke_token(pid, tid, user)


@app.put("/api/v1/projects/{pid}/groups", operation_id="set_project_groups", tags=["projects"])
def set_project_groups(pid: str, body: ProjectGroups, user: User = Depends(admin_user)):
    p = ctl.registry.set_project_groups(pid, body.groups)
    return {"id": p.id, "groups": p.groups}


# --- delegated researcher onboarding (3-tier RBAC) -----------------------------
# An admin of a project can add researchers into THAT project (assigns them proj-<pid> +
# rvmc-users in Authentik, creating/inviting the user if new). Gated by _admin_project,
# so an admin cannot touch another project (403) — only a global admin/owner or an
# admin of THIS project passes. A researcher (plain member) is also 403.
@app.get("/api/v1/projects/{pid}/members", operation_id="list_members", tags=["projects"])
def list_members(pid: str, user: User = Depends(me)):
    """List this project's members + project-admins (read from Authentik). Visible to any
    member of the project; the onboarding action below is project-admin only."""
    _access_project(pid, user)
    return ctl.project_members(pid)


@app.post("/api/v1/projects/{pid}/members", operation_id="add_member", tags=["projects"])
def add_member(pid: str, body: AddMember, user: User = Depends(me)):
    """Onboard a user into this project: add them to ``proj-<pid>`` (+ ``rvmc-users``),
    or ``proj-<pid>-admin`` if ``as_admin``. Creates the Authentik user if new. The caller
    must be an admin OF THIS project (or global admin/owner) — an admin of a different
    project gets 403."""
    _admin_project(pid, user)
    if not (body.username or body.email):
        raise HTTPException(status_code=400, detail="username or email is required")
    uname = body.username or body.email.split("@", 1)[0]
    res = ctl.project_add_member(
        pid, username=uname, email=body.email, name=body.name, as_admin=body.as_admin
    )
    ctl._audit(
        user.username,
        "project_add_member",
        pid,
        target_user=uname,
        email=body.email,
        as_admin=body.as_admin,
        ok=res.get("ok"),
    )
    if not res.get("ok"):
        raise HTTPException(
            status_code=502,
            detail=f"onboarding failed: {res.get('reason') or res.get('detail') or res}",
        )
    # best-effort: promote the new user's OWUI role now (so they can use chat immediately)
    try:
        owui_promote.sync_roles(config)
    except Exception as e:
        logger.warning("owui sync after onboarding %s failed: %s", uname, e)
    return res


@app.delete(
    "/api/v1/projects/{pid}/members/{username}", operation_id="remove_member", tags=["projects"]
)
def remove_member(pid: str, username: str, user: User = Depends(me)):
    """Remove a user from this project (both the member and the admin group). Project-admin
    of this project (or global admin/owner) only."""
    _admin_project(pid, user)
    from urllib.parse import quote

    from .authentik import client_from_config

    ak = client_from_config(config)
    u = ak.find_user(username=username) or ak.find_user(email=username)
    if not u or "pk" not in u:
        raise HTTPException(status_code=404, detail="user not found")
    removed = []
    for gn in (auth.project_group(pid), auth.project_admin_group(pid)):
        g = ak.first("/api/v3/core/groups/?name=" + quote(gn))
        if g and ak.remove_user_from_group(g["pk"], u["pk"]):
            removed.append(gn)
    ctl._audit(user.username, "project_remove_member", pid, target_user=username, removed=removed)
    return {"ok": True, "username": username, "removed": removed}


@app.put("/api/v1/projects/{pid}/notes", operation_id="set_project_notes", tags=["projects"])
def set_project_notes(pid: str, body: ProjectNotes, user: User = Depends(me)):
    """Legacy whole-field save (kept for API clients / external agents). If a live
    collaborative-editing room is open, route the change THROUGH the CRDT doc so it
    merges + fans out to connected editors instead of being clobbered by the mirror;
    otherwise write the registry directly (the doc seeds from it next time it opens)."""
    _access_project(pid, user)
    if ctl.notes.set_text_via_room(pid, body.notes):
        ctl.registry.set_project_notes(pid, body.notes)
        return {"id": pid, "notes": body.notes}
    p = ctl.registry.set_project_notes(pid, body.notes)
    return {"id": p.id, "notes": p.notes}


@app.post("/api/v1/projects/{pid}/code/start", operation_id="code_start", tags=["workspace"])
def code_start(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.code_start(pid)


@app.post("/api/v1/projects/{pid}/code/stop", operation_id="code_stop", tags=["workspace"])
def code_stop(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.code_stop(pid)


@app.get("/api/v1/projects/{pid}/code/status", operation_id="code_status", tags=["workspace"])
def code_status(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.code_status(pid)


@app.get("/api/v1/projects/{pid}/authz", operation_id="project_authz", tags=["workspace"])
def project_authz(pid: str, user: User = Depends(me)):
    """Traefik forward-auth target for the per-project code-server / wbc routes. The
    caller's identity (dev cookie or Authentik forward headers) is forwarded here by
    Traefik; we answer 204 if they may access the project, else `me`/`_access_project`
    raise 401/403 — which Traefik returns to the client. This is where per-project
    access is actually enforced (the controller owns the project->group map)."""
    _access_project(pid, user)
    return Response(status_code=204)


# --- the drive manifest: identity + stage (research/68) -----------------------
class DriveIdentityBody(BaseModel):
    title: str | None = None
    artist: str | None = None
    received: str | None = None
    provenance: dict | None = None


@app.get("/api/v1/projects/{pid}/drive", operation_id="drive_get", tags=["workspace"])
def drive_get(pid: str, user: User = Depends(me)):
    """The artwork drive's manifest (identity, stage, analysis/helpers/exhibition
    summaries) — the project page's source of truth for the lifecycle."""
    _access_project(pid, user)
    d = ctl.drive(pid)
    if not d.exists:
        raise HTTPException(status_code=404, detail=f"no drive for {pid!r}")
    return d.load().model_dump()


@app.patch("/api/v1/projects/{pid}/drive", operation_id="drive_update_identity", tags=["workspace"])
def drive_update_identity(pid: str, body: DriveIdentityBody, user: User = Depends(me)):
    """Update the artwork's identity fields (title/artist/received/provenance)."""
    _access_project(pid, user)
    d = ctl.drive(pid)
    if not d.exists:
        raise HTTPException(status_code=404, detail=f"no drive for {pid!r}")
    m = d.load()
    for f in ("title", "artist", "received"):
        v = getattr(body, f)
        if v is not None:
            setattr(m.artwork, f, v)
    if body.provenance is not None:
        m.artwork.provenance = body.provenance
    d.save(m)
    return m.model_dump()


# --- artwork intake: the original bundle in <drive>/artwork/ (research/68) ----
@app.get("/api/v1/projects/{pid}/artwork", operation_id="artwork_list", tags=["workspace"])
def artwork_list(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return {"files": ctl.artwork_list(pid)}


@app.post("/api/v1/projects/{pid}/artwork", operation_id="artwork_add", tags=["workspace"])
async def artwork_add(pid: str, file: UploadFile = File(...), user: User = Depends(me)):
    """Upload the artwork's ORIGINAL bundle. Stored as-is, never modified; a name
    collision is refused (delete explicitly first). Streamed to disk under the
    files_max_mb cap — never buffer the whole file in RAM."""
    _access_project(pid, user)
    try:
        # The stream helper reads the upload and writes to disk synchronously; run it
        # in the threadpool so a large upload can't stall the whole event loop.
        return await run_in_threadpool(
            ctl.artwork_add_stream, pid, file.file, file.filename or "artwork.bin", user.username
        )
    except FileExistsError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=413, detail=str(e)) from e


@app.delete(
    "/api/v1/projects/{pid}/artwork/{name}", operation_id="artwork_delete", tags=["workspace"]
)
def artwork_delete(pid: str, name: str, user: User = Depends(me)):
    _access_project(pid, user)
    try:
        return ctl.artwork_delete(pid, name, by=user.username)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


# --- git save-points over the drive workspace (PLAN §9) -----------------------
class SavepointBody(BaseModel):
    label: str = ""


@app.get("/api/v1/projects/{pid}/savepoints", operation_id="savepoints_list", tags=["workspace"])
def savepoints_list(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return {"savepoints": ctl.savepoints.list(pid)}


@app.post("/api/v1/projects/{pid}/savepoints", operation_id="savepoint_create", tags=["workspace"])
def savepoint_create(pid: str, body: SavepointBody, user: User = Depends(me)):
    """Commit the workspace (plugin/notes/analysis/drive.yaml) as a save-point;
    records the instances' current VM snapshot ids alongside."""
    _access_project(pid, user)
    try:
        return ctl.savepoints.create(pid, body.label, by=user.username)
    except (KeyError, RuntimeError) as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.post(
    "/api/v1/projects/{pid}/savepoints/{commit}/restore",
    operation_id="savepoint_restore",
    tags=["workspace"],
)
def savepoint_restore(pid: str, commit: str, user: User = Depends(me)):
    """Restore the workspace files from a save-point (VM state untouched). The
    current state is auto-committed first as a safety net."""
    _access_project(pid, user)
    try:
        return ctl.savepoints.restore(pid, commit, by=user.username)
    except (KeyError, RuntimeError) as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


# --- stage 1: analysis (artwork-autopsy on the drive, research/68 §3.5) -------
# Project-member gated. start dispatches an autopsy job on the project's artwork
# bundle; status is drive-first (a written analysis/manifest.json == done even if
# the autopsy service restarted); report reads the deliverables off the drive.
@app.post(
    "/api/v1/projects/{pid}/analysis/start", operation_id="analysis_start", tags=["workspace"]
)
def analysis_start(pid: str, filename: str | None = None, user: User = Depends(me)):
    _access_project(pid, user)
    res = ctl.analysis.start(pid, filename=filename, by=user.username)
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("error"))
    return res


@app.get(
    "/api/v1/projects/{pid}/analysis/status", operation_id="analysis_status", tags=["workspace"]
)
def analysis_status(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.analysis.status(pid)


@app.post(
    "/api/v1/projects/{pid}/analysis/confirm", operation_id="analysis_confirm", tags=["workspace"]
)
def analysis_confirm(pid: str, user: User = Depends(me)):
    """STEP 1.5 proceed: the researcher confirms the paused analysis is the artwork (installers CAN
    be artworks) — autopsy resumes over the already-unpacked workspace."""
    _access_project(pid, user)
    res = ctl.analysis.confirm(pid, by=user.username)
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("error"))
    return res


@app.post(
    "/api/v1/projects/{pid}/analysis/cancel", operation_id="analysis_cancel", tags=["workspace"]
)
def analysis_cancel(pid: str, user: User = Depends(me)):
    """Cancel a running analysis (graceful partial) or decline a preflight pause (re-upload the
    artwork's own files, not the bundled runtime)."""
    _access_project(pid, user)
    res = ctl.analysis.cancel(pid, by=user.username)
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("error"))
    return res


@app.get(
    "/api/v1/projects/{pid}/analysis/report", operation_id="analysis_report", tags=["workspace"]
)
def analysis_report(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    try:
        return ctl.analysis.report(pid)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@app.get(
    "/api/v1/projects/{pid}/analysis/kb/{name}", operation_id="analysis_kb_doc", tags=["workspace"]
)
def analysis_kb_doc(pid: str, name: str, user: User = Depends(me)):
    """One rendered KB markdown doc from the drive's analysis/kb/."""
    _access_project(pid, user)
    try:
        return PlainTextResponse(ctl.analysis.kb_doc(pid, name), media_type="text/markdown")
    except KeyError:
        raise HTTPException(status_code=404, detail=f"kb doc {name!r} not found") from None


# --- helpers: stock the drive's helpers/ from the tools library (research/68 §3) --
@app.get("/api/v1/projects/{pid}/helpers", operation_id="helpers_list", tags=["workspace"])
def helpers_list(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return {"helpers": ctl.helpers.list(pid)}


@app.get(
    "/api/v1/projects/{pid}/helpers/suggestions",
    operation_id="helpers_suggestions",
    tags=["workspace"],
)
def helpers_suggestions(pid: str, user: User = Depends(me)):
    """The analysis' suggested runtimes with matching tools-library candidates."""
    _access_project(pid, user)
    return ctl.helpers.suggestions(pid)


@app.post(
    "/api/v1/projects/{pid}/helpers/resolve", operation_id="helpers_resolve", tags=["workspace"]
)
def helpers_resolve(pid: str, user: User = Depends(me)):
    """One-shot: copy the best candidate for every suggested runtime onto the drive."""
    _access_project(pid, user)
    return ctl.helpers.resolve_suggested(pid, by=user.username)


@app.post(
    "/api/v1/projects/{pid}/helpers/{tool_id}", operation_id="helpers_add", tags=["workspace"]
)
def helpers_add(pid: str, tool_id: str, user: User = Depends(me)):
    _access_project(pid, user)
    try:
        return ctl.helpers.add(pid, tool_id, by=user.username)
    except KeyError:
        raise HTTPException(
            status_code=404, detail=f"tool {tool_id!r} not in the library"
        ) from None
    except FileNotFoundError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.delete(
    "/api/v1/projects/{pid}/helpers/{tool_id}", operation_id="helpers_remove", tags=["workspace"]
)
def helpers_remove(pid: str, tool_id: str, user: User = Depends(me)):
    _access_project(pid, user)
    try:
        return ctl.helpers.remove(pid, tool_id, by=user.username)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


# --- stage 3: promotion -> <drive>/exhibition/ (research/29 + 68) --------------
class PromoteBody(BaseModel):
    plugin_id: str
    instance_id: str | None = None
    include_base: bool = False  # fat profile: ship the golden qcow2 too (GBs)
    include_archive: bool = False  # ship the wbc dead-internet archive


@app.post("/api/v1/projects/{pid}/promote", operation_id="promote", tags=["workspace"])
def promote(pid: str, body: PromoteBody, user: User = Depends(me)):
    """Export the finished plugin + its VM artifact as an exhibition bundle onto the
    drive (research/29 layout, thin profile by default). The VM must be stopped."""
    _access_project(pid, user)
    try:
        return ctl.promoter.promote(
            pid,
            body.plugin_id,
            instance_id=body.instance_id,
            include_base=body.include_base,
            include_archive=body.include_archive,
            by=user.username,
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.get("/api/v1/projects/{pid}/bundles", operation_id="list_bundles", tags=["workspace"])
def list_bundles(pid: str, user: User = Depends(me)):
    """Exhibition bundles on the drive, each with its checksum-verify summary.

    When an evmc-catalog is configured (``RVMC_CATALOG_URL``), each verified bundle
    also carries ``download_url`` — the catalog's baked, self-contained zip for a
    dedicated exhibition host. The catalog reads the same drive, so a just-promoted
    bundle is downloadable immediately (the in-system handoff)."""
    _access_project(pid, user)
    return {"bundles": ctl.promoter.bundles(pid, catalog_url=ctl.config.catalog_url)}


# --- per-project wayback-cache-proxy (enableable feature, research/24 §5.2) ---
# Project-member gated, matching the code-server endpoints. OFF by default;
# enabling brings up the per-project proxy+redis and persists the flag. The guest
# browser configures the returned `proxy` (wbc-project_<pid>:8888) as its HTTP(S) proxy.
@app.post("/api/v1/projects/{pid}/wbc/enable", operation_id="wbc_enable", tags=["workspace"])
def wbc_enable(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.wbc_enable(pid)


@app.post("/api/v1/projects/{pid}/wbc/disable", operation_id="wbc_disable", tags=["workspace"])
def wbc_disable(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.wbc_disable(pid)


@app.get("/api/v1/projects/{pid}/wbc/status", operation_id="wbc_status", tags=["workspace"])
def wbc_status(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.wbc_status(pid)


# --- wbc admin: config, WARC store, pre-spider (research/24 §5.2) -------------
# All project-access-gated like the enable/disable toggle. The conservator
# configures how a legacy artwork's dead web deps are served from archives.
@app.get("/api/v1/projects/{pid}/wbc/config", operation_id="wbc_get_config", tags=["workspace"])
def wbc_get_config(pid: str, user: User = Depends(me)):
    """Per-project wbc config: target date/year, throttle speed, access mode,
    live-fallback, and the ordered WARC list."""
    _access_project(pid, user)
    return ctl.wbc_get_config(pid)


@app.put("/api/v1/projects/{pid}/wbc/config", operation_id="wbc_set_config", tags=["workspace"])
def wbc_set_config(pid: str, body: WbcConfigBody, user: User = Depends(me)):
    """Set the snapshot date/year + period-accurate speed + access mode (questions
    2/3). Re-renders config.yaml and live-reloads the proxy if it's running."""
    _access_project(pid, user)
    try:
        return ctl.wbc_set_config(pid, **body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.get("/api/v1/projects/{pid}/wbc/warcs", operation_id="wbc_list_warcs", tags=["workspace"])
def wbc_list_warcs(pid: str, user: User = Depends(me)):
    """The project's WARC files, in resolution-priority order (question 1/3)."""
    _access_project(pid, user)
    return ctl.wbc_list_warcs(pid)


@app.post("/api/v1/projects/{pid}/wbc/warcs", operation_id="wbc_add_warc", tags=["workspace"])
async def wbc_add_warc(pid: str, file: UploadFile = File(...), user: User = Depends(me)):
    """Attach a WARC: lands in the project's WARC dir (mounted into pywb), which
    indexes + serves it ahead of the live Wayback fallback (question 1)."""
    _access_project(pid, user)
    data = await file.read()
    try:
        return ctl.wbc_add_warc(pid, file.filename or "archive.warc.gz", data, by=user.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.delete(
    "/api/v1/projects/{pid}/wbc/warcs/{wid}", operation_id="wbc_remove_warc", tags=["workspace"]
)
def wbc_remove_warc(pid: str, wid: str, user: User = Depends(me)):
    _access_project(pid, user)
    try:
        return {"removed": ctl.wbc_remove_warc(pid, wid)["id"]}
    except KeyError:
        raise HTTPException(status_code=404, detail="WARC not found") from None


@app.put(
    "/api/v1/projects/{pid}/wbc/warcs/order", operation_id="wbc_reorder_warcs", tags=["workspace"]
)
def wbc_reorder_warcs(pid: str, body: WbcOrderBody, user: User = Depends(me)):
    """Set which WARC wins for a URL — resolution order, highest priority first
    (question 3)."""
    _access_project(pid, user)
    return ctl.wbc_reorder_warcs(pid, body.order)


@app.post("/api/v1/projects/{pid}/wbc/spider", operation_id="wbc_spider", tags=["workspace"])
def wbc_spider(pid: str, body: WbcSpiderBody, user: User = Depends(me)):
    """Pre-crawl a URL into the project's curated cache ahead of the exhibition so
    the artwork's deps are captured before opening (question 4)."""
    _access_project(pid, user)
    try:
        return ctl.wbc_spider(pid, body.url, depth=body.depth, recrawl=body.recrawl)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.get(
    "/api/v1/projects/{pid}/wbc/spider/status", operation_id="wbc_spider_status", tags=["workspace"]
)
def wbc_spider_status(pid: str, user: User = Depends(me)):
    """Crawl progress + seeds + recent log lines (question 4)."""
    _access_project(pid, user)
    return ctl.wbc_spider_status(pid)


# === wbc system-wide auto-enable (admin) — research/24 §5.2 ===================
# Self-contained block (own bodies imported above) so it merges cleanly. Semantics:
# "auto-enable" means every project gets its OWN wbc instance enabled by default
# (per-project WARCs/config preserved) — NOT one shared stack-wide proxy, which
# would lose per-project WARC scoping. Admin-gated.
@app.get("/api/v1/admin/wbc/defaults", operation_id="wbc_get_global", tags=["admin"])
def wbc_get_global(user: User = Depends(admin_user)):
    """Read the stack-wide auto-enable flag + the defaults (target date/speed/access/
    live-fallback) that new auto-enabled projects inherit."""
    return ctl.wbc_get_global()


@app.put("/api/v1/admin/wbc/defaults", operation_id="wbc_set_global", tags=["admin"])
def wbc_set_global(body: WbcGlobalBody, user: User = Depends(admin_user)):
    """Set the auto-enable flag and/or the inherited defaults (PATCH-style). Persisted
    in state/wbc-global.json; affects projects created from now on."""
    try:
        return ctl.wbc_set_global(**body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.post("/api/v1/admin/wbc/enable-all", operation_id="wbc_enable_all", tags=["admin"])
def wbc_enable_all(user: User = Depends(admin_user)):
    """Backfill: enable the wbc for ALL existing projects (each its own instance).
    Best-effort per project; returns a per-project result list."""
    return {"results": ctl.wbc_enable_all()}


@app.post("/api/v1/admin/wbc/disable-all", operation_id="wbc_disable_all", tags=["admin"])
def wbc_disable_all(user: User = Depends(admin_user)):
    """Disable the wbc for ALL existing projects. Best-effort per project."""
    return {"results": ctl.wbc_disable_all()}


# ============================================================================
# === wbc guest-proxy auto-config (APPENDED BLOCK — wbc section) ==============
# Self-contained so it merges cleanly with concurrent OWUI/api.py work. Points a
# running guest's browser/system proxy at this project's wbc proxy. The guest is on
# libvirt's NAT bridge and CANNOT reach wbc-project_<pid> by docker DNS, so the proxy
# is published on the virbr0 gateway at a per-project host port (see rvmc/wbc.py
# guest_proxy_addr); these endpoints push that address into the guest via the agentbox.
# Project-member gated, matching the other wbc endpoints.
@app.post(
    "/api/v1/projects/{pid}/instances/{iid}/wbc/proxy/apply",
    operation_id="wbc_apply_guest_proxy",
    tags=["workspace"],
)
def wbc_apply_guest_proxy(pid: str, iid: str, user: User = Depends(me)):
    """Point the running guest's browser/system proxy at this project's wbc proxy
    (WinINET+WinHTTP on Windows, env/gsettings on Linux). Requires the in-guest
    agentbox to be reachable; 409 if wbc isn't enabled or the guest is unreachable."""
    _access_project(pid, user)
    inst = ctl.registry.get_instance(iid)
    if inst.project_id != pid:
        raise HTTPException(status_code=404, detail="instance not in project")
    return ctl.wbc_apply_guest_proxy(iid, by=user.username)


@app.post(
    "/api/v1/projects/{pid}/instances/{iid}/router/proxy/apply",
    operation_id="router_apply_guest_proxy",
    tags=["workspace"],
)
def router_apply_guest_proxy(pid: str, iid: str, user: User = Depends(me)):
    """Flip the running guest onto the FRONT-DOOR ROUTER (gateway:router_port) instead of
    wbc — the P2 cutover. The plugin is served in-process (method+body native). Reversible:
    call wbc/proxy/apply to point back at wbc."""
    _access_project(pid, user)
    inst = ctl.registry.get_instance(iid)
    if inst.project_id != pid:
        raise HTTPException(status_code=404, detail="instance not in project")
    return ctl.router_apply_guest_proxy(iid, by=user.username)


# --- guest HTTP outbound-poll rung (P3 §4.10) --------------------------------
# The guest (or its observer) dials these OUTBOUND when it can only reach the host
# outbound (a wedged vioser driver, an inbound-blocked guest). Token-authed, NOT the
# authentik/proxy-secret path: the guest bakes its poll token (== agent_tcp_token) and
# sends it on every request. The domain must be a live instance, so a stranger can't
# drain/forge another VM's queue by guessing a domain name.
def _poll_auth(domain: str, token: str) -> None:
    secret = config.agent_tcp_token
    if not secret:
        raise HTTPException(status_code=403, detail="poll rung disabled (no agent token set)")
    if not hmac.compare_digest(secret, token or ""):
        raise HTTPException(status_code=401, detail="bad poll token")
    if not any(i.domain_name == domain for i in ctl.registry.list_instances()):
        raise HTTPException(status_code=404, detail="unknown domain")


def _poll_auth_srcip(token: str) -> None:
    """Auth for the source-IP poll routes: a shared token is OPTIONAL (the guest is on an
    isolated per-project net and the host firewall only lets rvmc-p+ bridges reach the port,
    so source IP is the identity). If a token IS configured, it must match."""
    secret = config.agent_tcp_token
    if secret and not hmac.compare_digest(secret, token or ""):
        raise HTTPException(status_code=401, detail="bad poll token")


def _poll_domain(request: Request) -> str:
    domain = ctl.resolve_domain_by_ip(request.client.host if request.client else "")
    if domain is None:
        raise HTTPException(status_code=404, detail="unknown guest (source IP not mapped)")
    return domain


# NOTE: the literal `/agent/poll/*` routes MUST be registered BEFORE the `/agent/{domain}/*`
# routes below — FastAPI matches in registration order, so if `{domain}` came first it would
# capture the bakeable domain-less poll URL as domain="poll" and run _poll_auth (token
# required) instead of _poll_auth_srcip (token optional), 403-ing every RVMC_AGENT_POLL=1
# guest. Do not reorder. (Regression caught by a pre-bake poll-rescue wedge test, 2026-07-31.)
@app.get("/agent/poll/next", operation_id="agent_poll_next_srcip", tags=["agent-poll"])
def agent_poll_next_srcip(request: Request, token: str = "") -> Response:
    """Guest poll (FIXED domain-less URL): the host resolves the polling guest's domain from
    its SOURCE IP — the uniform outbound rung for a guest on an isolated per-project net (no
    per-clone URL/token). Returns the next pending command or 204."""
    _poll_auth_srcip(token)
    cmd = ctl.poll_queue.next(_poll_domain(request))
    if cmd is None:
        return Response(status_code=204)
    return JSONResponse(cmd)


@app.post("/agent/poll/result", operation_id="agent_poll_result_srcip", tags=["agent-poll"])
async def agent_poll_result_srcip(request: Request, token: str = "") -> dict:
    """Guest poll: post a command's result (source-IP-identified guest)."""
    _poll_auth_srcip(token)
    domain = _poll_domain(request)
    body = await request.json()
    req_id = body.get("req_id")
    if not req_id:
        raise HTTPException(status_code=400, detail="missing req_id")
    return {"accepted": ctl.poll_queue.put_result(domain, req_id, body.get("result"))}


@app.get("/agent/{domain}/next", operation_id="agent_poll_next", tags=["agent-poll"])
def agent_poll_next(domain: str, token: str = "") -> Response:
    """Guest poll: the next pending command for this domain, or 204 No Content."""
    _poll_auth(domain, token)
    cmd = ctl.poll_queue.next(domain)
    if cmd is None:
        return Response(status_code=204)
    return JSONResponse(cmd)


@app.post("/agent/{domain}/result", operation_id="agent_poll_result", tags=["agent-poll"])
async def agent_poll_result(domain: str, request: Request, token: str = "") -> dict:
    """Guest poll: post a command's result back to the host queue (wakes the waiter)."""
    _poll_auth(domain, token)
    body = await request.json()
    req_id = body.get("req_id")
    if not req_id:
        raise HTTPException(status_code=400, detail="missing req_id")
    return {"accepted": ctl.poll_queue.put_result(domain, req_id, body.get("result"))}


@app.post(
    "/api/v1/projects/{pid}/instances/{iid}/wbc/proxy/clear",
    operation_id="wbc_clear_guest_proxy",
    tags=["workspace"],
)
def wbc_clear_guest_proxy(pid: str, iid: str, user: User = Depends(me)):
    """Turn the guest's browser/system proxy back off (counterpart to apply)."""
    _access_project(pid, user)
    inst = ctl.registry.get_instance(iid)
    if inst.project_id != pid:
        raise HTTPException(status_code=404, detail="instance not in project")
    return ctl.wbc_clear_guest_proxy(iid, by=user.username)


@app.post(
    "/api/v1/projects/{pid}/instances/{iid}/wbc/ca/install",
    operation_id="wbc_install_guest_ca",
    tags=["workspace"],
)
def wbc_install_guest_ca(pid: str, iid: str, user: User = Depends(me)):
    """Install the project's MITM root CA into the guest's trust stores (Windows root
    store + Firefox enterprise-roots) so https through the wbc proxy validates with no
    cert warning. Normally done automatically on proxy-apply; this is the manual knob.
    409 if wbc isn't enabled, the CA isn't generated yet, or the guest is unreachable."""
    _access_project(pid, user)
    inst = ctl.registry.get_instance(iid)
    if inst.project_id != pid:
        raise HTTPException(status_code=404, detail="instance not in project")
    try:
        return ctl.wbc_install_guest_ca(iid, by=user.username)
    except (RuntimeError, ValueError) as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.get("/api/v1/projects/{pid}/wbc/ca.crt", operation_id="wbc_download_ca", tags=["workspace"])
def wbc_download_ca(pid: str, user: User = Depends(me)):
    """Download the project's MITM root CA (PEM) — for manual install on hosts the
    agentbox can't reach. 404 until the wbc stack has been brought up at least once."""
    _access_project(pid, user)
    pem = ctl.wbc.ca_cert_pem(pid)
    if not pem:
        raise HTTPException(status_code=404, detail="CA not generated yet")
    from fastapi.responses import Response

    return Response(
        content=pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="wbc-ca-{pid}.crt"'},
    )


# === end wbc guest-proxy auto-config block ==================================


# --- AI chat beside the VM (OWUI engine, project-scoped) --------------------
@app.get("/api/v1/projects/{pid}/chat/models", operation_id="chat_models", tags=["chat"])
def chat_models(pid: str, user: User = Depends(me)):
    """OWUI's model catalog (proxied). Empty list => AI not configured (no owui_url),
    which the UI renders as a graceful 'AI not configured' state. Project-access-gated."""
    _access_project(pid, user)
    return agent_chat.list_models(config)


@app.post("/api/v1/projects/{pid}/chat", operation_id="project_chat", tags=["chat"])
def project_chat(pid: str, body: ChatBody, user: User = Depends(me)):
    """Chat docked beside the project's VMs. Proxies to OWUI server-side with the
    project's MCP tool id so the agent can drive the VM, scoped to the caller's access.
    Degrades gracefully (never 500): when OWUI/owui_url is unset returns
    {configured:false} with a clear message. Optional body.instance_id focuses the VM
    the user is looking at."""
    _access_project(pid, user)
    return agent_chat.chat_project(
        config,
        ctl,
        user,
        pid,
        [m.model_dump() for m in body.messages],
        model=body.model,
        instance_id=body.instance_id,
    )


# --- persisted chats (real OWUI chat objects, per-user key) — research/27 -----
# These persist the panel's conversations as real OWUI chats owned by the REAL user
# (per-user OWUI key minted into webui.db), so (a) they show up in OWUI itself, (b) the
# panel can list/continue older chats, and (c) the tool loop forwards the real user to
# /mcp → require_project passes (the svc-403 fix). Project-access-gated like project_chat.


def _user_key(user: User) -> str:
    """The per-user OWUI key for this caller; falls back to the service key if the user
    has no OWUI account yet (degraded — chats won't be owned by them)."""
    key = ctl.owui_keys.key_for(user.username)
    if not key:
        raise HTTPException(
            status_code=503,
            detail=(
                "chat persistence unavailable: no OWUI API key for this user (log into the "
                "chat subdomain once so OWUI provisions your account) and no service key set"
            ),
        )
    return key


@app.get("/api/v1/projects/{pid}/chats", operation_id="list_chats", tags=["chat"])
def list_chats(pid: str, user: User = Depends(me)):
    """The caller's persisted chats for this project (selector data)."""
    _access_project(pid, user)
    if not config.owui_url:
        return []
    return ctl.owui_chats.list_chats(_user_key(user), pid)


@app.post("/api/v1/projects/{pid}/chats", operation_id="new_chat", tags=["chat"])
def new_chat(pid: str, body: NewChat, user: User = Depends(me)):
    """Create a fresh persisted chat (the panel's 'New chat' button)."""
    _access_project(pid, user)
    if not config.owui_url:
        raise HTTPException(status_code=503, detail="AI not configured (owui_url unset)")
    return ctl.owui_chats.new_chat(_user_key(user), pid, body.title, body.model)


@app.get("/api/v1/projects/{pid}/chats/{cid}", operation_id="get_chat", tags=["chat"])
def get_chat(pid: str, cid: str, user: User = Depends(me)):
    """Load a persisted chat (to continue it) — returns {id, title, messages[]}."""
    _access_project(pid, user)
    if not config.owui_url:
        raise HTTPException(status_code=503, detail="AI not configured (owui_url unset)")
    row = ctl.owui_chats.get_chat(_user_key(user), cid)
    return {
        "id": row.get("id", cid),
        "title": row.get("title", ""),
        "messages": ctl.owui_chats.thread_from_chat(row),
    }


@app.post(
    "/api/v1/projects/{pid}/chats/{cid}/message", operation_id="send_chat_message", tags=["chat"]
)
def send_chat_message(pid: str, cid: str, body: ChatTurn, user: User = Depends(me)):
    """Run one turn against the persisted chat: complete (model + project MCP tool loop,
    AS the real user) then persist the user+assistant turn into the OWUI chat object.
    Returns {reply, chat_id}."""
    _access_project(pid, user)
    if not config.owui_url:
        return dict(agent_chat._NOT_CONFIGURED, chat_id=cid)
    key = _user_key(user)
    sysmsg = agent_chat.project_sysmsg(ctl, user, pid, body.instance_id)
    # rebuild the thread from the stored chat so each request stays stateless client-side
    prior = ctl.owui_chats.thread_from_chat(ctl.owui_chats.get_chat(key, cid))
    messages = [*prior, {"role": "user", "content": body.content}]
    res = agent_chat._completions(
        config,
        sysmsg,
        messages,
        body.model,
        [agent_chat._project_tool_id(pid)],
        key=key,
    )
    reply = res.get("reply", "")
    if res.get("configured"):
        try:
            ctl.owui_chats.append_turn(key, cid, body.content, reply, res.get("model", body.model))
        except Exception as e:
            logger.warning("chat persist failed for %s: %s", cid, e)
    return {"reply": reply, "configured": res.get("configured", True), "chat_id": cid}


@app.delete("/api/v1/projects/{pid}/chats/{cid}", operation_id="delete_chat", tags=["chat"])
def delete_chat(pid: str, cid: str, user: User = Depends(me)):
    _access_project(pid, user)
    if not config.owui_url:
        raise HTTPException(status_code=503, detail="AI not configured (owui_url unset)")
    return {"deleted": ctl.owui_chats.delete_chat(_user_key(user), cid)}


# --- per-project file uploads + push-to-VM (research task 13) ----------------
# Project-access-gated for upload/list/push (the researcher runs the research workflow
# on their own project's VM). Delete is admin OR the original uploader.
@app.get("/api/v1/projects/{pid}/uploads", operation_id="list_uploads", tags=["uploads"])
def list_uploads(pid: str, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.list_uploads(pid)


@app.post("/api/v1/projects/{pid}/uploads", operation_id="add_upload", tags=["uploads"])
async def add_upload(pid: str, file: UploadFile = File(...), user: User = Depends(me)):
    _access_project(pid, user)
    # Stream the spooled upload to disk under the size cap — never buffer the whole file.
    # Offloaded to the threadpool so the synchronous read/write can't block the loop.
    try:
        return await run_in_threadpool(
            ctl.add_upload_stream, pid, file.file, file.filename or "file", user.username
        )
    except ValueError as e:
        raise HTTPException(status_code=413, detail=str(e)) from e


@app.delete("/api/v1/projects/{pid}/uploads/{uid}", operation_id="delete_upload", tags=["uploads"])
def delete_upload(pid: str, uid: str, user: User = Depends(me)):
    _access_project(pid, user)
    rec = ctl.get_upload(pid, uid)  # KeyError -> 404 if missing
    if not auth.is_admin(user) and rec.get("by") != user.username:
        raise HTTPException(
            status_code=403, detail="only the uploader or an admin may delete this file"
        )
    return {"deleted": ctl.delete_upload(pid, uid, by=user.username)["id"]}


@app.post("/api/v1/instances/{iid}/push-file", operation_id="push_file", tags=["uploads"])
def push_file(iid: str, body: PushFile, user: User = Depends(me)):
    """Push a stored project upload into the running guest at body.dest_path. The
    upload is resolved within the instance's own project; project-access-gated."""
    _access_instance(iid, user)
    return ctl.push_upload_to_guest(iid, body.upload_id, body.dest_path, by=user.username)


# --- host<->guest data-link (CD hack: universal RO host->guest) --------------
# Append-only block. A per-project shared folder surfaced to the guest as a CD-ROM:
# drop files -> rebuild ISO -> insert. Universal (XP/9x/legacy, no guest drivers).
# guest->host is the agent round-trip (pull). Project-access-gated like uploads.
class DataLinkPull(BaseModel):
    guest_path: str  # path inside the guest, e.g. C:\\temp\\out.txt
    name: str | None = None  # override host filename (default: guest basename)


@app.get("/api/v1/projects/{pid}/datalink", operation_id="datalink_list", tags=["datalink"])
def datalink_list(pid: str, user: User = Depends(me)):
    """The project's data-link folder: files + ISO build status (stale when the
    folder changed since the last build)."""
    _access_project(pid, user)
    return ctl.datalink_list(pid)


@app.post("/api/v1/projects/{pid}/datalink", operation_id="datalink_add", tags=["datalink"])
async def datalink_add(pid: str, file: UploadFile = File(...), user: User = Depends(me)):
    """Drop a file into the project's data-link folder (appears on the guest CD
    after the next build/attach). Streamed to disk under the files_max_mb cap —
    never buffer the whole file in RAM."""
    _access_project(pid, user)
    try:
        return await run_in_threadpool(
            ctl.datalink_add_stream, pid, file.file, file.filename or "file", user.username
        )
    except ValueError as e:
        raise HTTPException(status_code=413, detail=str(e)) from e


@app.delete(
    "/api/v1/projects/{pid}/datalink/{name}", operation_id="datalink_delete", tags=["datalink"]
)
def datalink_delete(pid: str, name: str, user: User = Depends(me)):
    _access_project(pid, user)
    return {"deleted": ctl.datalink_delete(pid, name, by=user.username)["name"]}


@app.get(
    "/api/v1/projects/{pid}/datalink/{name}/download",
    operation_id="datalink_download",
    tags=["datalink"],
)
def datalink_download(pid: str, name: str, user: User = Depends(me)):
    """Download a data-link file host-side (e.g. a file pulled out of the guest).
    Streamed off the drive (FileResponse) rather than buffered in memory."""
    _access_project(pid, user)
    try:
        path, dl_name = ctl.file_path(pid, "datalink", name)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    return FileResponse(
        path,
        filename=dl_name,
        media_type="application/octet-stream",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/v1/projects/{pid}/datalink/build", operation_id="datalink_build", tags=["datalink"])
def datalink_build(pid: str, force: bool = False, user: User = Depends(me)):
    """(Re)build the data-link folder into an ISO (no-op when unchanged)."""
    _access_project(pid, user)
    return ctl.datalink_build(pid, force=force, by=user.username)


@app.post(
    "/api/v1/instances/{iid}/datalink/attach", operation_id="datalink_attach", tags=["datalink"]
)
def datalink_attach(iid: str, force: bool = False, user: User = Depends(me)):
    """Build + insert the project's data-link ISO into this instance's CD-ROM."""
    _access_instance(iid, user)
    return ctl.datalink_attach(iid, force=force, by=user.username)


@app.post(
    "/api/v1/instances/{iid}/datalink/detach", operation_id="datalink_detach", tags=["datalink"]
)
def datalink_detach(iid: str, user: User = Depends(me)):
    """Eject the data-link CD from this instance."""
    _access_instance(iid, user)
    return ctl.datalink_detach(iid, by=user.username)


@app.post("/api/v1/instances/{iid}/datalink/pull", operation_id="datalink_pull", tags=["datalink"])
def datalink_pull(iid: str, body: DataLinkPull, user: User = Depends(me)):
    """guest->host: read a file from inside the guest (agentbox) into the project's
    data-link folder."""
    _access_instance(iid, user)
    return ctl.datalink_pull(iid, body.guest_path, body.name, by=user.username)


# --- unified file portal (research/69) ---------------------------------------
# ONE per-project/-instance view over the existing stores (uploads + datalink +
# artwork), each with a source badge, plus per-file download, push-to-VM and
# pull-from-VM. Everything is ON-BOX: pushes/pulls ride the local agent path, downloads
# stream off the local drive — nothing routes through the edge/tailnet. Reuses the same
# project RBAC / _access_instance as uploads+datalink; push-to-VM is admin-gated like
# guest_run (writing into a running guest is a privileged action).
@app.get("/api/v1/projects/{pid}/files", operation_id="list_files", tags=["files"])
def list_files(pid: str, user: User = Depends(me)):
    """Unified project file list (uploads + datalink + artwork) with source badges."""
    _access_project(pid, user)
    return ctl.list_files(pid)


@app.post("/api/v1/projects/{pid}/files", operation_id="add_file", tags=["files"])
async def add_file(pid: str, file: UploadFile = File(...), user: User = Depends(me)):
    """Upload a file into the project (lands in the uploads store). Streamed to disk
    under the files_max_mb cap."""
    _access_project(pid, user)
    try:
        return await run_in_threadpool(
            ctl.add_upload_stream, pid, file.file, file.filename or "file", user.username
        )
    except ValueError as e:
        raise HTTPException(status_code=413, detail=str(e)) from e


@app.get(
    "/api/v1/projects/{pid}/files/{source}/{key}/download",
    operation_id="download_file",
    tags=["files"],
)
def download_file(pid: str, source: str, key: str, user: User = Depends(me)):
    """Download any project file (upload/datalink/artwork), streamed off the drive."""
    _access_project(pid, user)
    try:
        path, dl_name = ctl.file_path(pid, source, key)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    return FileResponse(
        path,
        filename=dl_name,
        media_type="application/octet-stream",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/v1/instances/{iid}/files/push", operation_id="push_file_to_guest", tags=["files"])
def push_file_to_guest(iid: str, body: PushProjectFile, user: User = Depends(me)):
    """Push any project file into the running guest at body.dest_path. Admin-gated like
    guest_run — writing into a live guest is privileged. Needs the in-guest agent."""
    _admin_instance(iid, user)
    ctl.require_cap(iid, Capability.AGENT)
    try:
        return ctl.push_file_to_guest(iid, body.source, body.key, body.dest_path, by=user.username)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@app.post("/api/v1/instances/{iid}/files/pull", operation_id="pull_file_from_guest", tags=["files"])
def pull_file_from_guest(iid: str, body: DataLinkPull, user: User = Depends(me)):
    """Pull a file out of the guest into the project's data-link folder (source=guest),
    where it shows up in the unified file list. Chunked over the on-box agent path."""
    _access_instance(iid, user)
    return ctl.datalink_pull(iid, body.guest_path, body.name, by=user.username)


@app.delete("/api/v1/projects/{pid}", operation_id="delete_project", tags=["projects"])
def delete_project(pid: str, purge: bool = False, user: User = Depends(me)):
    """Delete a project: destroy its instances + registry entry, then best-effort
    Authentik + OWUI + container/network/route cleanup (mirror of the create→
    provisioner path). See Controller.delete_project, which reaps the per-project
    containers/networks/route-files the controller spawned (research/59).

    ``?purge=true`` ALSO wipes the project's on-disk data — the datalink folder, the
    code-server plugin workspace (the researcher's deliverable), saved captures, the
    generated compose/code-config, and the wbc WARCs/CA. Without it that data is kept."""
    _admin_project(pid, user)  # global admin/owner OR an admin of THIS project
    return ctl.delete_project(pid, purge=purge, by=user.username)


# --- instances --------------------------------------------------------------
@app.post("/api/v1/projects/{pid}/instances", operation_id="start_instance", tags=["instances"])
def start_instance(pid: str, body: StartInstance, user: User = Depends(me)):
    _access_project(pid, user)
    return ctl.instance_view(ctl.start_instance(pid, body.base_id))


@app.get("/api/v1/instances", operation_id="list_instances", tags=["instances"])
def list_instances(request: Request, project: str | None = None, user: User = Depends(me)):
    ids = _accessible_ids(request, user)
    return [r for r in ctl.list_instances(project) if r["project"] in ids]


@app.get("/api/v1/instances/{iid}", operation_id="get_instance", tags=["instances"])
def get_instance(iid: str, user: User = Depends(me)):
    inst = _access_instance(iid, user)
    return ctl.instance_view(inst)


@app.get(
    "/api/v1/instances/{iid}/capabilities", operation_id="instance_capabilities", tags=["instances"]
)
def instance_capabilities(iid: str, user: User = Depends(me)):
    """Per-guest-OS capabilities for this instance (research/32). Returns
    {id, os, guest_os, capabilities[], log_sources[]} so the UI can gate
    agent-/event-log-/proxy-dependent controls per OS. Also present inline on
    GET /instances/{iid} (instance_view)."""
    _access_instance(iid, user)
    return ctl.capabilities_view(iid)


@app.post("/api/v1/instances/{iid}/power", operation_id="power_instance", tags=["instances"])
def power_instance(iid: str, body: PowerAction, user: User = Depends(me)):
    inst = _access_instance(iid, user)
    if body.action == "reset" and not auth.is_project_admin(
        user, ctl.registry.get_project(inst.project_id)
    ):
        raise HTTPException(status_code=403, detail="hard reset is project-admin only")
    ctl.power_action(iid, body.action)
    return ctl.instance_view(ctl.registry.get_instance(iid))


@app.post("/api/v1/instances/{iid}/qmp-backstop", operation_id="qmp_backstop", tags=["instances"])
def qmp_backstop(iid: str, body: QmpBackstop, user: User = Depends(me)):
    """Drive the guest via the hypervisor (screendump/sendkey/reset) when the in-guest agent
    is fully wedged/down — the ultimate rung, independent of every agent transport. The
    destructive `reset` needs project-admin (like a hard power reset)."""
    inst = _access_instance(iid, user)
    if body.action == "reset" and not auth.is_project_admin(
        user, ctl.registry.get_project(inst.project_id)
    ):
        raise HTTPException(status_code=403, detail="qmp reset is project-admin only")
    return ctl.qmp_backstop(iid, body.action, keys=body.keys, confirm=body.confirm)


@app.post("/api/v1/instances/{iid}/rename", operation_id="rename_instance", tags=["instances"])
def rename_instance(iid: str, body: RenameInstance, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.rename_instance(iid, body.name, by=user.username)
    return ctl.instance_view(ctl.registry.get_instance(iid))


@app.delete("/api/v1/instances/{iid}", operation_id="destroy_instance", tags=["instances"])
def destroy_instance(iid: str, user: User = Depends(me)):
    _admin_instance(iid, user)
    ctl.destroy_instance(iid)
    return {"destroyed": iid}


@app.post("/api/v1/instances/{iid}/send-key", operation_id="send_key", tags=["instances"])
def send_key(iid: str, body: SendKeys, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.send_key(iid, body.keys)
    return {"sent": body.keys}


# --- in-guest agent (agentbox) ---
class GuestRun(BaseModel):
    command: str
    timeout: int = 30


@app.get("/api/v1/instances/{iid}/guest", operation_id="guest_status", tags=["guest"])
def guest_status(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.guest_status(iid)


@app.post("/api/v1/instances/{iid}/guest/run", operation_id="guest_run", tags=["guest"])
def guest_run(iid: str, body: GuestRun, user: User = Depends(me)):
    # RBAC: project-admin (or global admin/owner) of THIS instance's project.
    _admin_instance(iid, user)
    # research/32: guest-run needs the in-guest agent (Mac OS 9 / agentless guests
    # return a clear 422 instead of an obscure transport error).
    ctl.require_cap(iid, Capability.AGENT)
    return ctl.guest_call(
        iid, "run_shell", _timeout=body.timeout + 5, command=body.command, timeout=body.timeout
    )


@app.get(
    "/api/v1/instances/{iid}/guest/screenshot", operation_id="guest_screenshot", tags=["guest"]
)
def guest_screenshot(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    data, mime = ctl.guest_screenshot(iid)
    return RawResponse(content=data, media_type=mime, headers={"Cache-Control": "no-store"})


# --- domain XML (advanced, admin-only) ---
class XmlBody(BaseModel):
    xml: str


@app.get("/api/v1/instances/{iid}/xml", operation_id="get_domain_xml", tags=["advanced"])
def get_domain_xml(iid: str, user: User = Depends(me)):
    _admin_instance(iid, user)
    return {"xml": ctl.get_xml(iid)}


@app.put("/api/v1/instances/{iid}/xml", operation_id="set_domain_xml", tags=["advanced"])
def set_domain_xml(iid: str, body: XmlBody, user: User = Depends(me)):
    _admin_instance(iid, user)
    ctl.set_xml(iid, body.xml, by=user.username)
    return {"ok": True, "note": "applies on next boot/restart"}


@app.post("/api/v1/instances/{iid}/xml/revert", operation_id="revert_domain_xml", tags=["advanced"])
def revert_domain_xml(iid: str, user: User = Depends(me)):
    _admin_instance(iid, user)
    ctl.revert_xml(iid, by=user.username)
    return {"ok": True}


# --- CD / ISO (fakeCD) ---
@app.get("/api/v1/isos", operation_id="list_isos", tags=["media"])
def list_isos(user: User = Depends(me)):
    return ctl.list_isos()


@app.post("/api/v1/instances/{iid}/cdrom/insert", operation_id="insert_cd", tags=["media"])
def insert_cd(iid: str, body: IsoInsert, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.insert_cd(iid, body.iso)
    return {"inserted": body.iso}


@app.post("/api/v1/instances/{iid}/cdrom/eject", operation_id="eject_cd", tags=["media"])
def eject_cd(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.eject_cd(iid)
    return {"ejected": True}


# --- tools box (file database) ---
@app.get("/api/v1/tools", operation_id="list_tools", tags=["tools"])
def list_tools(
    os: str | None = None,
    q: str | None = None,
    os_exact: str | None = None,
    runtime: str | None = None,
    kind: str | None = None,
    stage: str | None = None,
    present: bool | None = None,
    user: User = Depends(me),
):
    """List + search/filter tools-box artifacts. All params are optional and ANDed.

    ?os=<value> filters to artifacts usable on a guest whose base os is <value>
    (matched against each tool's os_compat: contains <os>, contains "any", or is
    empty/unclassified -> kept). Use a label from the OS taxonomy (windows-xp,
    windows-7, linux, mac-os-x, any, ...). The other filters are exact except q:
      q        free-text over id / name / notes (case-insensitive substring)
      os_exact exact legacy `os` label (winxp / win98 / macos9 / linux / cross)
      runtime  flash / java / drivers / tweak / ...
      kind     installer / iso / driver / archive
      stage    base / art
      present  true = only files on disk; false = catalogued-but-missing"""
    return ctl.list_tools(
        os, q=q, os_exact=os_exact, runtime=runtime, kind=kind, stage=stage, present=present
    )


# --- tools-box CRUD (admin-gated; mutating the shared library is privileged) ---
@app.post("/api/v1/tools", operation_id="add_tool", tags=["tools"])
async def add_tool(
    file: UploadFile = File(...),
    id: str = Form(...),
    name: str = Form(...),
    os: str = Form(...),
    runtime: str = Form(...),
    version: str = Form(...),
    variant: str = Form(""),
    kind: str = Form("installer"),
    source: str = Form(""),
    license: str = Form(""),
    stage: str = Form("art"),
    notes: str = Form(""),
    os_compat: str = Form(""),  # comma-separated OS_TAXONOMY labels
    # provenance: where it came from, who found it, and the verification proof
    source_page: str = Form(""),
    download_url: str = Form(""),
    found_by: str = Form(""),
    found_via: str = Form(""),
    verified: bool = Form(False),
    verify_evidence: str = Form(""),
    # enrichment first-slice (research/65); list fields are comma-separated
    category: str = Form(""),
    tool_class: str = Form(""),
    vendor: str = Form(""),
    browser_integration: str = Form(""),
    install_mode: str = Form(""),
    scan_status: str = Form(""),
    description_short: str = Form(""),
    handles_mime: str = Form(""),
    handles_ext: str = Form(""),
    implements_spec: str = Form(""),
    requires_browser: str = Form(""),
    known_cves: str = Form(""),
    user: User = Depends(admin_user),
):
    """Upload a binary into the tools box and catalog it (sha256-verified). Admin only.
    os_compat is a comma-separated list of taxonomy labels (windows-xp,any,...).
    Provenance (source_page/download_url/found_by/found_via/verified/verify_evidence)
    is stored on the entry and seeds its history. Enrichment fields (category, handles_*,
    …) are optional; list fields are comma-separated."""
    import os as _os
    import tempfile

    data = await file.read()

    def _csv(s):
        return [x.strip() for x in s.split(",") if x.strip()]

    compat = _csv(os_compat)
    extra = {
        "category": category,
        "tool_class": tool_class,
        "vendor": vendor,
        "browser_integration": browser_integration,
        "install_mode": install_mode,
        "scan_status": scan_status or "unscanned",
        "description_short": description_short,
        "handles_mime": _csv(handles_mime),
        "handles_ext": _csv(handles_ext),
        "implements_spec": _csv(implements_spec),
        "requires_browser": _csv(requires_browser),
        "known_cves": _csv(known_cves),
    }
    extra = {k: v for k, v in extra.items() if v not in ("", [])}
    # Stage the upload under its real basename (add_file uses src.name as the on-disk
    # filename) inside a throwaway dir, so no temp prefix leaks into the catalog.
    staging = tempfile.mkdtemp(prefix="tool-upload-")
    tmp_path = _os.path.join(staging, _os.path.basename(file.filename or "upload"))
    with open(tmp_path, "wb") as fh:
        fh.write(data)
    return ctl.add_tool_file(
        tmp_path,
        by=user.username,
        id=id,
        name=name,
        os=os,
        runtime=runtime,
        version=version,
        variant=variant,
        kind=kind,
        source=source,
        license=license,
        stage=stage,
        notes=notes,
        os_compat=compat,
        source_page=source_page,
        download_url=download_url,
        found_by=found_by,
        found_via=found_via,
        verified=verified,
        verify_evidence=verify_evidence,
        extra=extra,
    )


@app.get("/api/v1/tools/fakecd", operation_id="list_fakecds", tags=["tools"])
def list_fakecds(user: User = Depends(me)):
    """Built fakeCDs (name, size, contents, built_at) — insert from a VM's media card."""
    return ctl.list_fakecds()


@app.get("/api/v1/tools/fakecd/{name}", operation_id="get_fakecd", tags=["tools"])
def get_fakecd(name: str, user: User = Depends(me)):
    """Inspect one fakeCD: its contents (tool/file/size) and build metadata."""
    return ctl.get_fakecd(name)


@app.get("/api/v1/tools/{tool_id}", operation_id="get_tool", tags=["tools"])
def get_tool(tool_id: str, user: User = Depends(me)):
    """Full record for one tool, including its provenance history (the metadata viewer)."""
    try:
        return ctl.get_tool(tool_id)
    except KeyError:
        raise HTTPException(404, f"no such tool: {tool_id}") from None


class ToolPatch(BaseModel):
    name: str | None = None
    os: str | None = None
    runtime: str | None = None
    version: str | None = None
    variant: str | None = None
    kind: str | None = None
    source: str | None = None
    license: str | None = None
    stage: str | None = None
    notes: str | None = None
    present: bool | None = None
    os_compat: list[str] | None = None
    # provenance (file-identity id/path/size/sha256 stay locked server-side)
    source_page: str | None = None
    download_url: str | None = None
    found_by: str | None = None
    found_via: str | None = None
    verified: bool | None = None
    verify_evidence: str | None = None
    # enrichment first-slice (research/65)
    category: str | None = None
    tool_class: str | None = None
    vendor: str | None = None
    browser_integration: str | None = None
    install_mode: str | None = None
    scan_status: str | None = None
    network_required: bool | None = None
    description_short: str | None = None
    enrichment_status: str | None = None
    handles_mime: list[str] | None = None
    handles_ext: list[str] | None = None
    implements_spec: list[str] | None = None
    requires_browser: list[str] | None = None
    known_cves: list[str] | None = None
    relations: list[dict] | None = None


@app.patch("/api/v1/tools/{tool_id}", operation_id="update_tool", tags=["tools"])
def update_tool(tool_id: str, body: ToolPatch, user: User = Depends(admin_user)):
    """Edit a tool's metadata (not its file/sha). Admin only. Only set fields apply.
    Records an `edited` provenance event naming the changed fields."""
    try:
        return ctl.update_tool(tool_id, by=user.username, **body.model_dump(exclude_none=True))
    except KeyError:
        raise HTTPException(404, f"no such tool: {tool_id}") from None


class ToolEvent(BaseModel):
    action: str = "note"  # note | reverified | relocated | …
    note: str = ""


@app.post("/api/v1/tools/{tool_id}/events", operation_id="add_tool_event", tags=["tools"])
def add_tool_event(tool_id: str, body: ToolEvent, user: User = Depends(admin_user)):
    """Append a free-form provenance event to a tool's history (e.g. a re-verification
    note or a relocation). Admin only."""
    try:
        return ctl.add_tool_event(tool_id, by=user.username, action=body.action, note=body.note)
    except KeyError:
        raise HTTPException(404, f"no such tool: {tool_id}") from None


@app.delete("/api/v1/tools/{tool_id}", operation_id="delete_tool", tags=["tools"])
def delete_tool(tool_id: str, remove_file: bool = False, user: User = Depends(admin_user)):
    """Remove a catalog entry. ?remove_file=true also unlinks the binary. Admin only."""
    return ctl.delete_tool(tool_id, by=user.username, remove_file=remove_file)


# --- fakeCD lifecycle (build from multiselect / list / inspect / insert / delete) ---
class FakeCD(BaseModel):
    name: str
    tool_ids: list[str]


@app.post("/api/v1/tools/fakecd", operation_id="build_fakecd", tags=["tools"])
def build_fakecd(body: FakeCD, user: User = Depends(admin_user)):
    """Pack the multiselected tool_ids into a named, insertable fakeCD ISO. Admin only."""
    return {"iso": ctl.build_fakecd_from_tools(body.name, body.tool_ids, by=user.username)}


@app.delete("/api/v1/tools/fakecd/{name}", operation_id="delete_fakecd", tags=["tools"])
def delete_fakecd(name: str, user: User = Depends(admin_user)):
    """Delete a built fakeCD ISO + its metadata. Admin only."""
    return ctl.delete_fakecd(name, by=user.username)


# --- settings (admin only to change) ---------------------------------------
@app.get("/api/v1/instances/{iid}/settings", operation_id="get_settings", tags=["settings"])
def get_settings(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.get_settings(iid)


@app.put("/api/v1/instances/{iid}/settings", operation_id="set_settings", tags=["settings"])
def set_settings(iid: str, body: Settings, user: User = Depends(me)):
    _admin_instance(iid, user)
    ctl.set_settings(iid, **body.model_dump(exclude_none=True))
    return ctl.get_settings(iid)


# === friendly VM hardware form (researcher-facing) ============================
# Append-only block. The friendly common-settings form is usable by project
# members (it's part of the conservation workflow) for the SAFE knobs below;
# the raw-XML edit (GET/PUT /xml) stays admin/owner-only as the "Advanced"
# escape hatch, and destructive ops are unchanged. RBAC note: PUT /hardware is
# member-scoped via _access_instance — adjust to admin_user if you'd rather keep
# hardware edits admin-only.
class Hardware(BaseModel):
    memory_mb: int | None = None
    vcpus: int | None = None
    display_model: str | None = None  # qxl | vga | cirrus | virtio
    video_ram_kib: int | None = None
    net_model: str | None = None  # rtl8139 | e1000 | pcnet | ne2k_pci | virtio | none
    sound_model: str | None = None  # none | ac97 | ich6 | sb16 | es1370 | pcspk
    boot: str | None = None  # hd | cdrom
    usb_tablet: bool | None = None
    autostart: bool | None = None
    machine: str | None = None  # pc-i440fx | q35


@app.get("/api/v1/instances/{iid}/hardware", operation_id="get_hardware", tags=["hardware"])
def get_hardware(iid: str, user: User = Depends(me)):
    """Friendly VM hardware (parsed from the domain XML) for the common-settings
    form: memory, vCPUs, display adapter + video RAM, NIC model, sound card, boot
    device, USB tablet, autostart, machine type. Readable by project members."""
    _access_instance(iid, user)
    return ctl.get_hardware(iid)


@app.put("/api/v1/instances/{iid}/hardware", operation_id="set_hardware", tags=["hardware"])
def set_hardware(iid: str, body: Hardware, user: User = Depends(me)):
    """Apply the friendly hardware knobs (members allowed — part of the
    conservation workflow). Edits only those XML elements + autostart; reports
    which changes apply now vs. need a shutdown (NIC/sound/machine/display)."""
    _access_instance(iid, user)
    return ctl.set_hardware(iid, body.model_dump(exclude_none=True), by=user.username)


@app.get("/api/v1/instances/{iid}/domain.xml", operation_id="export_domain_xml", tags=["hardware"])
def export_domain_xml(iid: str, user: User = Depends(me)):
    """Download the raw domain XML (read-only export; members allowed). The raw
    XML *editor* stays admin-only — see GET/PUT /instances/{iid}/xml."""
    _access_instance(iid, user)
    xml, fname = ctl.export_domain_xml(iid)
    return RawResponse(
        content=xml,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# --- screen -----------------------------------------------------------------
@app.get("/api/v1/instances/{iid}/screenshot", operation_id="screenshot", tags=["screen"])
def screenshot(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return RawResponse(
        content=ctl.screenshot(iid), media_type="image/png", headers={"Cache-Control": "no-store"}
    )


class PointerInput(BaseModel):
    dx: int = 0
    dy: int = 0
    click: str | None = None  # left | right | middle | double


class AbsPointer(BaseModel):
    x: int
    y: int
    click: str | None = None  # None=move only | click/left | double


@app.post("/api/v1/instances/{iid}/input", operation_id="pointer_input", tags=["screen"])
def pointer_input(iid: str, body: PointerInput, user: User = Depends(me)):
    """Relative pointer control (move/click) via QMP — drives the on-screen pointer-pad
    + keyboard-nav for guests whose noVNC mouse is unusable (e.g. Mac OS 9)."""
    _access_instance(iid, user)
    return ctl.pointer_input(iid, dx=body.dx, dy=body.dy, click=body.click)


@app.post("/api/v1/instances/{iid}/pointer", operation_id="pointer_abs", tags=["screen"])
def pointer_abs(iid: str, body: AbsPointer, user: User = Depends(me)):
    """ABSOLUTE pointer move (+ optional click) at framebuffer pixel (x, y) over the
    guest's real VNC pointer channel — the out-of-band see-act-verify input primitive
    (target read off a screendump). Needs an absolute-pointer driver in the guest (Mac
    OS 9: the USB Tablet INIT); otherwise use /input (relative)."""
    _access_instance(iid, user)
    return ctl.pointer_abs(iid, x=body.x, y=body.y, click=body.click)


@app.get("/api/v1/instances/{iid}/vnc", operation_id="vnc_info", tags=["screen"])
def vnc_info(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.vnc_info(iid)


class Resolution(BaseModel):
    width: int
    height: int


@app.get("/api/v1/instances/{iid}/resolutions", operation_id="list_resolutions", tags=["screen"])
def list_resolutions(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.list_resolutions(iid)


@app.post("/api/v1/instances/{iid}/resolution", operation_id="set_resolution", tags=["screen"])
def set_resolution(iid: str, body: Resolution, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.set_resolution(iid, body.width, body.height)


# --- snapshots (delete = admin) --------------------------------------------
@app.get("/api/v1/instances/{iid}/snapshots", operation_id="list_snapshots", tags=["snapshots"])
def list_snapshots(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.snapshot_list(iid)


@app.post("/api/v1/instances/{iid}/snapshots", operation_id="create_snapshot", tags=["snapshots"])
def create_snapshot(iid: str, body: SnapshotCreate, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.snapshot_create(iid, body.name)
    return {"created": body.name}


@app.post(
    "/api/v1/instances/{iid}/snapshots/{name}/revert",
    operation_id="revert_snapshot",
    tags=["snapshots"],
)
def revert_snapshot(iid: str, name: str, user: User = Depends(me)):
    _access_instance(iid, user)
    ctl.snapshot_revert(iid, name)
    return {"reverted": name}


@app.delete(
    "/api/v1/instances/{iid}/snapshots/{name}", operation_id="delete_snapshot", tags=["snapshots"]
)
def delete_snapshot(iid: str, name: str, user: User = Depends(me)):
    _admin_instance(iid, user)
    ctl.snapshot_delete(iid, name)
    return {"deleted": name}


# --- network (read for all with access) ------------------------------------
@app.get("/api/v1/instances/{iid}/capture", operation_id="capture_status", tags=["network"])
def capture_status(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.capture_status(iid)


@app.post("/api/v1/instances/{iid}/capture/start", operation_id="capture_start", tags=["network"])
def capture_start(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.capture_start(iid)


@app.post("/api/v1/instances/{iid}/capture/stop", operation_id="capture_stop", tags=["network"])
def capture_stop(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.capture_stop(iid)


@app.get("/api/v1/instances/{iid}/capture/recent", operation_id="capture_recent", tags=["network"])
def capture_recent(iid: str, count: int = 100, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.capture_recent(iid, count)


@app.get("/api/v1/instances/{iid}/capture/search", operation_id="capture_search", tags=["network"])
def capture_search(iid: str, filter: str, count: int = 200, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.monitor.search(iid, filter, count)


# --- capture_summary (research/31): digest of HTTP/DNS/TLS-SNI + other ------
@app.get(
    "/api/v1/instances/{iid}/capture/summary", operation_id="capture_summary", tags=["network"]
)
def capture_summary(iid: str, max_items: int = 50, user: User = Depends(me)):
    """What does this artwork try to reach? Compact AI/conservation digest of the
    captured traffic; capture_search remains for raw-packet drill-down."""
    _access_instance(iid, user)
    return ctl.capture_summary(iid, max_items)


# --- capture transactions: properly-bound HTTP request<->response view ------
@app.get(
    "/api/v1/instances/{iid}/capture/transactions",
    operation_id="capture_transactions",
    tags=["network"],
)
def capture_transactions(
    iid: str, max_items: int = 200, bodies: bool = True, user: User = Depends(me)
):
    """Devtools-style HTTP transactions for the network monitor's Requests view:
    each response bound to its request by tshark's http.request_in (keep-alive
    safe), with headers, body previews and wbc/archive markers."""
    _access_instance(iid, user)
    return ctl.capture_transactions(iid, max_items, bodies)


# --- plugins ----------------------------------------------------------------
@app.get("/api/v1/plugins", operation_id="list_plugins", tags=["plugins"])
def list_plugins(user: User = Depends(me)):
    return [
        {"id": p.manifest.id, "name": p.manifest.name, "version": p.manifest.version}
        for p in plugins.loaded
    ]


@app.post("/api/v1/plugins/reload", operation_id="reload_plugins", tags=["plugins"])
def api_reload_plugins(user: User = Depends(admin_user)):
    return reload_plugins()


@app.get("/api/v1/plugins/state", operation_id="plugins_state", tags=["plugins"])
def plugins_state(user: User = Depends(me)):
    return plugins.get_state()


def _plugin_web_response(body):
    if body is None:
        raise HTTPException(status_code=404, detail="not found")
    if isinstance(body, (bytes, bytearray)):
        return RawResponse(content=bytes(body))
    return RawResponse(content=str(body), media_type="text/html")


def _plugin_request_response(resp):
    """Shape a PluginResponse (from serve_request) into the wire RawResponse."""
    content = resp.body if isinstance(resp.body, (bytes, bytearray)) else str(resp.body)
    return RawResponse(content=content, media_type=resp.content_type, status_code=resp.status)


def _is_guest_origin(request: Request) -> bool:
    """True iff the request's source IP is inside one of ``config.guest_network_cidrs`` — a
    libvirt guest on the virbr0 bridge (192.168.122.0/24 by default). Such a guest (Flash/
    Director artwork) hits the plugin request-handler directly on :8000 and cannot do auth."""
    client = request.client
    if not client or not client.host:
        return False
    try:
        ip = ipaddress.ip_address(client.host)
    except ValueError:
        return False
    for cidr in config.guest_network_cidrs:
        try:
            if ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


@app.api_route("/_plugin/{pid}/{path:path}", methods=["GET", "POST"], include_in_schema=False)
async def serve_plugin_internal(pid: str, path: str, request: Request):
    """Serve a project's backend-shim plugin request-handler to rvmc's OWN guest proxy — the
    plugin-first chain's ``local`` backend (wbc.py) points here via host.docker.internal:8000/_plugin
    /<pid>. NO auth by design: it serves ONLY ``serve_request`` — the artwork's PUBLIC backend, the
    exact bytes the guest gets — never ``serve_web``/operator state. A tenant container that reaches
    it obtains only public backend data (news/images), so no privilege is exposed. Tries the project's
    bound registry first, then the global one (a globally-installed shim)."""
    preq = PluginRequest(
        method=request.method,
        path=path,
        query=dict(request.query_params),
        headers=dict(request.headers),
        body=await request.body(),
    )
    resp = _project_registry(pid).serve_request(preq)
    if resp is None:
        resp = plugins.serve_request(preq)
    if resp is None:
        raise HTTPException(status_code=404, detail="no plugin backend handler")
    return _plugin_request_response(resp)


@app.api_route("/plugins/{path:path}", methods=["GET", "POST"], include_in_schema=False)
async def serve_plugin(path: str, request: Request):
    """Serve plugin content with a guest-vs-operator origin split (security hardening).

    /plugins/<pid>/<rest> -> the project's BOUND registry (the authored-plugin path); anything
    else -> the global registry. First try a REQUEST handler (query-param backend — e.g. an
    artwork's xml.php?m=&q= contract), then fall back to the path-only web handler (UI). One
    route so we don't depend on Starlette path:path ordering.

    Origin gate:
      * TRUSTED (behind the Traefik hop, X-RVMC-Proxy matches): resolve the operator identity
        and, for a project-scoped path, enforce the project access check (403 if not
        permitted). Then dispatch request-handler -> web as before.
      * GUEST (source IP on the libvirt guest bridge): allow ONLY the backend request-handler
        (the artwork data API); no plugin UI/state — a non-handler path is 404, never
        serve_web.
      * Otherwise (no secret, not a guest origin — e.g. a tenant container at 172.x): 401."""
    head, _, rest = path.partition("/")
    scoped = head in project_plugins and rest
    reg = project_plugins[head] if scoped else plugins
    subpath = rest if scoped else path
    preq = PluginRequest(
        method=request.method,
        path=subpath,
        query=dict(request.query_params),
        headers=dict(request.headers),
        body=await request.body(),
    )

    if auth._proxy_ok(request.headers, config):
        # Trusted operator: authenticate + gate a project-scoped path against project access.
        user = me(request)
        if head in project_plugins:
            _access_project(head, user)  # 403 if this operator can't see the project
        resp = reg.serve_request(preq)
        if resp is not None:
            return _plugin_request_response(resp)
        if request.method != "GET":
            raise HTTPException(status_code=404, detail="not found")
        return _plugin_web_response(reg.serve_web(subpath))

    if _is_guest_origin(request):
        # Unauthenticated artwork guest: backend request-handler ONLY, never the plugin UI.
        resp = reg.serve_request(preq)
        if resp is None:
            raise HTTPException(status_code=404, detail="not found")
        return _plugin_request_response(resp)

    # No trusted-proxy secret and not a guest origin (tenant container / external): reject.
    raise HTTPException(status_code=401, detail="untrusted origin")


# === per-project conservation plugins: author + bind (the workbench deliverable) ===
# The same loop the AI runs over MCP, exposed to the SPA (project-access-gated). Files
# are authored in spawner.plugins_dir(pid) (== code-server's workspace); plugin_bind
# loads them into the project's registry; list/state let the author TEST what they built.
class PluginFileBody(BaseModel):
    path: str  # relative to the project's plugin workspace, e.g. plugin.py
    content: str


class PluginScaffoldBody(BaseModel):
    name: str


@app.get("/api/v1/plugins/spec", operation_id="plugin_spec", tags=["plugins"])
def plugin_spec(user: User = Depends(me)):
    """The self-describing plugin contract (manifest schema + registry register_* methods
    with signatures + dir layout). Write a plugin exactly to this; it loads in either
    controller. Any logged-in user may read it."""
    return ctl.plugin_spec()


@app.get("/api/v1/projects/{pid}/plugins", operation_id="list_project_plugins", tags=["plugins"])
def list_project_plugins(pid: str, user: User = Depends(me)):
    """Plugins currently BOUND (loaded + served) for this project."""
    _access_project(pid, user)
    return [
        {"id": p.manifest.id, "name": p.manifest.name, "version": p.manifest.version}
        for p in _project_registry(pid).loaded
    ]


@app.get("/api/v1/projects/{pid}/plugins/files", operation_id="list_plugin_files", tags=["plugins"])
def list_plugin_files(pid: str, user: User = Depends(me)):
    """Every file in the project's plugin workspace (relative path + size)."""
    _access_project(pid, user)
    return ctl.list_plugin_files(pid)


@app.get("/api/v1/projects/{pid}/plugins/file", operation_id="read_plugin_file", tags=["plugins"])
def read_plugin_file(pid: str, path: str, user: User = Depends(me)):
    """Read one file (?path=...) from the project's plugin workspace (utf-8)."""
    _access_project(pid, user)
    return ctl.read_plugin_file(pid, path)


@app.put("/api/v1/projects/{pid}/plugins/file", operation_id="write_plugin_file", tags=["plugins"])
def write_plugin_file(pid: str, body: PluginFileBody, user: User = Depends(me)):
    """Create/overwrite a file (manifest.yaml / plugin.py / web/*) in the project's
    plugin workspace. Rejects path escapes. Then call plugin/bind to load it."""
    _access_project(pid, user)
    return ctl.write_plugin_file(pid, body.path, body.content, by=user.username)


@app.post(
    "/api/v1/projects/{pid}/plugins/scaffold", operation_id="scaffold_plugin", tags=["plugins"]
)
def scaffold_plugin(pid: str, body: PluginScaffoldBody, user: User = Depends(me)):
    """Drop a working plugin skeleton into the project's workspace."""
    _access_project(pid, user)
    try:
        return ctl.plugin_scaffold(pid, body.name, by=user.username)
    except FileExistsError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.post("/api/v1/projects/{pid}/plugins/bind", operation_id="bind_plugins", tags=["plugins"])
def bind_plugins(pid: str, user: User = Depends(me)):
    """BIND: load/refresh the project's plugin(s) into the controller + serve them. The
    missing step that makes an authored plugin live. Returns loaded ids + errors/tracebacks."""
    _access_project(pid, user)
    return bind_project_plugins(pid)


@app.get(
    "/api/v1/projects/{pid}/plugins/state", operation_id="project_plugins_state", tags=["plugins"]
)
def project_plugins_state(pid: str, user: User = Depends(me)):
    """Aggregated state-provider output of THIS project's bound plugins (test what you built).
    Bound plugin web content is served at /plugins/<pid>/<path> (see serve_plugin)."""
    _access_project(pid, user)
    return _project_registry(pid).get_state()


# === log viewer =============================================================
# Host-side logs (the libvirt/qemu domain log + the project's container logs) and
# the guest's Windows event logs (System/Application/Security via the agent). All
# project-gated (_access_instance). Append-only block — see the "log viewer" task.
@app.get("/api/v1/instances/{iid}/logs", operation_id="instance_logs", tags=["logs"])
def instance_logs(iid: str, source: str = "qemu", lines: int = 200, user: User = Depends(me)):
    """Host-side logs for an instance. source=qemu -> the libvirt/qemu domain log
    tail; source=containers -> the project's container logs (code-server + the wbc
    stack if enabled). Returns {source, domain, project, logs:[{name, text}]}."""
    _access_instance(iid, user)
    try:
        return ctl.instance_logs(iid, source=source, lines=lines)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.get("/api/v1/instances/{iid}/guest/eventlog", operation_id="guest_event_log", tags=["logs"])
def guest_event_log(iid: str, log: str = "System", count: int = 50, user: User = Depends(me)):
    """The guest's Windows event log (log=System|Application|Security), most-recent
    `count` entries with level/time/source/event_id/message. Read via the in-guest
    agent; works XP..Win7+."""
    _access_instance(iid, user)
    return ctl.guest_event_log(iid, log=log, count=count)


# ============================================================================
# === MEDIA CAPTURE + STREAMING (APPENDED BLOCK — media section) ==============
# Save screenshots to the project, record the VM screen (webm/mp4), and stream
# the VM's audio to the browser over a websocket. Backend in controller.py
# (MEDIA CAPTURE block) + rvmc/media_capture.py. Registered BEFORE the SPA
# catch-all route so these paths resolve.
# ============================================================================
from fastapi import WebSocket, WebSocketDisconnect  # noqa: E402
from fastapi.responses import FileResponse as _FileResponse  # noqa: E402


def _dl(path, media_type: str):
    if path is None:
        raise HTTPException(status_code=404, detail="not found")
    return _FileResponse(
        str(path),
        media_type=media_type,
        filename=path.name,
        headers={"Content-Disposition": f'attachment; filename="{path.name}"'},
    )


# --- screenshots (save / list / download / delete) --------------------------
@app.post("/api/v1/instances/{iid}/screenshot/save", operation_id="screenshot_save", tags=["media"])
def screenshot_save(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.screenshot_save(iid, by=user.username)


@app.get("/api/v1/instances/{iid}/screenshots", operation_id="list_screenshots", tags=["media"])
def list_screenshots(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.screenshot_list(iid)


@app.get(
    "/api/v1/instances/{iid}/screenshots/{name}", operation_id="download_screenshot", tags=["media"]
)
def download_screenshot(iid: str, name: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return _dl(ctl.screenshot_path(iid, name), "image/png")


@app.delete(
    "/api/v1/instances/{iid}/screenshots/{name}", operation_id="delete_screenshot", tags=["media"]
)
def delete_screenshot(iid: str, name: str, user: User = Depends(me)):
    _access_instance(iid, user)
    if not ctl.screenshot_delete(iid, name, by=user.username):
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True}


class PeriodicBody(BaseModel):
    interval: float = 30.0


@app.get(
    "/api/v1/instances/{iid}/screenshot/periodic",
    operation_id="screenshot_periodic_status",
    tags=["media"],
)
def screenshot_periodic_status(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.screenshot_periodic_status(iid)


@app.post(
    "/api/v1/instances/{iid}/screenshot/periodic/start",
    operation_id="screenshot_periodic_start",
    tags=["media"],
)
def screenshot_periodic_start(
    iid: str, body: PeriodicBody = PeriodicBody(), user: User = Depends(me)
):
    _access_instance(iid, user)
    return ctl.screenshot_periodic_start(iid, interval=body.interval, by=user.username)


@app.post(
    "/api/v1/instances/{iid}/screenshot/periodic/stop",
    operation_id="screenshot_periodic_stop",
    tags=["media"],
)
def screenshot_periodic_stop(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.screenshot_periodic_stop(iid, by=user.username)


# --- screen recording -------------------------------------------------------
class RecordBody(BaseModel):
    fps: int = 10
    format: str = "webm"  # webm | mp4


@app.get("/api/v1/instances/{iid}/record", operation_id="record_status", tags=["media"])
def record_status(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.record_status(iid)


@app.post("/api/v1/instances/{iid}/record/start", operation_id="record_start", tags=["media"])
def record_start(iid: str, body: RecordBody = RecordBody(), user: User = Depends(me)):
    _access_instance(iid, user)
    try:
        return ctl.record_start(iid, fps=body.fps, fmt=body.format, by=user.username)
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e


@app.post("/api/v1/instances/{iid}/record/stop", operation_id="record_stop", tags=["media"])
def record_stop(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.record_stop(iid, by=user.username)


@app.get("/api/v1/instances/{iid}/recordings", operation_id="list_recordings", tags=["media"])
def list_recordings(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.recording_list(iid)


@app.get(
    "/api/v1/instances/{iid}/recordings/{name}", operation_id="download_recording", tags=["media"]
)
def download_recording(iid: str, name: str, user: User = Depends(me)):
    _access_instance(iid, user)
    path = ctl.recording_path(iid, name)
    media = "video/webm" if name.endswith(".webm") else "video/mp4"
    return _dl(path, media)


@app.delete(
    "/api/v1/instances/{iid}/recordings/{name}", operation_id="delete_recording", tags=["media"]
)
def delete_recording(iid: str, name: str, user: User = Depends(me)):
    _access_instance(iid, user)
    if not ctl.recording_delete(iid, name, by=user.username):
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True}


# --- audio streaming --------------------------------------------------------
@app.get("/api/v1/instances/{iid}/audio", operation_id="audio_status", tags=["media"])
def audio_status(iid: str, user: User = Depends(me)):
    _access_instance(iid, user)
    return ctl.audio_status(iid)


class AudioCaptureBody(BaseModel):
    enable: bool = True
    sound_model: str = "ich6"  # none | ac97 | ich6 | sb16 | es1370


@app.post("/api/v1/instances/{iid}/audio/capture", operation_id="set_audio_capture", tags=["media"])
def set_audio_capture(
    iid: str, body: AudioCaptureBody = AudioCaptureBody(), user: User = Depends(me)
):
    """Define the VM with a host-capturable PipeWire audiodev + sound card (project-admin;
    applies on next boot). Needed before audio can be streamed to the browser."""
    _admin_instance(iid, user)
    try:
        return ctl.set_audio_capture(
            iid, enable=body.enable, sound_model=body.sound_model, by=user.username
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.websocket("/ws/instances/{iid}/audio")
async def audio_stream(ws: WebSocket, iid: str):
    """Live VM audio as a WebM/Opus byte stream (Web Audio / MediaSource in the
    browser plays it). Auth: the same dev-cookie / forward-auth headers the REST
    side uses (WebSocket exposes .headers + .cookies). One ffmpeg per VM, fanned
    out to all subscribers; stops when the last listener leaves."""
    import asyncio as _asyncio

    try:
        user = auth.current_user(ws, config)
        inst = ctl.registry.get_instance(iid)
        auth.require_project(user, ctl.registry.get_project(inst.project_id))
    except Exception:
        await ws.close(code=4403)
        return
    streamer = ctl.audio_streamer(iid)
    if streamer is None:
        await ws.close(code=4404)
        return
    await ws.accept()
    q: _asyncio.Queue[bytes] = _asyncio.Queue(maxsize=256)
    loop = _asyncio.get_event_loop()

    class _Bridge:  # thread -> asyncio queue
        def put_nowait(self, chunk: bytes) -> None:
            loop.call_soon_threadsafe(lambda: q.put_nowait(chunk) if not q.full() else None)

    bridge = _Bridge()
    try:
        streamer.subscribe(bridge)
        while True:
            chunk = await q.get()
            await ws.send_bytes(chunk)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        streamer.unsubscribe(bridge)


# --- collaborative Notes (Yjs CRDT over WebSocket) --------------------------
@app.websocket("/ws/projects/{pid}/notes")
async def notes_sync(ws: WebSocket, pid: str):
    """Live, multi-user-safe per-project Notes. Speaks the standard y-protocols sync
    wire format (the same one ``y-websocket`` uses) so the browser binds an unmodified
    Yjs ``Y.Text`` to it; concurrent edits merge as a CRDT (no last-write-wins). Auth is
    the SAME forward-auth / project-scope gate the REST side uses: a member of
    ``proj-<pid>`` (or a project/global admin) may edit; anyone else is closed 4403."""
    try:
        user = auth.current_user(ws, config)
        auth.require_project(user, ctl.registry.get_project(pid))
    except Exception:
        await ws.close(code=4403)
        return
    await ws.accept()
    room = await ctl.notes.room(pid)
    room.add(ws)
    try:
        # Kick off the handshake: send our state vector so the client replies with the
        # state we are missing (and the server's SyncStep2 reply seeds the client).
        await ws.send_bytes(room.initial_sync())
        while True:
            data = await ws.receive_bytes()
            await room.handle(ws, data)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        room.remove(ws)
        await ctl.notes.drop_if_empty(pid)


# === end media capture + streaming block ====================================


# ============================================================================
# === BUG REPORTS (APPENDED BLOCK — "Report a problem", research/35 v1) =======
# Researcher-facing submit (any logged-in user) + admin-only read. The SPA sends the
# context + the breadcrumb TRAIL (route changes / actions / API calls+responses)
# + the chat transcript + client errors; the controller enriches with the backend
# snapshot (rvmc journal / container / agentbox logs via instance_logs) + a VM
# screenshot (ctl.screenshot), then stores it under state/bugs/<id>/. Registered
# BEFORE the SPA catch-all so these paths resolve.
# ============================================================================
class BugTrailEntry(BaseModel):
    t: float  # client epoch ms when recorded
    kind: str  # "route" | "action" | "api" | "error"
    label: str = ""  # human summary, e.g. "GET /api/v1/.../chat -> 400"
    detail: dict | None = None  # method/url/status/error/body-preview etc.


class BugReportBody(BaseModel):
    # context the SPA fills in (server overrides user/role from the auth identity)
    project: str = ""
    instance: str = ""
    route: str = ""  # current SPA route/view, e.g. /projects/demo/vm/28c667
    app_version: str = ""
    client_ts: str = ""  # client-local timestamp string
    title: str = ""  # short summary (optional)
    note: str = ""  # free-text "what happened" (optional)
    trail: list[BugTrailEntry] = []  # the breadcrumb ring-buffer (how they got here)
    chat: list[ChatMessage] = []  # the current chat panel transcript (incl. error replies)
    client_errors: list[dict] = []  # console errors + failed requests the SPA collected


@app.post("/api/v1/bug-reports", operation_id="report_bug", tags=["bugs"])
def report_bug(body: BugReportBody, request: Request, user: User = Depends(me)):
    """File a "Report a problem" bundle. Any logged-in user may submit. The caller's
    identity (user+role) is taken from auth, NOT the body. If an instance is given the
    caller must have project access to it (so a researcher can't snapshot a VM they can't
    see). The controller enriches the bundle server-side with the rvmc/container/agentbox
    logs + a VM screenshot, then stores it. Returns {id} (the full bundle is admin-read)."""
    project_id = body.project or None
    instance_id = body.instance or None
    # access check: validate the instance/project belongs to someone the caller can see
    # An API token is project-scoped; the body-supplied ids must not cross that boundary (this
    # route has no {pid}/{iid} path param, so me()'s central scope check can't see them). Enforce
    # against BOTH the instance's OWN project and the body project id — a project-A token must not
    # snapshot a project-B instance even when it also sends an in-scope project=A.
    if instance_id:
        inst = _access_instance(instance_id, user)
        _enforce_token_scope(request, inst.project_id)
        project_id = project_id or inst.project_id
    elif project_id:
        _access_project(project_id, user)
    _enforce_token_scope(request, project_id)
    context = {
        "user": user.username,
        "role": user.role,
        "groups": user.groups,
        "project": project_id,
        "instance": instance_id,
        "route": body.route,
        "app_version": body.app_version or app.version,
        "client_ts": body.client_ts,
        "server_ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
    }
    report = ctl.create_bug_report(
        context=context,
        trail=[e.model_dump() for e in body.trail],
        chat=[m.model_dump() for m in body.chat],
        client_errors=body.client_errors,
        title=body.title,
        note=body.note,
        by=user.username,
    )
    return {"id": report["id"], "created_at": report.get("created_at")}


@app.get("/api/v1/bug-reports", operation_id="list_bug_reports", tags=["bugs"])
def list_bug_reports(user: User = Depends(admin_user)):
    """List filed bug reports, newest first (admin only). Returns the lightweight
    index rows; load one with GET /bug-reports/{id} for the full bundle."""
    return ctl.list_bug_reports()


@app.get("/api/v1/bug-reports/{rid}", operation_id="get_bug_report", tags=["bugs"])
def get_bug_report(rid: str, user: User = Depends(admin_user)):
    """The full bug-report bundle (context + trail + chat + client errors + the
    backend log snapshot + screenshot filename). Admin only."""
    return ctl.get_bug_report(rid)


@app.get(
    "/api/v1/bug-reports/{rid}/screenshot", operation_id="bug_report_screenshot", tags=["bugs"]
)
def bug_report_screenshot(rid: str, user: User = Depends(admin_user)):
    """The VM screenshot captured when the report was filed (PNG). Admin only."""
    ctl.get_bug_report(rid)  # KeyError -> 404 if the report is missing
    path = ctl.bug_screenshot_path(rid)
    if path is None:
        raise HTTPException(status_code=404, detail="no screenshot captured for this report")
    return _FileResponse(str(path), media_type="image/png", headers={"Cache-Control": "no-store"})


# === end bug reports block ==================================================


# --- MCP (mounted) ----------------------------------------------------------
def _build_mcp(pid: str | None = None):
    """Global (pid=None) or project-scoped MCP — tools live in rvmc.mcp_tools."""
    from .mcp_tools import build_mcp

    return build_mcp(ctl, pid)


def _legacy_inline_mcp():  # superseded by rvmc.mcp_tools.build_mcp; kept dormant
    from mcp.server.fastmcp import FastMCP

    m = FastMCP("rvmc", stateless_http=True)

    def _result(resp: dict) -> dict:
        """The ``result`` payload of a guest JSON-RPC response — what these MCP tools
        return. ``guest_call`` is statically typed ``dict`` so ``.get`` widens to
        ``dict | None``; the guest protocol always carries a dict result here."""
        return resp.get("result")  # type: ignore[return-value]

    @m.tool()
    def list_catalog() -> list:
        """List available base images."""
        return [
            {"id": b.id, "name": b.name, "os": b.os, "agent": b.agent} for b in ctl.catalog().bases
        ]

    @m.tool()
    def list_instances(project: str = "") -> list:
        """List VM instances (project='' = all you can see)."""
        return ctl.list_instances(project or None)

    @m.tool()
    def start_vm(project: str, base: str) -> dict:
        """Clone a base into a project and boot it."""
        return ctl.instance_view(ctl.start_instance(project, base))

    @m.tool()
    def power_vm(instance_id: str, action: str) -> dict:
        """Power action: start|stop|shutdown|restart|reset."""
        ctl.power_action(instance_id, action)
        return ctl.instance_view(ctl.registry.get_instance(instance_id))

    @m.tool()
    def create_snapshot(instance_id: str, name: str) -> dict:
        ctl.snapshot_create(instance_id, name)
        return {"created": name}

    @m.tool()
    def revert_snapshot(instance_id: str, name: str) -> dict:
        ctl.snapshot_revert(instance_id, name)
        return {"reverted": name}

    @m.tool()
    def capture_start(instance_id: str) -> dict:
        """Start capturing a VM's network traffic."""
        return ctl.capture_start(instance_id)

    @m.tool()
    def capture_recent(instance_id: str, count: int = 100) -> list:
        """Read the latest captured packets."""
        return ctl.capture_recent(instance_id, count)

    @m.tool()
    def capture_search(instance_id: str, display_filter: str, count: int = 200) -> list:
        """Catch specific traffic via a tshark display filter (http, dns, ip.addr==…)."""
        return ctl.monitor.search(instance_id, display_filter, count)

    # --- capture_summary (research/31) ---
    @m.tool()
    def capture_summary(instance_id: str, max_items: int = 50) -> dict:
        """Digest of the VM's captured traffic answering 'what does this artwork
        try to reach?' — http/dns/tls_sni/other/conversations/counts. Cheap summary
        of the existing capture; use capture_search to drill into raw packets."""
        return ctl.capture_summary(instance_id, max_items)

    # --- capture_transactions: properly-bound HTTP req<->resp ---
    @m.tool()
    def capture_transactions(instance_id: str, max_items: int = 200, bodies: bool = True) -> dict:
        """Properly-bound HTTP transactions from the capture: each response paired
        to its request via tshark's http.request_in link (correct under HTTP
        keep-alive/pipelining, unlike a tcp.stream guess). Each transaction has
        request {method,host,url,headers}, response {status,reason,content_type,
        length,headers,body_preview} and an archive marker if the wbc proxy
        served it. Use to see exactly what came back per request."""
        return ctl.capture_transactions(instance_id, max_items, bodies)

    @m.tool()
    def send_key(instance_id: str, keys: str) -> dict:
        """Send hypervisor keystrokes to the guest (space-separated KEY_* names),
        e.g. 'KEY_ESC' or 'KEY_LEFTCTRL KEY_LEFTALT KEY_DELETE'. Dismiss dialogs etc."""
        names = keys.split()
        ctl.send_key(instance_id, names)
        return {"sent": names}

    @m.tool()
    def screenshot(instance_id: str):
        """A PNG screenshot of the VM screen (look at what the guest is showing)."""
        from mcp.server.fastmcp import Image

        return Image(data=ctl.screenshot(instance_id), format="png")

    @m.tool()
    def list_isos() -> list:
        """List ISO images available to insert as a CD."""
        return ctl.list_isos()

    @m.tool()
    def insert_cd(instance_id: str, iso: str) -> dict:
        """Insert an ISO from the library into the VM's CD-ROM (e.g. virtio-win drivers)."""
        ctl.insert_cd(instance_id, iso)
        return {"inserted": iso}

    @m.tool()
    def eject_cd(instance_id: str) -> dict:
        """Eject the VM's CD-ROM."""
        ctl.eject_cd(instance_id)
        return {"ejected": True}

    # --- in-guest agentbox: operate INSIDE the guest (needs the baked-in agent) ---
    @m.tool()
    def guest_status(instance_id: str) -> dict:
        """Is the in-guest agent reachable? + guest system info."""
        return ctl.guest_status(instance_id)

    @m.tool()
    def guest_run(instance_id: str, command: str, timeout: int = 30) -> dict:
        """Run a command inside the guest (cmd /c …) → stdout/stderr/exit. Windows/Linux
        only; classic Mac OS 9 has no shell — use the guest_* tools / osa_script there.
        Call instance_capabilities first to see this guest's agent_runtime."""
        return _result(
            ctl.guest_call(
                instance_id, "run_shell", _timeout=timeout + 5, command=command, timeout=timeout
            )
        )

    @m.tool()
    def guest_python(instance_id: str, code: str, timeout: int = 60) -> dict:
        """Run a Python script INSIDE the guest. THE INTERPRETER VERSION IS PER-OS — check
        instance_capabilities -> agent_runtime BEFORE writing code:
          • Windows XP/2000: CPython 3.4 (no f-strings/walrus). Batteries: ctypes, pefile,
            lief, capstone, psutil, requests, pywin32/comtypes → drive DLLs, PE, COM, procs.
          • Mac OS 9: MacPython 2.3.3 — STRICT Python 2.3 ONLY (no `X if C else Y`, no `with`,
            no set/sorted/decorators, no stdlib json→use minijson, print is a statement).
          • Win7/10/Linux: modern CPython, no legacy floor.
        Writing 3.x idioms for the XP/Mac9 guests will SyntaxError in-guest."""
        return _result(
            ctl.guest_call(instance_id, "python", _timeout=timeout + 5, code=code, timeout=timeout)
        )

    @m.tool()
    def guest_read_file(instance_id: str, path: str, binary: bool = False) -> dict:
        """Read a file from inside the guest."""
        return _result(ctl.guest_call(instance_id, "read_file", path=path, binary=binary))

    @m.tool()
    def guest_write_file(instance_id: str, path: str, content: str, base64: bool = False) -> dict:
        """Write a file inside the guest (utf-8, or base64=true for binary)."""
        return _result(
            ctl.guest_call(instance_id, "write_file", path=path, content=content, base64=base64)
        )

    @m.tool()
    def guest_list_dir(instance_id: str, path: str) -> dict:
        """List a directory inside the guest."""
        return _result(ctl.guest_call(instance_id, "list_dir", path=path))

    @m.tool()
    def guest_process_list(instance_id: str) -> dict:
        """List processes running in the guest."""
        return _result(ctl.guest_call(instance_id, "list_processes"))

    @m.tool()
    def guest_list_windows(instance_id: str) -> dict:
        """List the guest's visible windows (title/hwnd/pid)."""
        return _result(ctl.guest_call(instance_id, "list_windows"))

    @m.tool()
    def guest_window_action(instance_id: str, action: str, title: str = "") -> dict:
        """Drive a guest window: activate|close|min|max|restore (match by title)."""
        return _result(ctl.guest_call(instance_id, "window_action", action=action, title=title))

    @m.tool()
    def guest_send_keys(instance_id: str, keys: str, control: str = "") -> dict:
        """Type into the guest (AutoIt Send syntax); control= to target a control without stealing focus."""
        return _result(ctl.guest_call(instance_id, "send_keys", keys=keys, control=control))

    @m.tool()
    def guest_click(
        instance_id: str, x: int = -1, y: int = -1, control: str = "", title: str = ""
    ) -> dict:
        """Click in the guest — screen coords, or a named control (title+control)."""
        return _result(ctl.guest_call(instance_id, "click", x=x, y=y, control=control, title=title))

    @m.tool()
    def guest_reg_read(instance_id: str, key: str, name: str) -> dict:
        """Read a registry value in the guest."""
        return _result(ctl.guest_call(instance_id, "reg_read", key=key, name=name))

    @m.tool()
    def guest_reg_write(
        instance_id: str, key: str, name: str, value: str, type: str = "REG_SZ"
    ) -> dict:
        """Write a registry value in the guest."""
        return _result(
            ctl.guest_call(instance_id, "reg_write", key=key, name=name, value=value, type=type)
        )

    @m.tool()
    def guest_kill(instance_id: str, name: str = "", pid: int = -1) -> dict:
        """Kill a guest process by name or pid."""
        return _result(ctl.guest_call(instance_id, "kill_process", name=name, pid=pid))

    @m.tool()
    def guest_install_from_cd(
        instance_id: str, installer: str = "", wizard_title: str = ""
    ) -> dict:
        """Run an installer from the mounted CD and walk its Next/Next/Finish dialogs (AutoIt)."""
        return _result(
            ctl.guest_call(
                instance_id,
                "install_from_cd",
                _timeout=600,
                installer=installer,
                wizard_title=wizard_title,
            )
        )

    @m.tool()
    def guest_screenshot(instance_id: str):
        """Screenshot from INSIDE the guest (GDI; sees layered windows the host capture may miss)."""
        from mcp.server.fastmcp import Image

        data, mime = ctl.guest_screenshot(instance_id)
        return Image(data=data, format="bmp" if "bmp" in mime else "png")

    return m


class _McpGate:
    """ASGI gate in front of the mounted MCP app: allow only if an Authentik
    identity header is present (prod, behind forward-auth) OR the shared
    X-RVMC-MCP-Token matches (dev / service agents). Closes the 'anyone can hit
    /mcp and drive any VM' gap (research/16)."""

    def __init__(self, app, token: str, pid: str | None = None):
        self.app = app
        self.token = token
        self.pid = pid  # per-project mount → also accept this project's HMAC token

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            h = {k.lower(): v for k, v in scope.get("headers", [])}
            user = h.get(b"x-authentik-username", b"").decode()
            tok = h.get(b"x-rvmc-mcp-token", b"").decode()
            authz = h.get(b"authorization", b"").decode()
            bearer = authz[7:] if authz[:7].lower() == "bearer " else ""
            # Per-project MCP token (cross-project containment fix): each project's
            # code-server is seeded with its OWN bearer = HMAC(shared_secret, pid), so a
            # token read from project A's --auth-none Continue config can't drive
            # /mcp/<B>. Accept that per-project token for this mount's pid; allow_shared
            # keeps the raw shared token valid transitionally (dev/service agents +
            # not-yet-rerendered containers). See rvmc/mcp_token.py.
            from .mcp_token import verify_project_token

            # Constant-time compare of the shared secret (matches the per-project /
            # minted-token paths, which already use hmac.compare_digest) — a plain `in`
            # is timing-variable and leaks the secret byte-by-byte. Compare as bytes so a
            # non-ASCII header value can't make compare_digest raise (it rejects
            # non-ASCII str); a mismatched value simply fails to compare equal.
            def _tok_eq(candidate: str) -> bool:
                return hmac.compare_digest(self.token.encode(), candidate.encode())

            # Trusted-proxy secret (same shared secret current_user enforces). A bare
            # X-authentik-username is only an identity behind the trusted Traefik hop, which
            # injects X-RVMC-Proxy == config.proxy_secret; a forged header arriving directly at
            # :8000 lacks it. Byte-header handling mirrors the token compares above.
            proxy_ok = bool(config.proxy_secret) and hmac.compare_digest(
                config.proxy_secret.encode(), h.get(b"x-rvmc-proxy", b"").decode().encode()
            )

            shared_ok = bool(self.token) and (_tok_eq(tok) or _tok_eq(bearer))
            tok_ok = shared_ok or (
                bool(self.token)
                and (
                    self.pid
                    and (
                        verify_project_token(self.token, self.pid, bearer)
                        or verify_project_token(self.token, self.pid, tok)
                    )
                )
            )
            # research/36: minted per-user/per-project access tokens for EXTERNAL agents
            # (Claude Code / Cursor / SDK). An opaque `rvmctl_<pid>_<hex>` bearer maps back
            # to (pid, username, scopes); verify() is constant-time + pid-bound (a pid-A
            # token is invalid here on pid-B). Minted tokens are accepted ONLY on a
            # per-project mount, never the global /mcp (self.pid is None there). Identity
            # is then resolved by auth.user_from_mcp from the same bearer header.
            if not tok_ok and self.pid and (bearer or tok):
                from .mcp_access_tokens import is_minted_token

                for cand in (bearer, tok):
                    row = (
                        ctl.mcp_access_tokens.verify(cand, self.pid)
                        if is_minted_token(cand)
                        else None
                    )
                    if row:
                        tok_ok = True
                        with suppress(Exception):
                            # Attribute the audit to the token OWNER, not the pid.
                            ctl._audit(
                                row.get("username") or self.pid,
                                "mcp_access_token_use",
                                self.pid,
                                via="mcp",
                            )
                        break
            # A bare X-authentik-username admits ONLY when the trusted-proxy secret is also
            # present (the token/minted paths stay self-authenticating and admit alone).
            if not ((user and proxy_ok) or tok_ok):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send(
                    {"type": "http.response.body", "body": b'{"detail":"mcp: unauthorized"}'}
                )
                return
        await self.app(scope, receive, send)


async def _start_mcp_session_manager(srv) -> None:
    """Run one server's session manager as a task, and wait until it is actually up.

    Streamable HTTP requires the manager to be running before the endpoint can serve, and it
    is an async context manager, so it owns a task for as long as the mount exists. The task
    is cancelled at shutdown (see the lifespan).
    """
    ready: asyncio.Event = asyncio.Event()

    async def _run() -> None:
        try:
            async with srv.session_manager.run():
                ready.set()
                await asyncio.Event().wait()  # until cancelled at shutdown
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning("MCP session manager start failed: %s", e)
        finally:
            ready.set()  # never leave a caller waiting on a manager that died

    _MCP_TASKS.append(asyncio.create_task(_run()))
    await ready.wait()


def _mount_mcp(path: str, pid: str | None) -> None:
    """Mount an MCP endpoint at import time (session managers start in the lifespan)."""
    srv = _build_mcp(pid)
    sub = srv.streamable_http_app()  # creates srv.session_manager
    _MCP_SERVERS.append(srv)
    _MCP_MOUNTED.add(pid or "")
    app.mount(path, _McpGate(sub, config.mcp_token, pid))


def _ensure_mcp_mount(pid: str) -> None:
    """Mount /mcp/<pid> for a project created while the app is already running.

    The per-project endpoints used to be built once, from the project list at import. A
    project created afterwards got an OWUI tool-server connection pointing at an endpoint
    that did not exist: /mcp/<pid> answered 404 and that project's chat silently had no
    tools until the next restart.

    Called from the provisioner (every in-process create routes through it). Best-effort and
    idempotent: a failure here leaves the project fully provisioned otherwise, and the next
    restart mounts it the ordinary way.
    """
    if pid in _MCP_MOUNTED or _MCP_LOOP is None:
        return
    try:
        srv = _build_mcp(pid)
        sub = srv.streamable_http_app()
        # The manager has to be running BEFORE the route is reachable, and this runs in
        # FastAPI's threadpool (sync handler), so hand the coroutine to the app's loop.
        asyncio.run_coroutine_threadsafe(_start_mcp_session_manager(srv), _MCP_LOOP).result(
            timeout=10
        )
        route = Mount(f"/mcp/{pid}", app=_McpGate(sub, config.mcp_token, pid))
        # Insert BEFORE the global /mcp mount: Starlette matches routes in order and
        # Mount("/mcp") also matches /mcp/<pid>/…, so appending would be shadowed by it.
        routes = app.router.routes
        at = next(
            (i for i, r in enumerate(routes) if isinstance(r, Mount) and r.path == "/mcp"),
            len(routes),
        )
        routes.insert(at, route)
        _MCP_SERVERS.append(srv)
        _MCP_MOUNTED.add(pid)
        logger.info("MCP mounted /mcp/%s for a project created at runtime", pid)
    except Exception as e:
        logger.warning("runtime MCP mount for %s failed: %s", pid, e)


try:
    # per-project endpoints FIRST (more specific prefix), global /mcp last.
    # OWUI registers one /mcp/<pid> per project, scoped to that project's group.
    _projects = ctl.list_projects()
    for _p in _projects:
        _mount_mcp(f"/mcp/{_p.id}", _p.id)
    _mount_mcp("/mcp", None)  # global operator endpoint (all projects)
    # Projects created later mount themselves through this hook — the provisioner is the one
    # place every in-process create (REST, MCP tool, admin reconcile) passes through.
    ctl.provisioner.on_project_created = _ensure_mcp_mount
    logger.info("MCP mounted: /mcp + %d per-project endpoints", len(_projects))
except Exception as e:
    logger.warning("MCP mount failed (%s); REST/OpenAPI still available", e)


_static = Path(__file__).parent / "static"
if (_static / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(_static / "assets")), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    """SPA fallback: serve index.html for any non-API path so client-side routes
    (and hard refresh on nested routes) work."""
    from fastapi.responses import FileResponse

    index = _static / "index.html"
    if index.exists():
        return FileResponse(str(index))
    raise HTTPException(status_code=404, detail="UI not built")


def serve():
    import uvicorn

    uvicorn.run("rvmc.api:app", host=config.api_host, port=config.api_port)
