"""Authentik forward-auth provisioning (research/07 §2.3, research/24 §3).

**One shared gate, projects are just groups.** The stack's reverse proxy (Traefik,
file-provider) gates the whole controller surface (``app.<domain>`` and every
``/project_<pid>/…`` route) through ONE ``forward_single`` proxy provider on
Authentik's **embedded outpost** (the `authentik@file` middleware). That single
shared application is **open to any authenticated user** — it only proves identity
and injects the ``X-authentik-username`` / ``X-authentik-groups`` claim. All
*per-project* authority is resolved IN-APP from the group claim (see ``rvmc.auth``:
``proj-<pid>`` = member, ``proj-<pid>-admin`` = project admin), and a forged/stale
header can only ever NARROW access, never cross a project boundary.

This is a deliberate simplification of the original "one provider+application+binding
per project" model: that minted an Authentik application per project all pointing at
the same ``external_host``, so a second project produced a second ``forward_single``
provider for the same host on the same outpost — ambiguous first-match. Collapsing to
a single gate keeps the Authentik object count flat as projects scale, removes the
create-time coupling (a project create no longer half-fails on provider/app churn),
and gives one clean auth scope. So:

* :func:`AuthentikClient.ensure_app_gate` — idempotently ensure the single shared
  provider + application + outpost attachment (open gate). Self-healed on every
  project create, so there is no separate bootstrap step to forget.
* :func:`AuthentikClient.ensure_project_access` — a project is just its two GROUPS
  (``proj-<pid>`` + ``proj-<pid>-admin``); no per-project provider/application.
* :func:`AuthentikClient.remove_project_access` — delete those two groups.

This module is a tiny admin client over the Authentik REST API (`/api/v3/...`,
``Authorization: Bearer <token>``). Everything here is **idempotent** and
**best-effort**: if Authentik is unreachable or the token is missing, calls log and
return ``{"ok": False, ...}`` rather than raising, so they never break `code_start`.
"""

from __future__ import annotations

import json
import logging
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

# Identity headers Authentik's outpost returns and Traefik copies onto the request
# (research 07 §2.1/§2.4). Kept here so the spawner can stamp the same set.
AUTH_RESPONSE_HEADERS = [
    "X-authentik-username",
    "X-authentik-groups",
    "X-authentik-email",
    "X-authentik-name",
    "X-authentik-uid",
    "X-authentik-jwt",
    "X-authentik-meta-provider",
    "X-authentik-meta-app",
]

EMBEDDED_OUTPOST_NAME = "authentik Embedded Outpost"

# The single shared forward-auth gate for the whole controller surface (app.<domain>).
# Open to any authenticated user; per-project authority is enforced in-app from the
# group claim (rvmc.auth). A project no longer mints its own provider/application.
SHARED_PROV_NAME = "rvmc-app-proxy"
SHARED_APP_SLUG = "rvmc-app"


class AuthentikError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable urllib's auto-redirect so :meth:`AuthentikClient.req` can follow
    307/308 itself, preserving the request method, body and auth headers (urllib
    would otherwise turn the redirected POST into a bodyless GET)."""

    def redirect_request(self, *a, **k):
        return None


class AuthentikClient:
    """Minimal Authentik admin API client (urllib, no extra deps).

    ``base`` is the API origin reachable from the controller host (e.g.
    ``http://127.0.0.1`` on the box, or ``https://auth.<domain>``). ``host`` is the
    ``Host:`` header Traefik routes on (``auth.<domain>``) — needed when ``base`` is
    a raw IP/loopback behind the proxy. ``token`` is an admin API token.
    """

    def __init__(
        self,
        base: str,
        token: str,
        host: str | None = None,
        *,
        timeout: float = 15.0,
        verify_tls: bool = False,
    ) -> None:
        self.base = (base or "").rstrip("/")
        self.token = token or ""
        self.host = host or ""
        self.timeout = timeout
        # The stack fronts Authentik with a self-signed wildcard cert and its
        # API redirects unsafe methods (POST/PATCH/DELETE) http->https. We follow
        # that redirect (urllib won't re-POST a 308 by default) and, since the
        # redirect lands on the wildcard host, default to not verifying TLS.
        self.verify_tls = verify_tls

    @property
    def configured(self) -> bool:
        return bool(self.base and self.token)

    def _ssl_ctx(self) -> ssl.SSLContext | None:
        if self.verify_tls:
            return None
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    # --- low-level ----------------------------------------------------------
    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, Any]:
        url = self.base + path
        host = self.host
        # up to 2 hops to follow the http->https 308 the API issues for unsafe
        # methods (preserving method + body + auth headers, which urllib drops).
        for _ in range(3):
            data = json.dumps(body).encode() if body is not None else None
            r = urllib.request.Request(url, data=data, method=method)
            if host:
                r.add_header("Host", host)
            r.add_header("Authorization", "Bearer " + self.token)
            r.add_header("Content-Type", "application/json")
            ctx = self._ssl_ctx() if url.startswith("https") else None
            handlers: list = [_NoRedirect]
            if ctx is not None:
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            try:
                opener = urllib.request.build_opener(*handlers)
                with opener.open(r, timeout=self.timeout) as f:
                    b = f.read().decode()
                    # NB: "" in "{[" is True in Python — guard with b[:1] and ("{","[").
                    return f.status, (json.loads(b) if b[:1] in ("{", "[") else b)
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 307, 308):
                    loc = e.headers.get("Location")
                    if loc:
                        # the redirect target carries the public host in its URL;
                        # drop the explicit Host header so it isn't a mismatch.
                        url = loc
                        host = ""
                        continue
                b = e.read().decode()
                return e.code, (json.loads(b) if b[:1] in ("{", "[") else b[:300])
        return 0, "too-many-redirects"

    def _ok(self, status: int) -> bool:
        return 200 <= status < 300

    def lst(self, path: str) -> list:
        _s, d = self.req("GET", path)
        return d.get("results", []) if isinstance(d, dict) else []

    def first(self, path: str):
        r = self.lst(path)
        return r[0] if r else None

    def first_exact(self, path: str, *, field: str, value: str):
        """Like :meth:`first`, but only returns a result whose ``field`` EXACTLY equals
        ``value``. Some Authentik list endpoints treat ``?name=`` as a partial/icontains
        search (the proxy-providers endpoint even ignores it entirely and returns every
        provider), so a bare ``first()`` would silently match a *different* object — e.g.
        return ``proj-demo-proxy`` for a ``proj-foo-proxy`` lookup, then bind the wrong
        provider to a new application. Filtering for an exact match closes that
        cross-project corruption. Returns the matching object or None."""
        for obj in self.lst(path):
            if isinstance(obj, dict) and obj.get(field) == value:
                return obj
        return None

    def groups_for_user(self, *, email: str = "", username: str = "") -> list[str]:
        """The Authentik group NAMES a user belongs to, looked up by email (preferred)
        or username. Used to resolve a caller's groups when the upstream (OWUI) forwards
        the identity but not the groups. Best-effort: [] if unconfigured/unknown."""
        if not self.configured:
            return []
        if email:
            q = "/api/v3/core/users/?email=" + urllib.parse.quote(email)
        elif username:
            q = "/api/v3/core/users/?username=" + urllib.parse.quote(username)
        else:
            return []
        u = self.first(q)
        if not u:
            return []
        # Authentik's user serializer carries groups_obj (resolved group details);
        # fall back to the bare groups pk list mapped through a name lookup if absent.
        return [g.get("name") for g in (u.get("groups_obj") or []) if g.get("name")]

    # --- user + group membership writes (delegated onboarding) --------------
    def find_user(self, *, email: str = "", username: str = "") -> dict | None:
        """The full Authentik user object matched by email (preferred) or username, or
        None. Returned dict carries ``pk``, ``username``, ``email`` and ``groups`` (pk
        list) / ``groups_obj`` (resolved details)."""
        if not self.configured:
            return None
        if email:
            q = "/api/v3/core/users/?email=" + urllib.parse.quote(email)
        elif username:
            q = "/api/v3/core/users/?username=" + urllib.parse.quote(username)
        else:
            return None
        return self.first(q)

    def ensure_user(self, *, username: str, email: str = "", name: str = "") -> dict | None:
        """Find or create an Authentik user. New users are created INACTIVE-friendly but
        active (path "users") with no usable password — they sign in via OIDC/SSO, which
        is how every rvmc user authenticates (no local passwords here). Idempotent: an
        existing user (by email then username) is returned untouched. Returns the user
        object or None on failure."""
        u = self.find_user(email=email) or self.find_user(username=username)
        if u:
            return u
        body = {
            "username": username,
            "name": name or username,
            "is_active": True,
            "path": "users",
        }
        if email:
            body["email"] = email
        s, u = self.req("POST", "/api/v3/core/users/", body)
        return u if self._ok(s) else None

    def add_user_to_group(self, group_pk: str, user_pk: int) -> bool:
        """Add a user to a group via the dedicated membership endpoint. Idempotent
        (Authentik returns 204 even if already a member). Returns True on success."""
        s, _ = self.req("POST", f"/api/v3/core/groups/{group_pk}/add_user/", {"pk": user_pk})
        return self._ok(s)

    def remove_user_from_group(self, group_pk: str, user_pk: int) -> bool:
        s, _ = self.req("POST", f"/api/v3/core/groups/{group_pk}/remove_user/", {"pk": user_pk})
        return self._ok(s)

    def add_user_to_groups(
        self, group_names: list[str], *, username: str, email: str = "", name: str = ""
    ) -> dict:
        """Ensure the user exists, ensure each named group exists, and add the user to
        all of them. The core primitive behind delegated researcher onboarding. Best-effort
        + idempotent; returns a result dict ``{ok, username, user_pk, added:[...],
        failed:[...]}``."""
        if not self.configured:
            return {"ok": False, "reason": "authentik-not-configured"}
        try:
            u = self.ensure_user(username=username, email=email, name=name)
            if not u or "pk" not in u:
                return {"ok": False, "reason": "user-create-failed", "username": username}
            upk = u["pk"]
            added: list[str] = []
            failed: list[str] = []
            for gn in group_names:
                g = self.ensure_group(gn)
                if not g:
                    failed.append(gn)
                    continue
                (added if self.add_user_to_group(g["pk"], upk) else failed).append(gn)
            return {
                "ok": not failed,
                "username": u.get("username", username),
                "user_pk": upk,
                "email": u.get("email", email),
                "added": added,
                "failed": failed,
            }
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            log.warning("authentik add_user_to_groups(%s) failed: %s", username, e)
            return {"ok": False, "reason": "unreachable", "detail": str(e)}

    def list_group_members(self, group_name: str) -> list[dict]:
        """The members of a group as ``[{username, email, name}, ...]`` (best-effort,
        [] if the group/Authentik is unavailable)."""
        if not self.configured:
            return []
        g = self.first("/api/v3/core/groups/?name=" + urllib.parse.quote(group_name))
        if not g:
            return []
        out = []
        for m in g.get("users_obj") or []:
            out.append(
                {
                    "username": m.get("username", ""),
                    "email": m.get("email", ""),
                    "name": m.get("name", ""),
                }
            )
        return out

    def group_attribute(self, group_name: str, attr: str):
        """Read a custom attribute off an Authentik group (Authentik groups carry an ``attributes``
        JSON blob). Used for bring-your-own-AI: the group's ``litellm_key`` maps the group to its
        LiteLLM key. Returns None if the group, the attribute, or Authentik itself is unavailable —
        so a self-host / mis-config falls back cleanly to the server default."""
        if not self.configured:
            return None
        g = self.first("/api/v3/core/groups/?name=" + urllib.parse.quote(group_name))
        if not g:
            return None
        return (g.get("attributes") or {}).get(attr)

    # --- helpers ------------------------------------------------------------
    def _flows(self) -> tuple[Any, Any]:
        authz = self.first(
            "/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent"
        )
        inval = self.first("/api/v3/flows/instances/?slug=default-provider-invalidation-flow")
        return authz, inval

    def ensure_group(self, name: str) -> dict | None:
        g = self.first("/api/v3/core/groups/?name=" + urllib.parse.quote(name))
        if g:
            return g
        s, g = self.req("POST", "/api/v3/core/groups/", {"name": name})
        return g if self._ok(s) else None

    # --- per-project provisioning ------------------------------------------
    def ensure_app_gate(self, *, external_host: str) -> dict:
        """Idempotently ensure the SINGLE shared ``forward_single`` provider +
        application that gates the whole controller surface (``external_host``), and
        attach it to the embedded outpost. The application is **open** (no group policy
        binding) — it only authenticates and injects the group claim; per-project
        authority is enforced in-app (``rvmc.auth``). Cheap + idempotent; self-healed on
        every project create so there is no separate bootstrap step. Best-effort."""
        if not self.configured:
            return {"ok": False, "reason": "authentik-not-configured"}
        try:
            authz, inval = self._flows()
            if not authz or not inval:
                return {"ok": False, "reason": "flows-not-found"}
            prov = self.first_exact(
                "/api/v3/providers/proxy/?name=" + urllib.parse.quote(SHARED_PROV_NAME),
                field="name",
                value=SHARED_PROV_NAME,
            )
            if not prov:
                s, prov = self.req(
                    "POST",
                    "/api/v3/providers/proxy/",
                    {
                        "name": SHARED_PROV_NAME,
                        "authorization_flow": authz["pk"],
                        "invalidation_flow": inval["pk"],
                        "mode": "forward_single",
                        "external_host": external_host,
                    },
                )
                if not self._ok(s):
                    return {"ok": False, "reason": "provider-create-failed", "detail": prov}
            app = self.first(
                "/api/v3/core/applications/?superuser_full_list=true&slug="
                + urllib.parse.quote(SHARED_APP_SLUG)
            )
            if not app:
                s, app = self.req(
                    "POST",
                    "/api/v3/core/applications/",
                    {
                        "name": "Research VM Controller",
                        "slug": SHARED_APP_SLUG,
                        "provider": prov["pk"],
                        "meta_launch_url": external_host,
                    },
                )
                if not self._ok(s):
                    return {"ok": False, "reason": "app-create-failed", "detail": app}
            # attach provider to the embedded outpost (REQUIRED — else not served)
            self._attach_to_outpost(prov["pk"])
            return {"ok": True, "provider_pk": prov["pk"], "app_slug": SHARED_APP_SLUG}
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            log.warning("authentik ensure_app_gate failed (non-fatal): %s", e)
            return {"ok": False, "reason": "unreachable", "detail": str(e)}

    def ensure_project_access(self, pid: str, *, external_host: str) -> dict:
        """A project is just its two Authentik GROUPS:

            ``proj-<pid>``        -> member (researcher)
            ``proj-<pid>-admin``  -> project admin (implies member)

        There is NO per-project provider/application: the whole controller surface is
        gated by the single shared forward-auth provider (``ensure_app_gate``, self-healed
        here), and per-project authority is resolved in-app from the group claim
        (``rvmc.auth``). ``external_host`` only feeds the shared gate's self-heal. Returns
        a result dict; never raises (best-effort + idempotent)."""
        group_name = f"proj-{pid}"
        admin_group_name = f"proj-{pid}-admin"
        if not self.configured:
            return {"ok": False, "reason": "authentik-not-configured", "group": group_name}
        try:
            # self-heal the shared gate (no-op once it exists) so the very first project
            # on a fresh stack still ends up reachable without a separate bootstrap.
            gate = self.ensure_app_gate(external_host=external_host)

            group = self.ensure_group(group_name)
            if not group:
                return {"ok": False, "reason": "group-create-failed", "group": group_name}
            # the project-admin group (teachers of this project). Created alongside so
            # delegated onboarding + project-scoped admin work the moment a project exists.
            admin_group = self.ensure_group(admin_group_name)
            if not admin_group:
                return {
                    "ok": False,
                    "reason": "admin-group-create-failed",
                    "group": admin_group_name,
                }

            return {
                "ok": True,
                "group": group_name,
                "admin_group": admin_group_name,
                "gate": "ok" if gate.get("ok") else gate.get("reason"),
            }
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            log.warning("authentik ensure_project_access(%s) failed (non-fatal): %s", pid, e)
            return {"ok": False, "reason": "unreachable", "detail": str(e)}

    def _embedded_outpost(self) -> dict | None:
        outposts = self.lst("/api/v3/outposts/instances/")
        return next((o for o in outposts if o.get("name") == EMBEDDED_OUTPOST_NAME), None)

    def _attach_to_outpost(self, provider_pk: str) -> None:
        emb = self._embedded_outpost()
        if not emb:
            log.warning("authentik embedded outpost not found; provider %s not served", provider_pk)
            return
        providers = list(emb.get("providers") or [])
        if provider_pk in providers:
            return
        self.req(
            "PATCH",
            "/api/v3/outposts/instances/{}/".format(emb["pk"]),
            {"providers": [*providers, provider_pk]},
        )

    # --- teardown -----------------------------------------------------------
    def remove_project_access(self, pid: str) -> dict:
        """Reverse ``ensure_project_access``: delete the project's two GROUPS
        (``proj-<pid>`` + ``proj-<pid>-admin``). There is no per-project provider or
        application to tear down — the single shared gate stays. Best-effort +
        idempotent (missing groups are skipped)."""
        group_name = f"proj-{pid}"
        admin_group_name = f"proj-{pid}-admin"
        if not self.configured:
            return {"ok": False, "reason": "authentik-not-configured"}
        try:
            failed: list[dict] = []
            for gn in (group_name, admin_group_name):
                grp = self.first("/api/v3/core/groups/?name=" + urllib.parse.quote(gn))
                if grp:
                    status, body = self.req("DELETE", "/api/v3/core/groups/{}/".format(grp["pk"]))
                    # 404 = already gone (concurrent delete) -> idempotent success
                    if status not in (204, 404):
                        failed.append({"group": gn, "status": status, "detail": str(body)[:200]})
            if failed:
                log.warning("authentik remove_project_access(%s) failed: %s", pid, failed)
                return {"ok": False, "reason": "delete-failed", "failed": failed}
            return {"ok": True, "group": group_name, "admin_group": admin_group_name}
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            log.warning("authentik remove_project_access(%s) failed (non-fatal): %s", pid, e)
            return {"ok": False, "reason": "unreachable", "detail": str(e)}


def client_from_config(config) -> AuthentikClient:
    """Build an :class:`AuthentikClient` from rvmc config (``authentik_url`` /
    ``authentik_host`` / ``authentik_token``)."""
    return AuthentikClient(
        base=getattr(config, "authentik_url", "") or "",
        token=getattr(config, "authentik_token", "") or "",
        host=getattr(config, "authentik_host", "") or "",
    )
