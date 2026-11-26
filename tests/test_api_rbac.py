"""RBAC + project-scoping access-matrix tests for the rvmc REST API (research/63).

Proves the 3-tier model end-to-end against representative routes. Authentik forward-auth
is the SOLE authority: identity comes only from the outpost-injected
``X-authentik-username`` / ``X-authentik-groups`` headers (Traefik strips inbound copies
at the edge). No header => 401. There is no dev cookie, no dev fallback, no auth-mode
switch — forward is the only mode.

Roles (driven by the three Authentik groups + per-project ``proj-<pid>[-admin]``):
  * **owner** (``rvmc-owner``) — global super-admin, sees+does everything.
  * **admin**  — project-scoped teacher (``proj-<pid>-admin``); their project only.
  * **researcher** — project member (``proj-<pid>`` + ``rvmc-users``); their project, limited.
  * **external API token** (``rvmctl_<pid>_<hex>``) — its one project, as its owner,
    never the global-admin surface.
  * **forged / no-auth** — 401.

The RBAC gate runs BEFORE any controller/libvirt call, so a 401/403 is observable with
no hypervisor present. For ALLOWED state-changing routes we monkeypatch the controller
method to a stub so the test asserts the *gate decision*, not the VM backend.
"""

import base64
import importlib
import json
import os

import pytest

# Force isolated state BEFORE importing the app (the app instantiates a module-level
# controller at import time).
os.environ.setdefault("RVMC_STATE_DIR", "")  # set per-session below

# The trusted-proxy shared secret: forward-auth identity is trusted ONLY when the request
# also carries X-RVMC-Proxy == this value (injected by the trusted Traefik hop). Every
# forward-auth request in this module presents it via ak() below.
PROXY_SECRET = "test-proxy-secret"


@pytest.fixture(autouse=True)
def _stub_instance_view(appmod, monkeypatch):
    """Stub the one backend-touching read (``instance_view``) so RBAC is verified HEADLESS.

    The RBAC gate runs before any controller call, so 401/403 (denied) is observable with no
    hypervisor. But a test asserting a *200* on a project/instance READ then materializes
    ``instance_view`` (also reached via ``list_instances`` and the project view), which shells out
    to ``virsh``. Stubbing it to a backend-free dict lets the gate decision — the thing these tests
    check — run everywhere, including CI. Tests that set their own ``instance_view`` stub override
    this (their monkeypatch runs after)."""
    monkeypatch.setattr(
        appmod.ctl,
        "instance_view",
        lambda inst, states=None: {"id": inst.id, "name": inst.name, "project": inst.project_id},
    )


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-state")
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_AUTHENTIK_URL"] = ""  # offline: groups_for_user -> []
    os.environ["RVMC_PROXY_SECRET"] = PROXY_SECRET  # forward-auth trust requires this
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    return api


@pytest.fixture
def client(appmod):
    from fastapi.testclient import TestClient

    return TestClient(appmod.app, raise_server_exceptions=False)


# ---- world: two projects, each with one instance ---------------------------
def test_catalog_exposes_kind_and_artwork(client, appmod, monkeypatch, tmp_path):
    path = tmp_path / "catalog.yaml"
    path.write_text("""bases:
- id: clean
  name: Clean OS
  path: clean.qcow2
  os: linux
  agent: true
  notes: Clean install
- id: preserved
  path: work.qcow2
  os: macos-7
  kind: work
  artwork: example-work
""")
    monkeypatch.setattr(appmod.ctl.config, "catalog_path", path)
    monkeypatch.setattr(appmod.ctl, "_catalog_cache", None)
    response = client.get("/api/v1/catalog", headers=ak("marc", ["rvmc-owner"]))
    assert response.status_code == 200
    golden, work = response.json()
    assert golden == {
        "id": "clean",
        "name": "Clean OS",
        "os": "linux",
        "agent": True,
        "notes": "Clean install",
        "kind": "golden",
        "artwork": None,
    }
    assert work["kind"] == "work"
    assert work["artwork"] == "example-work"


@pytest.fixture
def world(appmod):
    from vmctl_core.instance import VMInstance

    reg = appmod.ctl.registry
    reg.projects.clear()
    reg.create_project("demo", groups=["proj-demo"])
    reg.create_project("verify", groups=["proj-verify"])
    for pid, iid in (("demo", "inst-demo"), ("verify", "inst-verify")):
        reg.add_instance(
            VMInstance(
                id=iid,
                project_id=pid,
                base_id="winxp",
                domain_name=f"rvmc-{pid}-{iid}",
                overlay_path="/x",
                xml_path="/x",
            )
        )
    return reg


# ---- identity helpers ------------------------------------------------------
# Identity = the Authentik outpost headers. The role field below is documentation
# only (the server derives the role from the groups); it is never sent.
OWNER = ("marc", "owner", ["rvmc-owner"])
DEMO_ADMIN = ("teach", "researcher", ["proj-demo-admin", "rvmc-users"])
DEMO_USER = ("stud", "researcher", ["proj-demo", "rvmc-users"])
VERIFY_USER = ("vstud", "researcher", ["proj-verify", "rvmc-users"])


def ak(username, groups):
    # Forward-auth headers as the trusted Traefik hop delivers them: the outpost identity
    # PLUS the proxy-hop secret. Without X-RVMC-Proxy current_user 401s ("untrusted proxy").
    return {
        "X-authentik-username": username,
        "X-authentik-groups": ",".join(groups),
        "X-RVMC-Proxy": PROXY_SECRET,
    }


def as_(client, ident):
    """Authenticate the client as `ident` by setting its default outpost headers."""
    username, _role, groups = ident
    client.headers.update(ak(username, groups))
    return client


def mint(appmod, pid, ident, scopes=None):
    """Mint an external API token for `ident` on `pid` and make the live group lookup
    return that identity's groups (offline Authentik -> []), so role/scope derive from it."""
    username, _role, groups = ident
    appmod.auth._AK_GROUP_CACHE[(username or "").lower()] = (1e18, list(groups))
    out = appmod.ctl.mcp_access_tokens.mint(pid, username, scopes=scopes)
    return out["token"]


def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


# ============================================================================
# 1. Authentik forward-auth is the sole authority
# ============================================================================
def test_forward_no_header_is_401(client, world):
    # No Authentik header, no dev fallback: every protected route is 401.
    for path in (
        "/api/v1/me",
        "/api/v1/projects",
        "/api/v1/instances",
        "/api/v1/projects/demo",
        "/api/v1/catalog",
    ):
        r = client.get(path)
        assert r.status_code == 401, f"{path} should be 401 unauth, got {r.status_code}"


def test_forward_forged_owui_header_is_401(client, world):
    # Only X-authentik-* (set by the outpost, stripped at the edge from clients) counts.
    # A forged OWUI/forwarded-user header is NOT an identity for the REST surface.
    r = client.get(
        "/api/v1/me",
        headers={"X-OpenWebUI-User-Role": "admin", "X-OpenWebUI-User-Name": "attacker"},
    )
    assert r.status_code == 401


def test_forward_owner_sees_all(client, world):
    r = client.get("/api/v1/projects", headers=ak(*("marc", ["rvmc-owner"])))
    assert r.status_code == 200
    assert {p["id"] for p in r.json()} == {"demo", "verify"}


def test_forward_user_scoped_to_own_project(client, world):
    h = ak("stud", ["proj-demo", "rvmc-users"])
    assert client.get("/api/v1/projects", headers=h).status_code == 200
    assert {p["id"] for p in client.get("/api/v1/projects", headers=h).json()} == {"demo"}
    assert client.get("/api/v1/projects/demo", headers=h).status_code == 200
    assert client.get("/api/v1/projects/verify", headers=h).status_code == 403  # cross-project


def test_dev_login_endpoint_is_gone(client, world):
    # The dev-login shim was removed with the dev-auth model — there is no POST handler
    # (404 if the path is unknown, or 405 from the SPA catch-all GET — never a 2xx login).
    r = client.post(
        "/api/v1/auth/dev-login", json={"username": "x", "role": "owner", "groups": ["rvmc-owner"]}
    )
    assert r.status_code in (404, 405)


# ============================================================================
# 2. THE HEADLINE BUG: external token cross-project must be 403 (not 200)
# ============================================================================
def test_token_cross_project_is_403(appmod, client, world):
    # A demo-scoped token, even owned by OWNER, must be 403 on the verify project.
    tok = mint(appmod, "demo", OWNER)
    assert client.get("/api/v1/projects/demo", headers=bearer(tok)).status_code == 200
    r = client.get("/api/v1/projects/verify", headers=bearer(tok))
    assert r.status_code == 403, f"demo token on verify must be 403, got {r.status_code}"


def test_token_cannot_enumerate_other_projects(appmod, client, world):
    # Even an OWNER's project-scoped token must list ONLY its own project (was a leak via
    # /api/v1/projects, which previously skipped the token narrowing).
    tok = mint(appmod, "demo", OWNER)
    r = client.get("/api/v1/projects", headers=bearer(tok))
    assert r.status_code == 200
    assert {p["id"] for p in r.json()} == {"demo"}
    ri = client.get("/api/v1/instances", headers=bearer(tok))
    assert {i["project"] for i in ri.json()} <= {"demo"}


def test_token_invalid_is_401(client, world):
    r = client.get("/api/v1/me", headers=bearer("rvmctl_demo_deadbeef"))
    assert r.status_code == 401  # looks minted but does not resolve -> reject, no fallback


def test_token_read_only_blocks_mutation(appmod, client, world, monkeypatch):
    tok = mint(appmod, "demo", DEMO_USER, scopes=["read-only"])
    # read OK
    assert client.get("/api/v1/instances/inst-demo", headers=bearer(tok)).status_code == 200
    # write blocked by the read-only scope (before any controller call)
    r = client.post(
        "/api/v1/projects/demo/instances", json={"base_id": "winxp"}, headers=bearer(tok)
    )
    assert r.status_code == 403
    assert "read-only" in r.json()["detail"].lower()


def test_token_scope_caps_body_supplied_ids(appmod, client, world, monkeypatch):
    # report_bug carries the target project in the BODY, not a {pid}/{iid} path param, so
    # me()'s central scope check can't see it. A token scoped to 'demo' — even one owned by
    # OWNER, who can see every project — must not file a bug for 'verify' via the body.
    monkeypatch.setattr(appmod.ctl, "create_bug_report", lambda **kw: {"id": "b1"})
    tok = mint(appmod, "demo", OWNER)  # owner identity, token scoped to demo
    cross = client.post(
        "/api/v1/bug-reports", headers=bearer(tok), json={"project": "verify", "note": "x"}
    )
    assert cross.status_code == 403
    assert "scoped to a different project" in cross.json()["detail"].lower()
    # and a cross-project INSTANCE id can't escape scope even paired with an in-scope project
    cross_inst = client.post(
        "/api/v1/bug-reports",
        headers=bearer(tok),
        json={"instance": "inst-verify", "project": "demo", "note": "x"},
    )
    assert cross_inst.status_code == 403
    # the SAME token for its OWN project is allowed
    own = client.post(
        "/api/v1/bug-reports", headers=bearer(tok), json={"project": "demo", "note": "x"}
    )
    assert own.status_code == 200


def test_token_cannot_reach_global_admin_surface(appmod, client, world):
    # A project token whose owner is OWNER still cannot touch the GLOBAL admin surface.
    tok = mint(appmod, "demo", OWNER)
    for method, path, body in (
        ("delete", "/api/v1/tools/sometool", None),
        ("post", "/api/v1/plugins/reload", {}),
        ("get", "/api/v1/bug-reports", None),
        ("post", "/api/v1/projects", {"id": "new", "groups": []}),
        ("post", "/api/v1/hosts/apply", {}),
    ):
        r = getattr(client, method)(
            path, headers=bearer(tok), **({"json": body} if body is not None else {})
        )
        assert r.status_code == 403, f"{method} {path} via token must be 403, got {r.status_code}"


# ============================================================================
# 3. Forward-auth access matrix (role x route)
# ============================================================================
def test_user_own_project_allowed_cross_denied(client, world):
    as_(client, DEMO_USER)
    assert client.get("/api/v1/projects/demo").status_code == 200
    assert client.get("/api/v1/instances/inst-demo").status_code == 200
    # cross-project => 403
    assert client.get("/api/v1/projects/verify").status_code == 403
    assert client.get("/api/v1/instances/inst-verify").status_code == 403


def test_user_denied_admin_ops(client, world, monkeypatch, appmod):
    as_(client, DEMO_USER)
    # destroy (project-admin) on own project => 403 for a plain member
    assert client.delete("/api/v1/instances/inst-demo").status_code == 403
    # hard reset => 403
    assert (
        client.post("/api/v1/instances/inst-demo/power", json={"action": "reset"}).status_code
        == 403
    )
    # raw XML editor => 403
    assert client.get("/api/v1/instances/inst-demo/xml").status_code == 403
    # onboarding => 403 (not a project admin)
    assert (
        client.post("/api/v1/projects/demo/members", json={"username": "newkid"}).status_code == 403
    )
    # global admin op => 403
    assert client.post("/api/v1/projects", json={"id": "x", "groups": []}).status_code == 403


def test_user_denied_plugin_bind(client, world, monkeypatch, appmod):
    # bind runs the plugin module inside the controller process => project-admin only,
    # on the REST route and on the shared capability (MCP tool + in-app agent).
    monkeypatch.setattr(appmod, "bind_project_plugins", lambda pid: {"ok": True, "project": pid})
    as_(client, DEMO_USER)
    assert client.post("/api/v1/projects/demo/plugins/bind").status_code == 403
    from fastapi import HTTPException

    from rvmc import capabilities

    member = appmod.auth.User(username="stud", role="researcher", groups=["proj-demo"])
    with pytest.raises(HTTPException) as e:
        capabilities.REGISTRY["plugin_bind"].fn(appmod.ctl, "demo", member)
    assert e.value.status_code == 403
    # writing plugin files stays member-level
    monkeypatch.setattr(appmod.ctl, "write_plugin_file", lambda *a, **k: {"ok": True})
    r = client.put(
        "/api/v1/projects/demo/plugins/file", json={"path": "p/plugin.py", "content": ""}
    )
    assert r.status_code == 200
    # a project-admin of THIS project may bind
    as_(client, DEMO_ADMIN)
    assert client.post("/api/v1/projects/demo/plugins/bind").status_code == 200


def test_user_safe_ops_allowed(client, world, monkeypatch, appmod):
    as_(client, DEMO_USER)
    # soft power action allowed for a member (stub the backend; gate must pass first)
    monkeypatch.setattr(appmod.ctl, "power_action", lambda *a, **k: None)
    monkeypatch.setattr(appmod.ctl, "instance_view", lambda inst, states=None: {"id": "inst-demo"})
    assert (
        client.post("/api/v1/instances/inst-demo/power", json={"action": "shutdown"}).status_code
        == 200
    )


def test_admin_own_project_incl_onboarding(client, world, monkeypatch, appmod):
    as_(client, DEMO_ADMIN)
    # project-admin may destroy in THEIR project
    monkeypatch.setattr(appmod.ctl, "destroy_instance", lambda iid: None)
    assert client.delete("/api/v1/instances/inst-demo").status_code == 200
    # onboarding into THEIR project
    monkeypatch.setattr(
        appmod.ctl, "project_add_member", lambda *a, **k: {"ok": True, "added": ["proj-demo"]}
    )
    monkeypatch.setattr(appmod.owui_promote, "sync_roles", lambda cfg: {})
    assert (
        client.post("/api/v1/projects/demo/members", json={"username": "newkid"}).status_code == 200
    )


def test_admin_other_project_403(client, world):
    as_(client, DEMO_ADMIN)
    # demo-admin is NOT an admin of verify => 403 on every verify op
    assert client.delete("/api/v1/instances/inst-verify").status_code == 403
    assert client.post("/api/v1/projects/verify/members", json={"username": "x"}).status_code == 403
    assert client.get("/api/v1/projects/verify").status_code == 403


def test_admin_denied_global_owner_ops(client, world):
    # a project-scoped admin is NOT global: stack-wide admin ops are 403.
    as_(client, DEMO_ADMIN)
    assert client.post("/api/v1/projects", json={"id": "x", "groups": []}).status_code == 403
    assert client.get("/api/v1/bug-reports").status_code == 403
    assert client.post("/api/v1/plugins/reload").status_code == 403
    assert client.delete("/api/v1/tools/sometool").status_code == 403


def test_owner_global_ops_allowed(client, world, monkeypatch, appmod):
    as_(client, OWNER)
    assert client.get("/api/v1/bug-reports").status_code == 200
    # create project (stub OWUI side effects)
    monkeypatch.setattr(appmod.ctl.owui, "register_project", lambda *a, **k: None)
    monkeypatch.setattr(appmod.ctl, "wbc_auto_enable_on", lambda: False)
    r = client.post("/api/v1/projects", json={"id": "fresh", "groups": []})
    assert r.status_code == 200
    # owner destroys in any project
    monkeypatch.setattr(appmod.ctl, "destroy_instance", lambda iid: None)
    assert client.delete("/api/v1/instances/inst-verify").status_code == 200


def test_owner_sees_every_project(client, world):
    as_(client, OWNER)
    r = client.get("/api/v1/projects")
    assert {p["id"] for p in r.json()} >= {"demo", "verify"}


# ============================================================================
# 4. auth.py unit-level invariants
# ============================================================================
def test_role_for_mapping(appmod):
    cfg = appmod.config
    rf = appmod.auth.role_for
    assert rf(["rvmc-owner"], cfg) == "owner"
    assert rf(["rvmc-admin"], cfg) == "admin"  # legacy GLOBAL admin
    assert rf(["proj-demo-admin"], cfg) == "researcher"  # project-admin is NOT global
    assert rf(["proj-demo", "rvmc-users"], cfg) == "researcher"
    assert rf([], cfg) == "researcher"


def test_project_authority_helpers(appmod):
    from vmctl_core.project import Project

    A = appmod.auth
    p = Project(id="demo", groups=["proj-demo"])
    owner = A.User(username="m", role="owner", groups=["rvmc-owner"])
    padmin = A.User(username="t", role="researcher", groups=["proj-demo-admin"])
    member = A.User(username="s", role="researcher", groups=["proj-demo"])
    other = A.User(username="o", role="researcher", groups=["proj-verify"])
    # see
    assert A.can_see_project(owner, p)
    assert A.can_see_project(padmin, p)  # admin-group implies membership
    assert A.can_see_project(member, p)
    assert not A.can_see_project(other, p)
    # administer
    assert A.is_project_admin(owner, p)
    assert A.is_project_admin(padmin, p)
    assert not A.is_project_admin(member, p)
    assert not A.is_project_admin(other, p)


def test_convention_groups_count_with_empty_registry_groups(appmod):
    # a project created without an explicit groups list has groups=[] in the
    # registry — the Authentik convention groups (proj-<pid> / proj-<pid>-admin)
    # must still grant access, or every onboarded researcher 403s
    from vmctl_core.project import Project

    A = appmod.auth
    p = Project(id="demo", groups=[])
    member = A.User(username="s", role="researcher", groups=["proj-demo", "rvmc-users"])
    padmin = A.User(username="t", role="researcher", groups=["proj-demo-admin"])
    other = A.User(username="o", role="researcher", groups=["proj-verify"])
    assert A.can_see_project(member, p)
    assert A.can_see_project(padmin, p)
    assert not A.can_see_project(other, p)
    assert not A.is_project_admin(member, p)
    assert A.is_project_admin(padmin, p)


def test_cookie_is_not_an_identity(appmod):
    """Belt-and-braces: a request carrying only a cookie (no outpost header) is NOT
    authenticated — current_user must 401. The dev cookie is fully gone."""
    from starlette.requests import Request

    cfg = appmod.config
    scope = {
        "type": "http",
        "headers": [
            (
                b"cookie",
                b"rvmc_dev="
                + base64.urlsafe_b64encode(
                    json.dumps(
                        {"username": "x", "role": "owner", "groups": ["rvmc-owner"]}
                    ).encode()
                ),
            ),
        ],
    }
    req = Request(scope)
    with pytest.raises(Exception):  # HTTPException 401 — no outpost header
        appmod.auth.current_user(req, cfg)


def test_owner_tool_patch_forwards_family_and_slug(client, world, monkeypatch, appmod):
    # family/slug are EDITABLE in the tools library; the PATCH model must not drop them.
    seen = {}
    monkeypatch.setattr(
        appmod.ctl, "update_tool", lambda tid, by, **kw: seen.update(kw) or {"id": tid}
    )
    as_(client, OWNER)
    r = client.patch("/api/v1/tools/t1", json={"family": "max", "slug": "runtime-mac"})
    assert r.status_code == 200
    assert seen == {"family": "max", "slug": "runtime-mac"}


@pytest.fixture
def work_result(appmod, monkeypatch):
    detail = {
        "alive": True,
        "reason": "ok",
        "counter": "ticks",
        "missing": [],
        "checked_at": 123.0,
        "cur_app": "Example App 1.0",
        "ticks": 789,
    }
    calls = []
    monkeypatch.setattr(appmod.ctl, "work_status", lambda iid: calls.append(iid) or detail)
    return {"untrusted": True, **detail}, calls


def test_work_status_read_only_api(appmod, client, world, work_result):
    detail, calls = work_result
    assert client.get("/api/v1/instances/inst-demo/work").status_code == 401
    token = mint(appmod, "demo", DEMO_USER, scopes=["read-only"])
    headers = bearer(token)
    response = client.get("/api/v1/instances/inst-demo/work", headers=headers)
    assert response.status_code == 200
    assert response.json() == detail
    assert client.get("/api/v1/instances/inst-verify/work", headers=headers).status_code == 403
    assert client.get("/api/v1/instances/missing/work", headers=headers).status_code == 404
    assert calls == ["inst-demo"]


def test_work_status_read_only_mcp(appmod, world, work_result, monkeypatch):
    from types import SimpleNamespace

    from mcp.server.mcpserver.exceptions import ToolError

    from rvmc import capabilities
    from rvmc.mcp_tools import build_mcp

    detail, calls = work_result
    token = mint(appmod, "demo", DEMO_USER, scopes=["read-only"])
    headers = bearer(token)
    server = build_mcp(appmod.ctl, "demo")
    tool = server._tool_manager.get_tool("work_status")
    assert tool.annotations.read_only_hint
    ctx = SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(headers=headers)))
    assert tool.fn("inst-demo", ctx) == detail
    with pytest.raises(ToolError, match="not in project"):
        tool.fn("inst-verify", ctx)
    with pytest.raises(ToolError, match="not found"):
        tool.fn("missing", ctx)
    assert calls == ["inst-demo"]
    assert not capabilities.REGISTRY["work_status"].mutates
    # Global endpoints still enforce project membership for this read-only tool.
    global_tool = build_mcp(appmod.ctl)._tool_manager.get_tool("work_status")
    monkeypatch.setattr(
        appmod.auth,
        "user_from_mcp",
        lambda *a, **kw: appmod.auth.User(
            username="outsider",
            role="researcher",
            groups=["proj-verify"],
        ),
    )
    with pytest.raises(ToolError):
        global_tool.fn("inst-demo", ctx)
    assert calls == ["inst-demo"]


def test_work_status_without_probe_returns_422(appmod, client, world, monkeypatch):
    from rvmc.controller import CapabilityUnsupported

    def unsupported(iid):
        raise CapabilityUnsupported("this instance has no work probe")

    monkeypatch.setattr(appmod.ctl, "work_status", unsupported)
    as_(client, DEMO_USER)
    response = client.get("/api/v1/instances/inst-demo/work")
    assert response.status_code == 422
    assert response.json() == {"detail": "this instance has no work probe"}


def test_guest_process_list_read_only_api(appmod, client, world, monkeypatch):
    from types import SimpleNamespace

    calls = []
    rows = [{"pid": "1", "name": "init"}]
    monkeypatch.setattr(
        appmod.ctl,
        "guest_call",
        lambda iid, tool: calls.append((iid, tool)) or SimpleNamespace(payload=rows),
    )
    route = "/api/v1/instances/inst-demo/guest/processes"
    assert client.get(route).status_code == 401
    token = mint(appmod, "demo", DEMO_USER, scopes=["read-only"])
    response = client.get(route, headers=bearer(token))
    assert response.status_code == 200 and response.json() == rows
    assert (
        client.get(route.replace("inst-demo", "inst-verify"), headers=bearer(token)).status_code
        == 403
    )
    assert (
        client.get(route.replace("inst-demo", "missing"), headers=bearer(token)).status_code == 404
    )
    assert calls == [("inst-demo", "list_processes")]


def test_guest_process_list_handler_scopes_before_calling_agent(appmod, world, monkeypatch):
    from types import SimpleNamespace

    calls = []
    rows = [{"pid": "1", "name": "init"}]
    monkeypatch.setattr(
        appmod.ctl,
        "guest_call",
        lambda iid, tool: calls.append((iid, tool)) or SimpleNamespace(payload=rows),
    )
    user = appmod.User(username="stud", groups=["proj-demo"])
    assert appmod.guest_process_list("inst-demo", user) == rows
    with pytest.raises(appmod.HTTPException) as exc:
        appmod.guest_process_list("inst-verify", user)
    assert exc.value.status_code == 403
    with pytest.raises(KeyError):
        appmod.guest_process_list("missing", user)
    assert calls == [("inst-demo", "list_processes")]
