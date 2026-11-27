"""Trusted-proxy-hop secret + guest-origin split (security-critical auth hardening).

The vulnerability: `current_user` / `_McpGate` / `user_from_mcp` trusted `X-authentik-*`
as the SOLE identity. But the app binds 0.0.0.0:8000, the host firewall ACCEPTs the docker
range, and tenant code-server containers reach it via `host.docker.internal` — so a
researcher's shell could `curl :8000 -H 'X-authentik-groups: rvmc-owner'` and become owner.

The fix: forward-auth identity is trusted ONLY when the request also carries
`X-RVMC-Proxy` == `cfg.proxy_secret` (the trusted Traefik hop injects it via strip-ak's
customRequestHeaders; a request reaching :8000 directly lacks it). Empty secret => fail
closed. The /plugins route additionally allows an UNAUTHENTICATED libvirt guest (source IP
on the guest bridge) the backend request-handler ONLY, so artwork data APIs keep working.

These tests prove: forged identity WITHOUT the secret is rejected everywhere; WITH it,
identity resolves as before; self-authenticating token paths are NOT gated by the secret;
guests reach request-handlers but never the plugin UI; auth_mode=local is unaffected.
"""

import asyncio
import importlib
import os

import pytest

os.environ.setdefault("RVMC_STATE_DIR", "")

PROXY_SECRET = "test-proxy-secret"


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-proxy-state")
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_AUTHENTIK_URL"] = ""  # offline: groups_for_user -> []
    os.environ["RVMC_PROXY_SECRET"] = PROXY_SECRET
    os.environ["RVMC_MCP_TOKEN"] = "test-mcp-token"  # no default: the gate needs a secret
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    return api


@pytest.fixture
def client(appmod):
    from fastapi.testclient import TestClient

    return TestClient(appmod.app, raise_server_exceptions=False)


@pytest.fixture
def world(appmod):
    reg = appmod.ctl.registry
    reg.projects.clear()
    reg.create_project("demo", groups=["proj-demo"])
    return reg


def ak(username, groups, proxy=PROXY_SECRET):
    h = {"X-authentik-username": username, "X-authentik-groups": ",".join(groups)}
    if proxy is not None:
        h["X-RVMC-Proxy"] = proxy
    return h


# ============================================================================
# 1. current_user / an authenticated endpoint — the core regression
# ============================================================================
def test_owner_with_secret_is_owner(client, world):
    r = client.get("/api/v1/me", headers=ak("marc", ["rvmc-owner"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["username"] == "marc"
    assert body["role"] == "owner"


def test_forged_identity_without_secret_is_401(client, world):
    # SAME identity headers, but NO X-RVMC-Proxy: a container/LAN peer forging the outpost
    # header is rejected — this is the hole the fix closes.
    r = client.get("/api/v1/me", headers=ak("marc", ["rvmc-owner"], proxy=None))
    assert r.status_code == 401
    assert r.json()["detail"] == "untrusted proxy"


def test_wrong_secret_is_401(client, world):
    r = client.get("/api/v1/me", headers=ak("marc", ["rvmc-owner"], proxy="not-the-secret"))
    assert r.status_code == 401
    assert r.json()["detail"] == "untrusted proxy"


def test_empty_configured_secret_fails_closed(appmod, world):
    # An empty cfg.proxy_secret must NEVER trust a header identity, even if the request also
    # sends an empty X-RVMC-Proxy (compare_digest of ""/"" would be True without the guard).
    from starlette.requests import Request

    cfg = appmod.config.model_copy(update={"proxy_secret": ""})
    scope = {
        "type": "http",
        "headers": [
            (b"x-authentik-username", b"marc"),
            (b"x-authentik-groups", b"rvmc-owner"),
            (b"x-rvmc-proxy", b""),
        ],
    }
    with pytest.raises(Exception):  # HTTPException 401 untrusted proxy
        appmod.auth.current_user(Request(scope), cfg)


def test_proxy_ok_helper_dict_and_headers(appmod):
    from starlette.datastructures import Headers

    ok = appmod.auth._proxy_ok
    cfg = appmod.config
    assert ok({"x-rvmc-proxy": PROXY_SECRET}, cfg) is True
    assert ok(Headers({"X-RVMC-Proxy": PROXY_SECRET}), cfg) is True  # case-insensitive
    assert ok({"x-rvmc-proxy": "wrong"}, cfg) is False
    assert ok({}, cfg) is False
    assert ok({"x-rvmc-proxy": PROXY_SECRET}, cfg.model_copy(update={"proxy_secret": ""})) is False


# ============================================================================
# 2. _McpGate — forged username needs the secret; tokens are self-authenticating
# ============================================================================
def _run_gate(appmod, headers, pid="demo"):
    called = {"inner": False}

    async def inner(scope, receive, send):
        called["inner"] = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    gate = appmod._McpGate(inner, appmod.config.mcp_token, pid)
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(m):
        sent.append(m)

    asyncio.run(gate(scope, receive, send))
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    return called["inner"], status


def test_mcpgate_forged_username_without_secret_is_401(appmod):
    admitted, status = _run_gate(appmod, {"x-authentik-username": "attacker"})
    assert admitted is False
    assert status == 401


def test_mcpgate_username_with_secret_admitted(appmod):
    admitted, _ = _run_gate(appmod, {"x-authentik-username": "marc", "x-rvmc-proxy": PROXY_SECRET})
    assert admitted is True


def test_mcpgate_valid_token_without_secret_still_admitted(appmod):
    # The shared MCP token is self-authenticating; it is NOT gated by the proxy secret.
    admitted, _ = _run_gate(appmod, {"x-rvmc-mcp-token": appmod.config.mcp_token})
    assert admitted is True


# ============================================================================
# 3. user_from_mcp — a forged authentik header without the secret yields no identity
# ============================================================================
def test_user_from_mcp_username_without_secret_not_trusted(appmod):
    # Only an x-authentik-username, no proxy secret, no OWUI header, no bearer: the authentik
    # branch is skipped and there is no other identity -> PermissionError (not an owner!).
    with pytest.raises(PermissionError):
        appmod.auth.user_from_mcp({"x-authentik-username": "attacker"}, appmod.config, "demo")


def test_user_from_mcp_username_with_secret_trusted(appmod):
    u = appmod.auth.user_from_mcp(
        {
            "x-authentik-username": "marc",
            "x-authentik-groups": "rvmc-owner",
            "x-rvmc-proxy": PROXY_SECRET,
        },
        appmod.config,
        "demo",
    )
    assert u.username == "marc"
    assert u.role == "owner"


def test_user_from_mcp_pipe_separated_groups(appmod):
    # The Authentik outpost joins groups with "|"; MCP must read them like REST does.
    u = appmod.auth.user_from_mcp(
        {
            "x-authentik-username": "marc",
            "x-authentik-groups": "rvmc-users|rvmc-owner",
            "x-rvmc-proxy": PROXY_SECRET,
        },
        appmod.config,
        "demo",
    )
    assert u.groups == ["rvmc-users", "rvmc-owner"]
    assert u.role == "owner"


# ============================================================================
# 4. /plugins — guest-vs-operator origin split
# ============================================================================
@pytest.fixture
def plugin_world(appmod, world, monkeypatch):
    """Bind a fake registry for project `demo` with one request-handler path + a web UI."""
    from vmctl_core.plugins.runtime import PluginResponse

    class FakeReg:
        def serve_request(self, preq):
            if preq.path == "scripts/xml.php":
                return PluginResponse(body="<data/>", content_type="application/xml", status=200)
            return None

        def serve_web(self, path):
            return "<html>ui</html>"

    monkeypatch.setitem(appmod.project_plugins, "demo", FakeReg())
    return appmod


def _make_request(appmod, path_after, client_host, headers=None, method="GET"):
    from starlette.requests import Request

    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": method,
        "path": f"/plugins/{path_after}",
        "raw_path": f"/plugins/{path_after}".encode(),
        "query_string": b"",
        "headers": hdrs,
        "client": (client_host, 40000) if client_host else None,
        "state": {},
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    return Request(scope, receive)


def _serve(appmod, req, path_after):
    return asyncio.run(appmod.serve_plugin(path_after, req))


def test_plugins_guest_reaches_request_handler(plugin_world):
    appmod = plugin_world
    req = _make_request(appmod, "demo/scripts/xml.php", "192.168.122.50")
    resp = _serve(appmod, req, "demo/scripts/xml.php")
    assert resp.status_code == 200
    assert resp.body == b"<data/>"
    assert resp.media_type == "application/xml"


def test_plugins_guest_non_handler_path_is_404_not_web(plugin_world):
    # A guest hitting a non-request-handler path gets 404 — it must NOT fall through to the
    # plugin UI (serve_web), which would leak plugin state to an unauthenticated origin.
    appmod = plugin_world
    req = _make_request(appmod, "demo/index.html", "192.168.122.50")
    with pytest.raises(Exception) as ei:  # HTTPException 404
        _serve(appmod, req, "demo/index.html")
    assert getattr(ei.value, "status_code", None) == 404


def test_plugins_nonguest_no_secret_is_401(plugin_world):
    # A tenant container in the docker range (not a guest, no proxy secret) is rejected.
    appmod = plugin_world
    req = _make_request(appmod, "demo/scripts/xml.php", "172.18.0.9")
    with pytest.raises(Exception) as ei:
        _serve(appmod, req, "demo/scripts/xml.php")
    assert getattr(ei.value, "status_code", None) == 401


def test_plugins_trusted_authorized_operator_served(plugin_world):
    appmod = plugin_world
    req = _make_request(
        appmod,
        "demo/scripts/xml.php",
        "172.18.0.9",  # arrives via Traefik; trust comes from the secret, not the IP
        headers=ak("marc", ["rvmc-owner"]),
    )
    resp = _serve(appmod, req, "demo/scripts/xml.php")
    assert resp.status_code == 200
    assert resp.body == b"<data/>"


def test_plugins_trusted_operator_without_project_access_403(plugin_world):
    # Trusted hop, real identity, but the operator is not a member of `demo` -> 403.
    appmod = plugin_world
    req = _make_request(
        appmod,
        "demo/scripts/xml.php",
        "172.18.0.9",
        headers=ak("stud", ["proj-other", "rvmc-users"]),
    )
    with pytest.raises(Exception) as ei:
        _serve(appmod, req, "demo/scripts/xml.php")
    assert getattr(ei.value, "status_code", None) == 403


def test_plugins_trusted_operator_web_ui_served(plugin_world):
    # A non-handler path over the trusted hop DOES serve the plugin UI (operator, authorized).
    appmod = plugin_world
    req = _make_request(appmod, "demo/index.html", "172.18.0.9", headers=ak("marc", ["rvmc-owner"]))
    resp = _serve(appmod, req, "demo/index.html")
    assert resp.status_code == 200
    assert b"ui" in resp.body


# ============================================================================
# 5. auth_mode=local is unaffected — owner with no secret at all
# ============================================================================
def test_local_mode_owner_without_secret(appmod):
    from starlette.requests import Request

    cfg = appmod.config.model_copy(update={"auth_mode": "local", "proxy_secret": ""})
    req = Request({"type": "http", "headers": []})
    u = appmod.auth.current_user(req, cfg)
    assert u.username == "local"
    assert u.role == "owner"


def test_local_mode_mcp_owner_without_secret(appmod):
    cfg = appmod.config.model_copy(update={"auth_mode": "local", "proxy_secret": ""})
    u = appmod.auth.user_from_mcp({}, cfg, "demo")
    assert u.role == "owner"
