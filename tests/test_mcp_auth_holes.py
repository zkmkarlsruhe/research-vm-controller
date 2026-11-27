"""Auth holes found in the 2026-09-08 sweep — each test fails on the pre-fix code.

The MCP channel is reached by OWUI, by the per-project code-servers (whose bearer the ARTWORK
can read) and by external agents with minted tokens. Everything below assumes the caller already
holds one of those tokens, which is exactly the containment the per-project token exists for.
"""

import json

import pytest

from rvmc import auth
from rvmc.config import RvmcConfig
from rvmc.mcp_access_tokens import McpAccessTokens

SHARED = "owui-shared-mcp-token"
OWUI = {"Authorization": f"Bearer {SHARED}"}  # the channel credential rvmc/owui.py registers


def _cfg(**kw):
    return RvmcConfig(proxy_secret="s3cret", authentik_url="", mcp_token=SHARED, **kw)


# --- A1: the forwarded OWUI role is not a free admin upgrade ------------------------------------


def test_forged_owui_admin_role_without_the_proxy_secret_stays_researcher(monkeypatch):
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: [])
    user = auth.user_from_mcp(
        {**OWUI, "X-OpenWebUI-User-Name": "mallory", "X-OpenWebUI-User-Role": "admin"}, _cfg()
    )
    assert user.role != "admin"
    assert not auth.is_admin(user)


def test_owui_admin_role_behind_the_trusted_hop_is_honoured(monkeypatch):
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: [])
    user = auth.user_from_mcp(
        {
            **OWUI,
            "X-OpenWebUI-User-Name": "marc",
            "X-OpenWebUI-User-Role": "admin",
            "X-RVMC-Proxy": "s3cret",
        },
        _cfg(),
    )
    assert auth.is_admin(user)


# --- forwarded OWUI identity is bound to OWUI's channel credential -----------------------------


def test_owui_identity_on_the_shared_token_is_the_caller(monkeypatch):
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: ["proj-demo"])
    for h in (OWUI, {"X-RVMC-MCP-Token": SHARED}):
        user = auth.user_from_mcp(
            {**h, "X-OpenWebUI-User-Name": "Karin%20Wild", "X-RVMC-Proxy": "s3cret"}, _cfg(), "demo"
        )
        assert user.username == "Karin Wild"
        assert user.groups == ["proj-demo"]


@pytest.mark.parametrize(
    "creds",
    [
        {},
        {"Authorization": "Bearer " + "0" * 64},  # a project code-server's HMAC bearer
        {"Authorization": "Bearer rvmctl_demo_deadbeef"},  # a minted token that does not resolve
        {"X-RVMC-MCP-Token": SHARED + "x"},
    ],
)
def test_owui_identity_on_any_other_credential_is_ignored(monkeypatch, creds):
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: ["rvmc-owner"])
    with pytest.raises(PermissionError):
        auth.user_from_mcp(
            {**creds, "X-OpenWebUI-User-Email": "owner@zkm.de", "X-RVMC-Proxy": "s3cret"},
            _cfg(),
            "demo",
        )


def test_forwarded_groups_and_role_on_a_per_project_token_do_not_elevate(tmp_path, monkeypatch):
    """A minted per-project token is held by a researcher or their code-server; the OWUI identity
    headers it carries are ignored and its real groups come from Authentik only."""
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: ["proj-demo"])
    cfg = _cfg(state_dir=str(tmp_path))
    tok = McpAccessTokens(cfg).mint("demo", "stud")["token"]
    user = auth.user_from_mcp(
        {
            "Authorization": f"Bearer {tok}",
            "X-OpenWebUI-User-Name": "marc",
            "X-OpenWebUI-User-Groups": "rvmc-owner",
            "X-OpenWebUI-User-Role": "admin",
            "X-RVMC-Proxy": "s3cret",
        },
        cfg,
        "demo",
    )
    assert user.username == "stud"
    assert user.groups == ["proj-demo"]
    assert not auth.is_admin(user)
    # and on OWUI's own channel the groups header is not read either
    monkeypatch.setattr(auth, "_authentik_groups", lambda *a, **k: [])
    user = auth.user_from_mcp(
        {**OWUI, "X-OpenWebUI-User-Name": "mallory", "X-OpenWebUI-User-Groups": "rvmc-owner"},
        cfg,
        "demo",
    )
    assert user.groups == []
    assert not auth.is_admin(user)


# --- A4: a revoke that could not be written must not report success -----------------------------


def test_revoke_raises_when_the_store_cannot_be_written(tmp_path, monkeypatch):
    store = McpAccessTokens(_cfg(state_dir=str(tmp_path)))
    minted = store.mint("demo", "marc", label="t", scopes=["read-only"])
    tid = minted["id"]

    def boom(*a, **k):
        raise OSError("read-only filesystem")

    monkeypatch.setattr(McpAccessTokens, "_save", boom)
    with pytest.raises(OSError):
        store.revoke("demo", tid)
    # the row is still there, so memory and disk agree and the token keeps working until an
    # operator fixes the disk — better than reporting a revoke that never happened
    assert store.verify(minted["token"], "demo") is not None


def test_mint_that_cannot_be_persisted_does_not_hand_out_a_token(tmp_path, monkeypatch):
    store = McpAccessTokens(_cfg(state_dir=str(tmp_path)))
    monkeypatch.setattr(McpAccessTokens, "_save", lambda self: (_ for _ in ()).throw(OSError()))
    with pytest.raises(OSError):
        store.mint("demo", "marc", label="t", scopes=["read-only"])
    assert json.loads(json.dumps(store.list("demo"))) == []


# --- A2: gate and scope check agree on where a token may appear ---------------------------------


def test_token_candidates_covers_both_headers_the_gate_accepts():
    both = auth.token_candidates(
        {"Authorization": "Bearer rvmctl_a_1", "X-RVMC-MCP-Token": "rvmctl_a_2"}
    )
    assert both == ["rvmctl_a_1", "rvmctl_a_2"]
    # the second header alone is a valid way in, so the scope check must see it
    assert auth.token_candidates({"x-rvmc-mcp-token": "rvmctl_a_2"}) == ["rvmctl_a_2"]
    assert auth.token_candidates({"Authorization": "Basic nope"}) == []


def test_gate_and_scope_check_use_the_same_helper():
    """Both call sites resolve tokens through auth.token_candidates. They diverged once — the
    gate accepted X-RVMC-MCP-Token while the read-only check read only Authorization — and a
    read-only token in the other header could then call mutating tools."""
    import pathlib

    api_src = pathlib.Path("rvmc/api.py").read_text()
    tools_src = pathlib.Path("rvmc/mcp_tools.py").read_text()
    assert "auth.token_candidates(" in api_src
    assert "auth.token_candidates(" in tools_src
    # and no call site re-implements the parse
    assert 'h.get("x-rvmc-mcp-token")' not in tools_src


# --- A3: the shipped default token refuses to publish an MCP channel ----------------------------


@pytest.mark.parametrize("token", ["changeme-mcp-token", ""])
def test_default_mcp_token_refuses_to_mount(tmp_path, monkeypatch, token):
    """A deployment that never sets RVMC_MCP_TOKEN (empty default) or still carries the old
    public default would publish a channel without a secret. REST stays up (so the box is
    reachable and says why), MCP does not."""
    import importlib
    import os

    from starlette.routing import Mount

    os.environ["RVMC_STATE_DIR"] = str(tmp_path)
    os.environ["RVMC_MCP_TOKEN"] = token
    os.environ["RVMC_AUTHENTIK_URL"] = ""
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    try:
        mcp_mounts = [
            r for r in api.app.router.routes if isinstance(r, Mount) and r.path.startswith("/mcp")
        ]
        assert mcp_mounts == []
        assert any(getattr(r, "path", "") == "/api/v1/version" for r in api.app.router.routes)
    finally:
        os.environ.pop("RVMC_MCP_TOKEN", None)
        importlib.reload(cfgmod)
        importlib.reload(api)
