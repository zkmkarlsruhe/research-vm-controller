"""Per-project MCP bearer tokens (cross-project containment fix).

Background: every project's code-server seeds a Continue config whose MCP server entry
carries a bearer token. Until now that bearer was the SINGLE shared ``config.mcp_token``
— the same value baked into EVERY project's container. Because a code-server runs
``--auth none`` with an integrated terminal, a member of project A could read that token
from their own ``~/.continue/config.yaml`` and replay it against ``/mcp/<B>/`` to drive
another project's VMs. (The ``app.<domain>`` route has no Authentik forward-auth, so the
``_McpGate`` shared-token branch is the only thing authorizing those requests.)

Fix: give each project its OWN bearer, derived as ``HMAC-SHA256(mcp_token, "mcp:"+pid)``.
The secret (``mcp_token``) never leaves the controller; only the per-project digest is
baked into a container, so reading project A's token reveals nothing usable against B.

This module is the single source of truth for the derivation so the spawner (which
renders the token into the Continue config) and the controller's ``_McpGate`` (which
validates it) agree. ``verify_project_token`` accepts the per-project token AND — as a
transitional fallback — the raw shared token, so the gate keeps working while configs
are re-rendered. Pass ``allow_shared=False`` once every container has a per-project
token to fully retire the shared bearer.
"""

from __future__ import annotations

import hashlib
import hmac


def project_mcp_token(shared_secret: str, pid: str) -> str:
    """The per-project MCP bearer for ``pid``. Deterministic (stable across restarts)
    and one-way: knowing one project's token does not reveal the shared secret or any
    other project's token. Returns the empty string if no shared secret is configured
    (so callers degrade exactly like the old ``mcp_token or ""`` path)."""
    secret = (shared_secret or "").encode()
    if not secret:
        return ""
    msg = f"mcp:{pid}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_project_token(
    shared_secret: str, pid: str, presented: str, *, allow_shared: bool = True
) -> bool:
    """True if ``presented`` is the correct bearer for ``pid``.

    Accepts the per-project token always; accepts the raw shared secret only while
    ``allow_shared`` is set (transitional — lets the gate keep authorizing requests
    from containers whose config predates this change). Constant-time comparisons."""
    presented = presented or ""
    if not presented:
        return False
    expected = project_mcp_token(shared_secret, pid)
    if expected and hmac.compare_digest(presented, expected):
        return True
    return bool(allow_shared and shared_secret and hmac.compare_digest(presented, shared_secret))
