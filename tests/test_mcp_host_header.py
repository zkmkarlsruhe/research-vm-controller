"""The mounted MCP endpoint must answer under the public Host (issue: OWUI chat, 2026-09-08).

FastMCP auto-enables the SDK's DNS-rebinding protection when its `host` is the default
127.0.0.1 — which it is for a server that is mounted into rvmc's FastAPI app instead of
binding its own socket. The frozen allowlist (127.0.0.1/localhost/[::1]) rejected every
request arriving through Traefik with `421 Misdirected Request`, so OWUI resolved no tools
and the model narrated tool calls as prose instead of running them.
"""

import anyio
import httpx

from rvmc.mcp_tools import build_mcp, mcp_asgi_app

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


def _initialize(host: str) -> int:
    # through the SAME builder production mounts, so the transport settings under test
    # (mount-root path, stateless, Host check off) are the ones that actually ship
    app = mcp_asgi_app(build_mcp(ctl=None, pid=None))

    async def go() -> int:
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as c,
        ):
            r = await c.post(
                f"http://{host}/",
                json=INIT,
                headers={"Accept": "application/json, text/event-stream"},
            )
            return r.status_code

    return anyio.run(go)


def test_public_host_is_not_misdirected():
    # Host: app.<domain> — what Traefik forwards for the OWUI tool-server connection.
    assert _initialize("app.vmctl.org") == 200


def test_loopback_host_still_works():
    assert _initialize("localhost:8000") == 200
