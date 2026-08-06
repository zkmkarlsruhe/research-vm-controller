"""rvmc adapter: concrete router rungs + per-project router assembly.

The hosting-agnostic ladder lives in ``vmctl_core.router``; here we bind it to rvmc's two
data-plane backends:

* ``PluginRung`` (rung 0) — the plugin gets FIRST refusal. ``can_handle`` matches the flow
  against the project's loaded plugins' ``effective_claims`` (host/port/proto/method/path);
  ``handle`` forwards the WHOLE request (method + body, which the old wbc ``local`` rung dropped)
  to ``serve_request``. A claim that matched but produced no handler answer is **Terminal**
  (owned-but-absent) — the artwork's baked backend host must NOT silently get archive/live web.
* ``WbcRung`` (rung N) — wbc demoted to one HTTP archive rung. It forwards the flow to the
  project's wbc forward proxy (GET; archives are GET by nature) and returns the bytes, or DECLINE
  on a chain miss. The HTTP call is injected so it is unit-testable without a live wbc.

This module is pure assembly + adapters; the live listener that builds ``Flow`` s from guest
requests and calls ``Router.route`` is the cutover step (kept separate so this lands testably).
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from vmctl_core.plugins import PluginRegistry
from vmctl_core.plugins.runtime import PluginRequest, PluginResponse
from vmctl_core.router import DECLINE, Flow, Handled, Outcome, Router, Terminal, claim_matches


def _split_path_query(raw: str | None) -> tuple[str, dict[str, str]]:
    """A raw request path (maybe with ?query) → (path, query-dict). Last value wins per key."""
    if not raw:
        return "", {}
    parsed = urllib.parse.urlsplit(raw)
    query = {
        k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    return parsed.path, query


@dataclass
class PluginRung:
    """Rung 0: the project's plugins, matched by their manifest claims."""

    registry: PluginRegistry
    name: str = "plugin"

    def _claims(self):
        for lp in self.registry.loaded:
            yield from lp.manifest.effective_claims()

    def can_handle(self, flow: Flow) -> bool:
        # Plugins claim application traffic only (http / router-terminated https).
        if flow.proto not in ("http", "https"):
            return False
        return any(claim_matches(c, flow) for c in self._claims())

    def handle(self, flow: Flow) -> Outcome:
        path, query = _split_path_query(flow.path)
        req = PluginRequest(
            method=flow.method or "GET",
            path=path,
            query=query,
            headers=dict(flow.headers or {}),
            body=flow.body or b"",
        )
        resp = self.registry.serve_request(req)  # raises propagate (router surfaces 502)
        if resp is not None:
            return Handled(resp)
        # A claim matched (can_handle was True) but no handler answered: the plugin OWNS this
        # host and the answer is absent -> stop the ladder, do NOT fall through to archive/live.
        return Terminal(status=404)


@dataclass
class WbcRung:
    """Rung N: the wbc forward proxy for this project (archive/cache/live), GET-shaped.

    ``fetch(flow) -> (status, content_type, body) | None`` performs the actual proxied GET
    (None = chain miss). Injected so this is testable without a live wbc container.
    """

    fetch: Callable[[Flow], tuple[int, str, bytes] | None]
    name: str = "wbc"

    def can_handle(self, flow: Flow) -> bool:
        return flow.proto in ("http", "https")

    def handle(self, flow: Flow) -> Outcome:
        got = self.fetch(flow)
        if got is None:
            return DECLINE  # chain MISS — nothing archived/live for this URL
        status, content_type, body = got
        return Handled(PluginResponse(body=body, content_type=content_type, status=status))


def build_project_router(registry: PluginRegistry, wbc_fetch: Callable | None) -> Router:
    """Assemble a project's ladder: plugin rung-0 first, then wbc (if a fetch is provided).

    A plugin-only project (no archiving) gets just rung-0; a project with archiving on adds
    the wbc rung below it. Mirrors the gateway-vs-archiving decouple at the router layer."""
    rungs: list = [PluginRung(registry)]
    if wbc_fetch is not None:
        rungs.append(WbcRung(wbc_fetch))
    return Router(rungs=rungs)
