"""Regression coverage for the 2026-08-01 flow/correctness fixes (fix/flow-bugs-rvmc).

Each test pins one confirmed defect so a re-regression fails loudly:
  * HIGH-2  wbc.up() must NOT pass --remove-orphans (it shares the compose project with the
            code-server and would reap it).
  * HIGH-3  every mutating project-scoped MCP tool must enforce the read-only token scope.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace


# ── HIGH-2: wbc.up() must not pass --remove-orphans ────────────────────────────────────────────
def test_wbc_up_does_not_pass_remove_orphans(tmp_path):
    from rvmc.wbc import WbcProxy

    calls: list[tuple] = []

    class _Wbc(WbcProxy):
        def __init__(self):
            self.dyn = tmp_path / "dyn"
            self.cfg = SimpleNamespace(traefik_dynamic_dir=self.dyn)
            self.image = "img"
            self.port = 8080
            self.nets = None

        def proxy_running(self, pid):
            return True

        def get_config(self, pid):
            return {"enabled": False}

        def _render_config(self, pid, cfg):
            return str(tmp_path / "config.yaml")

        def _compose_file(self, pid):
            return tmp_path / f"{pid}.compose.yml"

        def _render_compose(self, pid, cfg, cfg_path):
            return "services: {}"

        def _compose(self, pid, *args):
            calls.append(args)
            return SimpleNamespace(returncode=0, stderr="", stdout="")

        def _spawner(self):
            return SimpleNamespace(_attach_traefik=lambda pid: None)

        def _route_file(self, pid):
            return tmp_path / f"{pid}.route"

        def guest_proxy_addr(self, pid):
            return "g"

        def proxy_addr(self, pid):
            return "p"

    _Wbc().up("proj-x")
    assert calls, "expected a compose invocation"
    assert calls[0] == ("up", "-d")
    assert "--remove-orphans" not in calls[0]


# ── HIGH-3: every mutating project-scoped MCP tool enforces the read-only scope ────────────────
# The mutating project-scoped tools (no {pid}/{iid} path param → me()'s central scope check can't
# be the guard) must each call _deny_read_only. Verify by AST that their bodies contain the call.
_MUTATING_TOOLS = {
    "start_vm",
    "agent_run",
    "analysis_start",
    "analysis_confirm",
    "analysis_cancel",
    "wbc_enable",
    "wbc_disable",
    "helpers_add",
    "savepoint_create",
    "promote",
    "plugin_scaffold",
    "write_plugin_file",
    "plugin_bind",
    "datalink_build",
}


def test_mutating_project_scoped_mcp_tools_enforce_read_only():
    src = Path("rvmc/mcp_tools.py").read_text()
    tree = ast.parse(src)
    found: dict[str, bool] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in _MUTATING_TOOLS:
            calls = {
                n.func.id
                for n in ast.walk(node)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            }
            found[node.name] = "_deny_read_only" in calls
    missing = sorted(t for t in _MUTATING_TOOLS if not found.get(t))
    assert not missing, f"mutating MCP tools missing _deny_read_only guard: {missing}"
