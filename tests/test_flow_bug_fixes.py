"""Regression coverage for the 2026-08-01 flow/correctness fixes (fix/flow-bugs-rvmc).

Each test pins one confirmed defect so a re-regression fails loudly:
  * HIGH-1  the P3 TCP-failover helper for a vioser guest must bind a DISTINCT socket path
            (never the live vioser lane libvirt bound), so _primary_ok keeps probing the real
            lane and a genuine recovery is detected.
  * HIGH-2  wbc.up() must NOT pass --remove-orphans (it shares the compose project with the
            code-server and would reap it).
  * HIGH-3  every mutating project-scoped MCP tool must enforce the read-only token scope.
  * HIGH-4  poll-queue commands must expire (deadline) and be purged on a VM lifecycle
            transition, so an abandoned mutation can't run against reverted state.
  * LOW-14  a timed-out await must not leak a late-stored result.
"""

from __future__ import annotations

import ast
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from vmctl_core.instance import VMInstance

from rvmc.controller import ResearchController
from rvmc.poll_queue import PollQueue


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    c = ResearchController()
    c.registry.create_project("p")
    c.registry.add_instance(
        VMInstance(
            id="i1",
            project_id="p",
            base_id="win7",
            domain_name="rvmc-p-i1",
            overlay_path=str(tmp_path / "i1.qcow2"),
            xml_path=str(tmp_path / "i1.xml"),
        )
    )
    return c


# ── HIGH-1: the fallback helper binds a distinct socket, not the live vioser lane ──────────────
class _FakeHelper:
    def __init__(self, sock, guest_host, guest_port=9009, token=None):
        self.sock_path = Path(str(sock))
        self.guest_host = guest_host
        self.alive = True

    def start(self):
        return self

    def stop(self):
        self.alive = False


def test_fallback_sock_path_is_distinct_from_vioser_lane(ctl):
    inst = ctl.registry.get_instance("i1")
    base = ctl.agent_sock_path(inst.domain_name)
    fb = ctl._fallback_sock_path(inst.domain_name)
    assert fb != base
    assert str(fb).endswith(".fallback.sock")
    # the vioser lane path is untouched (libvirt's live socket is never the helper's target)
    assert base.name == f"{inst.domain_name}.sock"


def test_ensure_tcp_helper_fallback_uses_distinct_path_and_key(ctl, monkeypatch):
    import rvmc.tcp_helper as th

    monkeypatch.setattr(th, "TcpHelper", _FakeHelper)
    inst = ctl.registry.get_instance("i1")

    legacy_path = ctl._ensure_tcp_helper(inst, "10.0.0.5")  # legacy-TCP tier (base path)
    fb_path = ctl._ensure_tcp_helper(inst, "10.9.9.9", fallback=True)  # P3 failover (distinct)

    assert str(legacy_path) == str(ctl.agent_sock_path(inst.domain_name))
    assert str(fb_path) == str(ctl._fallback_sock_path(inst.domain_name))
    assert str(fb_path) != str(legacy_path)
    # tracked under separate keys so one never tears down / clobbers the other
    assert inst.domain_name in ctl._tcp_helpers
    assert f"{inst.domain_name}#fallback" in ctl._tcp_helpers


# ── HIGH-2: wbc.up() must not pass --remove-orphans ────────────────────────────────────────────
def test_wbc_up_does_not_pass_remove_orphans(tmp_path):
    from rvmc.wbc import WbcProxy

    calls: list[tuple] = []

    class _Wbc(WbcProxy):
        def __init__(self):
            self.dyn = tmp_path / "dyn"
            self.port = 8080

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


# ── HIGH-4 / LOW-14: poll-queue expiry, purge, and no leaked late result ───────────────────────
def test_next_skips_and_drops_expired_command():
    q = PollQueue()
    q.enqueue("dom", "reg_write", {"k": "v"}, ttl=0.02)
    time.sleep(0.05)
    assert q.next("dom") is None  # expired → never handed to the guest
    assert q.depth("dom") == 0  # and dropped


def test_next_returns_unexpired_over_expired():
    q = PollQueue()
    q.enqueue("dom", "old", {}, ttl=0.02)
    time.sleep(0.05)
    fresh = q.enqueue("dom", "new", {}, ttl=30)
    cmd = q.next("dom")
    assert cmd is not None and cmd["req_id"] == fresh and cmd["name"] == "new"


def test_purge_drops_pending_and_wakes_waiters():
    q = PollQueue()
    q.enqueue("dom", "a", {}, ttl=30)
    q.enqueue("dom", "b", {}, ttl=30)
    assert q.depth("dom") == 2
    dropped = q.purge("dom")
    assert dropped == 2
    assert q.depth("dom") == 0
    assert q.next("dom") is None


def test_await_timeout_discards_late_result():
    q = PollQueue()
    req_id = q.enqueue("dom", "x", {}, ttl=30)
    dq = q._dq("dom")
    # simulate a result stored right at/after the host gives up (the put_result race)
    dq.results[req_id] = {"stale": True}
    assert q.await_result("dom", req_id, timeout=0.02) is None
    assert req_id not in dq.results  # no leaked, never-consumed result
    assert req_id not in dq.events


def test_stop_instance_purges_poll_queue(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "backend", lambda dom: MagicMock())
    ctl.poll_queue.enqueue("rvmc-p-i1", "reg_write", {}, ttl=30)
    assert ctl.poll_queue.depth("rvmc-p-i1") == 1
    ctl.stop_instance("i1")
    assert ctl.poll_queue.depth("rvmc-p-i1") == 0


def test_snapshot_revert_purges_poll_queue(ctl, monkeypatch):
    monkeypatch.setattr(ctl, "backend", lambda dom: MagicMock())
    ctl.poll_queue.enqueue("rvmc-p-i1", "reg_write", {}, ttl=30)
    ctl.snapshot_revert("i1", "ready")
    assert ctl.poll_queue.depth("rvmc-p-i1") == 0
