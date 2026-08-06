"""rvmc's own agent (rvmc/agent.py): the config gate + a real pydantic-ai loop over a stub controller,
driven by pydantic-ai's TestModel so no network/LLM is touched."""

from types import SimpleNamespace
from typing import ClassVar

import pytest

from rvmc.config import RvmcConfig

_USER = SimpleNamespace(username="marc")


class _Base:
    def __init__(self, bid, os):
        self.id, self.os, self.agent = bid, os, True


class _Catalog:
    bases: ClassVar = [_Base("winxp-sp3", "windows-xp"), _Base("win98", "windows-98")]


class _StubCtl:
    def __init__(self, tmp_path, llm_url="https://llm.test/v1", key="sk-group"):
        self.config = RvmcConfig(
            _env_file=None, state_dir=tmp_path, llm_url=llm_url, agent_model="zkm/gwdg-mistral"
        )
        self._key = key

    def catalog(self):
        return _Catalog()

    def ai_key_for_project(self, pid):
        return self._key


def test_agent_has_full_shared_toolset_parity():
    """The agent builds its tools from the SAME shared registry OWUI's /mcp uses — so it has parity
    (not the old curated handful), minus agent_run (recursion) and the admin/binary tools."""
    from rvmc import capabilities

    names = {c.name for c in capabilities.REGISTRY.values() if c.agent}
    assert len(names) >= 70  # full surface, not ~11
    assert {
        "autopsy_report",
        "start_vm",
        "guest_run",
        "guest_python",
        "guest_send_keys",
        "guest_reg_read",
        "capture_summary",
        "wbc_enable",
        "wbc_apply_guest_proxy",
        "datalink_build",
        "create_snapshot",
        "plugin_scaffold",
        "plugin_bind",
        "helpers_add",
        "verify_running",
        "record_revival",  # tier-3 close-the-loop
        "instance_capabilities",  # per-OS quirks grounding
        "revival_plan",  # structured {tool,args} runbook
        "list_revival_techniques",  # the technique library — browse
        "revival_technique",  # the technique library — full recipe
    } <= names
    assert "agent_run" not in names  # no recursion


def test_agent_system_prompt_carries_the_technique_menu():
    """The assembled system prompt embeds the revival-technique index (choose-from-a-menu), so a new
    technique in the catalog surfaces to the agent with no prompt edit."""
    from rvmc.agent import _system_prompt

    prompt = _system_prompt()
    assert "revival_technique(technique_id)" in prompt
    assert "live-endpoint-reshim" in prompt  # a seeded technique id shows in the menu
    assert "dead-host-archive-replay" in prompt


def test_agent_prompt_carries_per_os_quirks():
    """The agent playbook surfaces per-OS reality (so it doesn't `click` on Mac OS 9 or assume Win98
    has networking) and points at instance_capabilities for the grounded truth."""
    from rvmc.agent import _SYSTEM_PROMPT

    for s in ("Windows 98", "Mac OS 9", "SINGLE-LANE", "osascript", "instance_capabilities"):
        assert s in _SYSTEM_PROMPT


def test_agent_not_configured_without_endpoint(tmp_path):
    from rvmc.agent import run_agent

    out = run_agent(_StubCtl(tmp_path, llm_url=""), "aw1", _USER, "boot it")
    assert out["configured"] is False and out["done"] is False and out["steps"] == 0


def test_agent_runs_a_tool_and_reports(tmp_path, monkeypatch):
    """A full pydantic-ai loop: TestModel calls the (no-network) list_catalog tool against the stub
    controller, then returns — proving the agent drives rvmc's tools and reports back."""
    pytest.importorskip("pydantic_ai")
    from pydantic_ai.models.test import TestModel

    import rvmc.agent as agentmod

    # Swap the real LiteLLM-backed model for TestModel, which exercises the loop offline.
    monkeypatch.setattr(agentmod, "_model", lambda *a, **k: TestModel(call_tools=["list_catalog"]))

    out = agentmod.run_agent(_StubCtl(tmp_path), "aw1", _USER, "list the available goldens")
    assert out["configured"] is True
    assert out["done"] is True
    assert "list_catalog" in out["tools_used"]
    assert out["steps"] >= 1
