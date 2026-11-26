"""rvmc's OWN agentic loop — the analyst that drives a research VM to revive an artwork.

Unlike the OWUI chat (where OWUI owns the loop and rvmc only provides tools), THIS is rvmc's own
brain: a **pydantic-ai** tool-calling agent that rvmc drives, with a step budget, the revival
playbook as its system prompt, and the controller's capabilities as tools. It is exposed to OWUI —
and any MCP client — as a single ``agent_run`` MCP tool ("the agent IS a tool"), so OWUI can hand a
whole goal ("revive this artwork and tell me if it runs") to rvmc, which executes it end-to-end.

Tools come from the SHARED ``rvmc.capabilities`` registry — the SAME definitions ``mcp_tools.build_mcp``
exposes to OWUI — so the agent has parity with the OWUI ``/mcp/<pid>`` surface by construction (minus
``agent_run`` itself and the admin-only tools; the two binary/Image tools are excluded too). Every
capability is registered from its JSON schema via ``Tool.from_schema``; the handler validates
instance ownership (agent stays in its project) and calls the capability with the agent's deps.

Same framework the autopsy analyst uses: pydantic-ai over an OpenAI-compatible ``LiteLLMProvider``.
Cost: the loop bills the project's **group LiteLLM key** (``ctl.ai_key_for_project`` — the BYO-AI
mapping), falling back to the configured ``llm_key``. Model + endpoint come from rvmc config
(``agent_model`` + ``llm_url``). No endpoint configured → the agent reports "not configured".

Seam: pydantic_ai is import-banned outside this module (ruff TID251) — the rest of rvmc stays
framework-free, exactly as in autopsy.
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass, field
from typing import Any

# pydantic_ai imports are MODULE-LEVEL (not lazy) so ``get_type_hints`` can resolve the tools'
# ``RunContext[AgentDeps]`` annotations (``from __future__ import annotations`` stringifies them).
# This whole module is the import-ban seam; agent.py itself is imported lazily (the ``agent_run`` MCP
# tool does ``from .agent import run_agent``), so pydantic_ai only loads when the agent is actually used.
from pydantic_ai import Agent, RunContext, Tool  # noqa: TID251
from pydantic_ai.models.openai import OpenAIChatModel  # noqa: TID251
from pydantic_ai.providers.litellm import LiteLLMProvider  # noqa: TID251
from pydantic_ai.usage import UsageLimits  # noqa: TID251

from . import capabilities

log = logging.getLogger(__name__)

#: Hard ceiling on tool-call rounds — rvmc owns the loop, so it owns the budget. A revival is a dozen
#: or two steps; this stops a confused model from looping forever (and burning the group's budget).
_DEFAULT_MAX_STEPS = 40

_SYSTEM_PROMPT = """\
You are the Research VM Controller's analyst. You bring a broken born-digital artwork back to life by
driving a research VM, using the tools provided. Work autonomously toward the goal, then report.

The revival loop — follow it in order:
1. Call `autopsy_report` FIRST (what the work is), then `revival_plan` — it compiles the report into
   the exact ORDERED {tool, args} sequence to run ("$vm" = the id `start_vm` returns). Follow that
   plan, adapting per what you observe.
2. `start_vm` the suggested golden (or the closest in `list_catalog`). Then `capture_start` so you
   don't miss the first network calls.
3. Get the artwork running: use `guest_run`/`guest_python` and the in-guest tools to launch the entry
   point the report named; drive the GUI with `guest_send_keys`/`guest_click` if needed.
4. Verify: call `check_running` — alive, the framebuffer `renders` verdict (valid even on an agentless
   guest), network reached vs predicted endpoints, and a `promotable` verdict for the evmc hand-off.
   Judge from its signals whether the work actually came up.
5. If it did NOT come up healthy (not alive, a black/blank/frozen screen, an error dialog, or it
   exits immediately): DIAGNOSE THE CAUSE BEFORE FIXING. Pick the `diagnose-wont-run` technique and
   use the debug faculties — the SAME eyes/ears/eval on every OS: `read_screen` (the on-screen
   error/dialog as text — works on every tier, the ONLY signal on agentless DOS), `launch_probe` (why
   the entry point failed to start — exit code, stderr, the DLL/runtime it named), `read_logs` and
   `capture_summary` (the guest logs + what it reached). `instance_capabilities.debug` says which
   faculties this guest supports. Form ONE specific hypothesis for WHY, THEN choose the matching FIX
   technique and apply it. Re-verify. Never jump to a fix before a signal points to the cause.
6. Close the loop: `create_snapshot` or `savepoint_create` a known-good state, then `record_revival`
   (revived true/false + notes + the snapshot id) so the outcome is durable and feeds exhibition.
7. If the task is to build a conservation plugin: `plugin_scaffold`, `write_plugin_file` the
   manifest/plugin.py/web, then `plugin_bind` and check it loaded.

Revival techniques — a growing library of named recipes for specific obstacles. When you hit a
problem, match it to a technique by its "when to use", then call `revival_technique(technique_id)`
for the full recipe (problem, tools, ordered steps, caveats) and follow it. Techniques compose — a
revival often needs several. If none fit, use the generic fallback and flag for a human.

Per-OS reality — the era machines behave very differently; adapt how you drive them. On a fresh VM
call `instance_capabilities` FIRST to see what actually works, then:
- All guests use VA1. Read `guest_status(probe=true)` for hello metadata and its advertised tools.
  `guest_run` invokes run_shell; `guest_python` invokes run_script with lang=python. An unsupported
  tool returns an explicit error. Use the guest's advertised tools rather than assuming OS parity.
- Windows 98: legacy drivers and low resolution can limit networking and GUI automation.
- A SINGLE-LANE vioser connection serializes calls. TCP permits independent concurrent streams.
- Classic Mac OS 9 has no Unix shell: use guest_python where run_script is advertised. Mac OS X
  Tiger can run `osascript` through guest_run. Use VA1 key tokens such as {cmd}q and {enter},
  screen coordinates for guest_click, and the id from guest_list_windows for guest_window_action.
Trust the live hello tools list and `instance_capabilities` when choosing an operation.

Rules:
- NEVER invent instance ids — get them from `list_instances`/`start_vm`.
- Prefer the era-correct machine; don't run a 1999 work on Windows 11 unless asked.
- If a tool errors, read the error and adapt — don't repeat the same call blindly.
- When done (or stuck), STOP calling tools and give a concise final report: what you did, whether the
  work runs, what it reached on the network, and anything a human must still check.
"""
_SYSTEM_PROMPT += "\n" + capabilities.UNTRUSTED_CONTENT_RULE + "\n"


@dataclass
class AgentDeps:
    """What every tool needs: the controller, the project scope, the acting user. ``tools_used``
    records the call sequence for the result; ``on_step`` is an optional progress callback."""

    ctl: Any
    pid: str
    user: Any
    tools_used: list[str] = field(default_factory=list)
    on_step: Any = None


def _step(deps: AgentDeps, name: str, detail: str = "") -> None:
    deps.tools_used.append(name)
    if deps.on_step is not None:
        with contextlib.suppress(Exception):
            deps.on_step(f"{name}({detail})" if detail else name)


def _validate_instance(ctl, pid: str, instance_id: str) -> None:
    """The agent's equivalent of build_mcp's ``_check`` — an instance the model names must exist AND
    belong to THIS project. Keeps the agent confined to its project even if the model invents an id."""
    try:
        inst = ctl.registry.get_instance(instance_id)
    except KeyError:
        raise ValueError(
            f"instance '{instance_id}' not found — call list_instances first to get valid ids"
        ) from None
    if inst.project_id != pid:
        raise ValueError(f"instance {instance_id} is not in project {pid}")


def _model(base_url: str, api_key: str, model: str) -> Any:
    """An ``OpenAIChatModel`` addressed by alias, backed by ONE LiteLLM provider — the autopsy seam."""
    return OpenAIChatModel(model, provider=LiteLLMProvider(api_base=base_url, api_key=api_key))


def _make_tool(cap: capabilities.Capability) -> Tool:
    """Wrap one shared capability as a pydantic-ai tool from its JSON schema (no per-tool signature).
    The handler records the step, validates instance ownership for instance-scoped tools, and calls
    the capability with the agent's (ctl, pid, user)."""

    def handler(ctx: RunContext[AgentDeps], **args: Any) -> Any:
        deps: AgentDeps = ctx.deps
        _step(deps, cap.name, str(args.get("instance_id") or args.get("base") or ""))
        if cap.scope == "instance":
            _validate_instance(deps.ctl, deps.pid, args.get("instance_id", ""))
        return cap.fn(deps.ctl, deps.pid, deps.user, **args)

    return Tool.from_schema(
        handler,
        name=cap.name,
        description=cap.description,
        json_schema={"type": "object", **cap.params},
        takes_ctx=True,
    )


def _system_prompt() -> str:
    """The base playbook + the live revival-technique MENU (loaded from the technique catalog).

    The agent sees each technique's ``id — when-to-use`` here and pulls the full recipe on demand via
    the ``revival_technique`` tool — so the library is choose-from-a-menu, not one fixed wall of text.
    A new technique in ``technique-catalog.yaml`` shows up here automatically, no prompt edit.

    Degrades safely: if the catalog is missing/corrupt, the agent still starts on the base playbook
    (it can also browse via the ``list_revival_techniques`` tool) rather than failing to build."""
    try:
        from rvmc.techniques.catalog import index_prose

        menu = index_prose()
    except Exception:  # a bad catalog must not brick agent startup
        log.warning(
            "technique catalog unavailable — starting on the base playbook without the menu"
        )
        return _SYSTEM_PROMPT
    return (
        _SYSTEM_PROMPT
        + "\n\nRevival technique library — call `revival_technique(technique_id)` for a recipe:\n"
        + menu
    )


def _build_agent(model_obj: Any) -> Any:
    """Build the pydantic-ai agent with the FULL shared toolset (parity with OWUI's /mcp surface)."""
    tools = [_make_tool(cap) for cap in capabilities.REGISTRY.values() if cap.agent]
    return Agent(model_obj, deps_type=AgentDeps, system_prompt=_system_prompt(), tools=tools)


def run_agent(
    ctl, pid: str, user, task: str, *, max_steps: int = _DEFAULT_MAX_STEPS, on_step=None
) -> dict:
    """Run rvmc's own agent for ``task`` on project ``pid``. Sync (FastMCP runs tools off the event
    loop, so ``agent.run_sync`` is safe here). Returns ``{reply, done, configured, steps, tools_used}``
    and NEVER raises — a broken tool becomes data the model adapts to; a transport/limit failure ends
    the run with a diagnostic reply and whatever it managed."""
    cfg = ctl.config
    base_url = getattr(cfg, "llm_url", "") or ""
    model = getattr(cfg, "agent_model", "") or ""
    if not (base_url and model):
        return {
            "reply": "AI not configured: set RVMC_LLM_URL + RVMC_AGENT_MODEL.",
            "configured": False,
            "done": False,
            "steps": 0,
            "tools_used": [],
        }
    # Bill the project's group key (BYO-AI); fall back to the configured service key.
    api_key = ctl.ai_key_for_project(pid) or getattr(cfg, "llm_key", "") or "sk-nokey"

    deps = AgentDeps(ctl=ctl, pid=pid, user=user, on_step=on_step)
    agent = _build_agent(_model(base_url, api_key, model))
    try:
        result = agent.run_sync(task, deps=deps, usage_limits=UsageLimits(request_limit=max_steps))
    except Exception as exc:  # gateway / key / step-limit / tool death → partial, never crash
        log.warning("agent[%s] run failed (%s: %s)", pid, type(exc).__name__, exc)
        return {
            "reply": f"(agent stopped — {type(exc).__name__}: {exc})",
            "configured": True,
            "done": False,
            "steps": len(deps.tools_used),
            "tools_used": deps.tools_used,
        }
    steps = len(deps.tools_used)
    with contextlib.suppress(Exception):
        # pydantic-ai 2.x: `usage` is a PROPERTY (it was a method in 1.x). Calling it raises
        # TypeError, which the suppress below would swallow — the step count would silently
        # fall back to the tool count and no one would ever see why.
        steps = result.usage.requests
    return {
        "reply": result.output,
        "configured": True,
        "done": True,
        "steps": steps,
        "tools_used": deps.tools_used,
    }


__all__ = ["AgentDeps", "run_agent"]
