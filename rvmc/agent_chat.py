"""Chat-beside-the-VM via OWUI (research/16 Option 2).

OWUI is the engine: it owns the **model catalog** and runs the agentic tool loop
server-side through its MCP tool-server connection to our `/mcp`. This module is a
thin proxy — it forwards the conversation to OWUI's chat API, injects the current
VM as context, and lets OWUI pick/run the model the user selected. We do NOT
hardcode models here (per marc). Gated on `owui_url` (deploy OWUI to enable).
"""

from __future__ import annotations

import httpx


def _headers(config, key: str | None = None) -> dict:
    h = {"Content-Type": "application/json"}
    bearer = key or config.owui_api_key
    if bearer:
        h["Authorization"] = f"Bearer {bearer}"
    return h


def list_models(config) -> list:
    """OWUI's available models (OWUI decides what's offered)."""
    if not config.owui_url:
        return []
    try:
        r = httpx.get(
            config.owui_url.rstrip("/") + "/api/models", headers=_headers(config), timeout=20
        )
        r.raise_for_status()
        data = r.json()
        return data.get("data", data) if isinstance(data, dict) else data
    except Exception:
        return []


_NOT_CONFIGURED = {
    "reply": "AI chat is not configured — deploy OWUI and set `owui_url` in rvmc.yaml. "
    "OWUI owns the model catalog and runs the tools.",
    "configured": False,
}


def _completions(
    config, sysmsg: dict, messages: list, model: str, tool_ids: list[str], key: str | None = None
) -> dict:
    """Drive OWUI's OpenAI-compatible chat endpoint server-side. OWUI resolves
    `tool_ids` against its registered MCP servers and runs the agentic loop. Never
    raises — degrades to a `configured` reply with the error text instead.

    `key` = the OWUI bearer to authenticate as (the per-user key for the persisted
    panel path, so OWUI forwards the REAL user to /mcp; defaults to the service key for
    the legacy stateless proxy)."""
    if not config.owui_url:
        return dict(_NOT_CONFIGURED)
    avail = [(m.get("id") if isinstance(m, dict) else m) for m in list_models(config)]
    # Try the chosen model first, then fall back through the rest: an upstream model can
    # be **rate-limited / in cooldown** (e.g. LiteLLM "No deployments available" → OWUI
    # 400) at any moment, and we don't want that to kill the whole chat. Rate-limit 400s
    # return fast, so trying a few alternates is cheap.
    candidates = [c for c in ([model] + [m for m in avail if m != model]) if c][:5]
    if not candidates:
        return {"reply": "AI not configured: no models available from OWUI.", "configured": False}
    last_err = None
    for cand in candidates:
        body = {
            "model": cand,
            "messages": [sysmsg, *messages],
            "stream": False,
            "tool_ids": tool_ids,
        }
        try:
            r = httpx.post(
                config.owui_url.rstrip("/") + "/api/chat/completions",
                headers=_headers(config, key),
                json=body,
                timeout=180,
            )
            r.raise_for_status()
            j = r.json()
            return {
                "reply": j["choices"][0]["message"].get("content", ""),
                "model": cand,
                "configured": True,
            }
        except Exception as e:
            last_err = e
            continue
    return {
        "reply": f"(all models unavailable right now — last error: {last_err})",
        "model": candidates[0],
        "configured": True,
    }


def _project_tool_id(project_id: str) -> str:
    """OWUI tool id for a project's MCP — MUST match the connection id the OWUI
    registrar (rvmc.owui) writes: info.id = `VMCTL_<PID>`. OWUI references a
    tool-server connection's tools as `server:mcp:<connection-id>`."""
    return f"server:mcp:VMCTL_{project_id.upper()}"


def chat(config, ctl, user, instance_id: str, messages: list, model: str = "") -> dict:
    """Chat scoped to ONE instance (legacy/per-VM entrypoint). Injects the live VM as
    context so the agent operates THIS screen via the project's MCP tools."""
    if not config.owui_url:
        return dict(_NOT_CONFIGURED)
    inst = ctl.registry.get_instance(instance_id)
    view = ctl.instance_view(inst)
    label = f'{inst.id} "{inst.name}"' if inst.name else inst.id
    sysmsg = {
        "role": "system",
        "content": f"You are an assistant docked beside a live VM screen (instance {label}, "
        f"base {inst.base_id}, state {view['state']}, project {inst.project_id}). Use the "
        f"project's MCP tools to inspect and operate THIS VM. Caller role: {user.role}.",
    }
    return _completions(config, sysmsg, messages, model, [_project_tool_id(inst.project_id)])


def project_sysmsg(ctl, user, project_id: str, instance_id: str = "") -> dict:
    """Build the project-scoped system message (optionally focused on the VM the user
    is looking at). Shared by the stateless proxy and the persisted-chat path."""
    # List the project's live instances so the agent uses REAL ids (the #1 failure mode
    # is the model inventing a placeholder id like "vm-12345" instead of listing first).
    try:
        parts = []
        for i in ctl.list_instances(project_id):
            iid = i["id"] if isinstance(i, dict) else getattr(i, "id", "?")
            st = (i.get("state") if isinstance(i, dict) else getattr(i, "state", "")) or "?"
            nm = i.get("name") if isinstance(i, dict) else getattr(i, "name", None)
            label = f'{iid} "{nm}"' if nm else iid
            parts.append(f"{label} ({st})")
        idlist = ", ".join(parts) or "(none yet — start one)"
    except Exception:
        idlist = "(call list_instances)"
    focus = ""
    if instance_id:
        try:
            inst = ctl.registry.get_instance(instance_id)
            view = ctl.instance_view(inst)
            label = f'{inst.id} "{inst.name}"' if inst.name else inst.id
            focus = (
                f" The researcher is currently looking at instance {label} "
                f"(base {inst.base_id}, state {view['state']}) — operate THIS VM "
                f"unless asked otherwise."
            )
        except Exception:
            focus = ""
    return {
        "role": "system",
        "content": f"You are an assistant docked beside the VM screens of project "
        f"{project_id}. Use the project's MCP tools to inspect and operate its VMs. "
        f"This project's current instances are: {idlist}. ALWAYS target one of these "
        f"real instance ids (or call list_instances) — NEVER invent or guess an id "
        f"such as 'vm-12345'.{focus} Caller role: {user.role}.",
    }


def chat_project(
    config, ctl, user, project_id: str, messages: list, model: str = "", instance_id: str = ""
) -> dict:
    """Chat scoped to a PROJECT (the workspace entrypoint). If `instance_id` is given
    (the VM the researcher is looking at) it's injected as the focus so the agent drives
    that screen; otherwise the agent operates over the project's VMs broadly. Either
    way OWUI runs the project's MCP tools server-side, gated by the caller's access."""
    if not config.owui_url:
        return dict(_NOT_CONFIGURED)
    sysmsg = project_sysmsg(ctl, user, project_id, instance_id)
    return _completions(config, sysmsg, messages, model, [_project_tool_id(project_id)])
