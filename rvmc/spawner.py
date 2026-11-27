"""Per-project workspace spawner (research/24).

For each project the controller spins a **code-server** container with that project's
plugin dir bind-mounted as the workspace (edit→reload loop, no copy step), and writes a
Traefik **file-provider** route (the live stack's docker-label provider can't reach
Docker 29's API, so we stamp a per-project dynamic file instead). Authentik per-project
forward-auth + OWUI tool-server registration are layered on top later; this module owns
the container + route + plugin-dir lifecycle.

Runs in the controller (host systemd) which has docker (service user in the docker group) + owns the
state dir. `docker compose -p project_<pid>` per project; teardown keeps the plugin dir
(the deliverable) unless explicitly purged.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

# Per-project network isolation (cross-project containment fix).
#
# Each project's spawned containers (code-server here, plus wbc/redis/pywb from
# rvmc.wbc) live ONLY on a project-private bridge network `proj_<pid>` — NOT on the
# shared stack network. Both modules use the SAME compose project name
# (`project_<pid>`), so the `proj` network is shared between this compose file and the
# wbc compose file and created once. The network is NOT `external` here: compose owns
# its lifecycle and removes it on the LAST `down` of either fragment.
#
# Why this closes the hole: code-server runs `--auth none`, so before this fix a member
# of project A could, from its integrated terminal, reach `code-project_<B>:8080` (also
# `--auth none`) and other projects' stack services on the shared `vmctl_default` net,
# bypassing Traefik's per-project forward-auth. With each project on its own bridge,
# Docker's network isolation blocks A<->B entirely.
#
# Traefik (vmctl-traefik-1, on vmctl_default) must still route to code-project_<pid> /
# wbc-project_<pid>: on `up` the spawner runs `docker network connect proj_<pid>
# <traefik>` so Traefik straddles both nets; on `down` it disconnects so compose can
# delete the network. The controller (forward-auth + MCP) stays reachable via
# `host.docker.internal` (extra_hosts host-gateway) and the public app URL through
# Traefik — neither depends on the shared stack net.
_NET = "proj_{pid}"


_COMPOSE = """\
name: project_{pid}
services:
  code:
    image: {image}
    container_name: code-project_{pid}
    user: "1000:1000"
    environment:
      DOCKER_USER: coder
    # Keep the controller (forward-auth / MCP) reachable after we drop off the shared
    # stack net: host-gateway resolves to the docker bridge gateway = the host running
    # the controller on :8000.
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - {plugins_dir}:/home/coder/project:rw
      - code_{pid}_config:/home/coder/.local/share/code-server
{ai_volumes}    command: ["--auth","none","--disable-telemetry","--bind-addr","0.0.0.0:8080",
              "--abs-proxy-base-path","/project_{pid}/code","/home/coder/project"]
    networks: [proj]
    restart: unless-stopped
volumes:
  code_{pid}_config:
networks:
  proj:
    name: {net}
"""

# --- AI-in-code-server seeding (research/28) -------------------------------------
# Mounted into the code-server container; runs on every start via the image's
# ENTRYPOINTD=/entrypoint.d hook (executable scripts there run before code-server).
# It (1) FIXES the config-volume ownership bug — the named volume mounts root:root and
# `user: 1000` can't write extensions/settings there (coder has passwordless sudo),
# (2) installs the AI extension idempotently from Open-VSX, (3) seeds settings.json +
# ~/.continue/config.yaml only if absent (so a researcher's edits survive restarts).
_AI_INIT = """\
#!/bin/sh
# vmctl: AI-in-code-server setup (research/28). Idempotent; safe on every start.
set -u
SHARE="$HOME/.local/share/code-server"
sudo chown -R coder:coder "$SHARE" "$HOME/.continue" 2>/dev/null || true
mkdir -p "$SHARE/User" "$HOME/.continue" 2>/dev/null || true

EXT="{extension}"
if [ -n "$EXT" ]; then
  if ! code-server --list-extensions 2>/dev/null | grep -qi "^$EXT$"; then
    echo "vmctl: installing $EXT from Open-VSX..."
    code-server --install-extension "$EXT" 2>&1 | tail -2 || \\
      echo "vmctl: extension install failed (non-fatal)"
  fi
fi

# Seed settings.json (only if absent — respect researcher edits)
if [ ! -f "$SHARE/User/settings.json" ] && [ -f /vmctl-config/settings.json ]; then
  cp /vmctl-config/settings.json "$SHARE/User/settings.json"
fi
# Seed Continue config (always refresh from the controller-rendered template: keys/URLs
# may have changed; Continue config is generated, not hand-edited).
if [ -f /vmctl-config/continue.yaml ]; then
  cp /vmctl-config/continue.yaml "$HOME/.continue/config.yaml"
fi
echo "vmctl: AI setup done."
"""

# Continue.dev config (research/28 §4). chat/agent -> OWUI /api (per-user key, real
# identity to MCP); autocomplete -> LiteLLM /v1 (fast coder model); MCP -> /mcp/<pid>.
# Continue ignores MCP server `instructions`, so the prompt-injection rule rides as a Continue
# rule (appended to every chat/agent system prompt); JSON-quoted = a valid YAML scalar.
# One Continue model entry; a role whose model alias is unset is left out (no default model).
_CONTINUE_MODEL = """
  - name: {name}
    provider: openai
    apiBase: {api_base}
    apiKey: {api_key}
    model: {model}
    roles: [{roles}]"""

_CONTINUE_YAML = """\
name: vmctl-project-{pid}
version: 0.0.1
schema: v1
models:{models}
mcpServers:
  - name: vmctl-{pid}
    type: streamable-http
    url: {mcp_url}
    requestOptions:
      headers:
        Authorization: "Bearer {mcp_token}"
rules:
  - name: vmctl-untrusted-guest-content
    alwaysApply: true
    rule: {untrusted_rule}
"""

# Traefik file-provider route: path-based, strips the prefix (code-server reads
# X-Forwarded-Prefix). Trailing slash so /project_1/ doesn't catch /project_10/.
# security/47 (C3/M3): code-server runs --auth none, so the route is gated by a uniform
# chain: strip-ak (drop any forged identity headers) -> authentik@file (a REAL Authentik
# session; 302->login when unauth) -> p-<pid>-authz (the controller's per-project
# membership check via /projects/{pid}/authz, which owns the project->group map and
# answers 204/403) -> p-<pid>-code-strip (strip the path prefix before the backend).
# Standardized across every project (no more demo-vs-fatest drift). Gates HTTP + WS.
_ROUTE = """\
http:
  routers:
    p-{pid}-code:
      rule: "PathPrefix(`/project_{pid}/code/`)"
      entrypoints: [web]
      service: p-{pid}-code
      middlewares: [strip-ak@file, authentik@file, inject-proxy@file, p-{pid}-authz, p-{pid}-code-strip]
  middlewares:
    p-{pid}-code-strip:
      stripPrefix:
        prefixes: ["/project_{pid}/code"]
    p-{pid}-authz:
      forwardAuth:
        address: "http://host.docker.internal:8000/api/v1/projects/{pid}/authz"
        trustForwardHeader: true
  services:
    p-{pid}-code:
      loadBalancer:
        servers:
          - url: "http://code-project_{pid}:8080"
"""


def _scope_prefix() -> list[str]:
    """``systemd-run --user --scope`` when rvmc runs as a systemd --user service, else []."""
    under_user_unit = os.environ.get("INVOCATION_ID") and os.environ.get("XDG_RUNTIME_DIR")
    if under_user_unit and shutil.which("systemd-run") and shutil.which("flock"):
        return ["systemd-run", "--user", "--scope", "--quiet", "--collect"]
    return []


def run_compose(
    argv: list[str], project_dir: Path, *, timeout: float
) -> subprocess.CompletedProcess:
    """Run a ``docker compose`` call so an rvmc restart does not cut it.

    A child of rvmc lives in rvmc.service's cgroup and dies with it: an autodeploy restart
    during ``wbc/enable`` killed ``compose up`` half-way (2026-10-16 lab host, ok:false, no
    containers). Under systemd the call runs in its own transient scope, so stopping rvmc
    leaves it running. Its output goes to files, not pipes: a pipe whose reader (the old rvmc)
    is gone kills compose on its next write. ``flock`` on the project dir serializes it with
    the next rvmc's converge of the same project (shared by the spawner and the wbc, which
    share the compose project); the lock fd is inherited by compose and held until it exits,
    also when the timeout kills flock itself."""
    scope = _scope_prefix()
    if not scope:  # tests, dev shell: no service cgroup to outlive
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    project_dir.mkdir(parents=True, exist_ok=True)
    lock = project_dir / ".compose.lock"
    with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
        r = subprocess.run(
            [*scope, "flock", str(lock), *argv], stdout=out, stderr=err, text=True, timeout=timeout
        )
        out.seek(0)
        err.seek(0)
        return subprocess.CompletedProcess(argv, r.returncode, out.read(), err.read())


# One-time embedded-outpost forward-auth middleware + the /outpost.goauthentik.io/
# route (the redirect/callback handshake must reach the outpost). Written once into
# <traefik_dynamic_dir>/authentik-fa.yml; every per-project route references
# `authentik@file`. (research 07 §2.1)
from .authentik import AUTH_RESPONSE_HEADERS as _AK_HEADERS  # noqa: E402
from .capabilities import UNTRUSTED_CONTENT_RULE  # noqa: E402
from .mcp_token import project_mcp_token  # noqa: E402

log = logging.getLogger(__name__)


def traefik_dir(cfg) -> Path:
    """The Traefik file-provider dir routes are written to. No default: refuse rather than
    write route files into the CWD."""
    d = getattr(cfg, "traefik_dynamic_dir", None)
    if not d:
        raise RuntimeError(
            "traefik_dynamic_dir is not set: set RVMC_TRAEFIK_DYNAMIC_DIR to the Traefik "
            "file-provider directory"
        )
    return Path(d)


_FA_FILE = "authentik-fa.yml"
_FA = """\
# Forward-auth via the SHARED edge Authentik embedded outpost ({{origin}}
# — research 07 §2.1). Written once by the spawner IF ABSENT; per-project routes attach
# `authentik@file`. The /outpost.goauthentik.io/ route carries the login redirect/callback
# handshake to the outpost. Keep in sync with deploy/traefik/dynamic/authentik-fa.yml.
http:
  routers:
    authentik-outpost:
      rule: "PathPrefix(`/outpost.goauthentik.io/`)"
      entrypoints: [web]
      priority: 100
      service: authentik-outpost
  middlewares:
    authentik:
      forwardAuth:
        address: "{{origin}}/outpost.goauthentik.io/auth/traefik"
        trustForwardHeader: true
        authResponseHeaders:
{headers}
  services:
    authentik-outpost:
      loadBalancer:
        servers:
          - url: "{{origin}}"
""".format(headers="\n".join(f"          - {h}" for h in _AK_HEADERS))


class Spawner:
    def __init__(self, config) -> None:
        self.cfg = config
        self.work = Path(config.spawner_work_dir or (Path(config.state_dir) / "projects"))
        self.drives_root = config.drives_root_path
        d = getattr(config, "traefik_dynamic_dir", None)
        self.dyn: Path | None = Path(d) if d else None  # writes go through traefik_dir()
        self.network = config.stack_network
        self.image = config.code_server_image
        self.docker = shlex.split(config.docker_cmd)
        # The Traefik container we must attach to each project network so it can route
        # to the (now-isolated) per-project code-server / wbc. Defaults to the live
        # stack's name; override via RVMC_TRAEFIK_CONTAINER if the stack is renamed.
        self.traefik_container = getattr(config, "traefik_container", "") or "vmctl-traefik-1"

    # --- helpers ----------------------------------------------------------
    def plugins_dir(self, pid: str) -> Path:
        """The project's plugin workspace == the artwork drive's ``work/plugin/``
        (research/68) — bind-mounted into code-server as the editor root."""
        from vmctl_core.drive import ArtworkDrive

        return ArtworkDrive(self.drives_root / pid).plugin_dir

    # --- per-project network isolation -----------------------------------
    def project_net(self, pid: str) -> str:
        """The project-private docker network name. Compose (this module + rvmc.wbc,
        sharing the project name `project_<pid>`) creates it; only this project's
        containers + Traefik are ever attached."""
        return _NET.format(pid=pid)

    def _attach_traefik(self, pid: str) -> bool:
        """Connect Traefik to the project's private network so it can reach
        code-project_<pid> / wbc-project_<pid>. Idempotent (a 2nd connect is a no-op
        we swallow). Returns True if Traefik is on the net afterwards."""
        net = self.project_net(pid)
        r = subprocess.run(
            [*self.docker, "network", "connect", net, self.traefik_container],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if r.returncode == 0:
            return True
        # already-connected is success; anything else is a real failure
        return "already exists" in (r.stderr or "").lower()

    def _net_member_count(self, pid: str, *, exclude_traefik: bool = True) -> int:
        """How many containers are still attached to the project network. Used to
        decide whether it's safe to detach Traefik + let the net be removed. -1 if the
        network doesn't exist (treated as 'nothing left')."""
        net = self.project_net(pid)
        r = subprocess.run(
            [
                *self.docker,
                "network",
                "inspect",
                net,
                "--format",
                "{{range $k, $v := .Containers}}{{$v.Name}}\n{{end}}",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if r.returncode != 0:
            return -1
        names = [n for n in r.stdout.split() if n]
        if exclude_traefik:
            names = [n for n in names if n != self.traefik_container]
        return len(names)

    def _teardown_net(self, pid: str) -> None:
        """Detach Traefik + remove the project network — but ONLY once no project
        containers remain on it (the wbc fragment shares the same network under the same
        compose project name; tearing down while wbc is still up would break its
        routing). Call AFTER `compose down` has removed this fragment's containers, so
        the only non-Traefik member left would be the OTHER fragment. Best-effort.

        Kept idempotent so calling it from both the code-server and wbc `down` paths is
        safe: whichever fragment goes down last actually frees the net."""
        if self._net_member_count(pid) > 0:
            return  # the other fragment still uses the net — leave Traefik + net alone
        net = self.project_net(pid)
        subprocess.run(
            [*self.docker, "network", "disconnect", "-f", net, self.traefik_container],
            capture_output=True,
            text=True,
            timeout=60,
        )
        # net is now empty (compose may already have removed it; ignore "no such network")
        subprocess.run(
            [*self.docker, "network", "rm", net],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _external_host(self) -> str:
        eh = getattr(self.cfg, "authentik_external_host", "") or ""
        return eh or f"https://app.{getattr(self.cfg, 'stack_domain', 'vmctl.local')}"

    def _ensure_fa_file(self) -> None:
        """Write the one-time embedded-outpost forward-auth middleware + outpost
        route (idempotent — only writes if absent). The outpost origin is https://<authentik_host>;
        without RVMC_AUTHENTIK_HOST the file is not written."""
        host = (getattr(self.cfg, "authentik_host", "") or "").strip()
        if not host:
            log.warning("forward-auth file not written: set RVMC_AUTHENTIK_HOST")
            return
        dyn = traefik_dir(self.cfg)
        dyn.mkdir(parents=True, exist_ok=True)
        fa = dyn / _FA_FILE
        if not fa.exists():
            fa.write_text(_FA.format(origin=f"https://{host}"))

    def _ensure_authentik(self, pid: str) -> dict:
        """Best-effort: stamp the forward-auth file + provision the project's
        Authentik group/provider/app/binding + outpost attach. Never raises."""
        result: dict = {}
        try:
            self._ensure_fa_file()
        except (OSError, RuntimeError) as e:  # fs errors / no RVMC_TRAEFIK_DYNAMIC_DIR
            result["fa_file"] = f"error: {e}"
        try:
            from .authentik import client_from_config

            result["authentik"] = client_from_config(self.cfg).ensure_project_access(
                pid, external_host=self._external_host()
            )
        except Exception as e:
            result["authentik"] = {"ok": False, "reason": "error", "detail": str(e)}
        return result

    def _compose_file(self, pid: str) -> Path:
        return self.work / f"project_{pid}" / "compose.yml"

    def _compose(self, pid: str, *args: str) -> subprocess.CompletedProcess:
        cf = self._compose_file(pid)
        return run_compose(
            [*self.docker, "compose", "-f", str(cf), "-p", f"project_{pid}", *args],
            cf.parent,
            timeout=300,
        )

    # --- AI-in-code-server seeding (research/28) --------------------------
    def _ai_dir(self, pid: str) -> Path:
        return self.work / f"project_{pid}"

    def _llm_url(self) -> str:
        u = (getattr(self.cfg, "llm_url", "") or "").strip()
        if u:
            return u.rstrip("/")
        dom = getattr(self.cfg, "stack_domain", "vmctl.local")
        return f"https://llm.{dom}/v1"

    def _owui_api_base(self) -> str:
        """OWUI's OpenAI-compatible base (research/28 §4). owui_url + /api."""
        u = (getattr(self.cfg, "owui_url", "") or "").strip().rstrip("/")
        return f"{u}/api" if u else ""

    def _ai_key(self, owui_key: str | None) -> str:
        """Bearer for the AI models. Prefer a passed per-user OWUI key; else the
        service key (degraded — turns not owned by the real user; research/27/28)."""
        return (owui_key or getattr(self.cfg, "owui_api_key", "") or "").strip()

    def _render_ai_files(self, pid: str, owui_key: str | None = None) -> dict:
        """Write the entrypoint.d init script + code-config templates next to the
        project's compose dir, for bind-mount into the container. Returns the volume
        lines to splice into the compose (empty when AI is disabled). Idempotent."""
        if not getattr(self.cfg, "code_ai_enable", True):
            return {"volumes": "", "ok": False, "reason": "code_ai disabled"}
        d = self._ai_dir(pid)
        epd = d / "entrypoint.d"
        cfgd = d / "code-config"
        epd.mkdir(parents=True, exist_ok=True)
        cfgd.mkdir(parents=True, exist_ok=True)

        ext = getattr(self.cfg, "code_ai_extension", "Continue.continue") or ""
        init = epd / "10-ai-setup.sh"
        init.write_text(_AI_INIT.format(extension=ext))
        init.chmod(0o755)

        key = self._ai_key(owui_key)  # OWUI bearer (per-user or svc)
        owui_api = self._owui_api_base()
        chat_base = owui_api or self._llm_url()  # chat/agent -> OWUI (fall back to LiteLLM)
        # autocomplete: direct to LiteLLM only when a dedicated LiteLLM key is set; else
        # route through OWUI too (single key, both models proven live — research/28 §4).
        llm_key = (getattr(self.cfg, "llm_key", "") or "").strip()
        if llm_key:
            ac_base, ac_key = self._llm_url(), llm_key
        else:
            ac_base, ac_key = chat_base, key
        mcp_url = f"{self._external_host().rstrip('/')}/mcp/{pid}/"
        models = ""
        for name, env, attr, base, mkey, roles in (
            (
                "project-chat",
                "RVMC_CODE_AI_CHAT_MODEL",
                "code_ai_chat_model",
                chat_base,
                key,
                "chat, edit, apply",
            ),
            (
                "project-autocomplete",
                "RVMC_CODE_AI_AUTOCOMPLETE_MODEL",
                "code_ai_autocomplete_model",
                ac_base,
                ac_key,
                "autocomplete",
            ),
        ):
            model = (getattr(self.cfg, attr, "") or "").strip()
            if not model:
                log.info("continue.yaml for %s: no %s model, set %s", pid, name, env)
                continue
            models += _CONTINUE_MODEL.format(
                name=name, api_base=base, api_key=mkey or "none", model=model, roles=roles
            )
        cont = _CONTINUE_YAML.format(
            pid=pid,
            models=models or " []",
            mcp_url=mcp_url,
            # Per-project bearer (HMAC of the shared secret + pid) — NOT the raw shared
            # mcp_token, so reading project A's config can't be replayed against /mcp/<B>.
            mcp_token=project_mcp_token(getattr(self.cfg, "mcp_token", "") or "", pid),
            untrusted_rule=json.dumps(UNTRUSTED_CONTENT_RULE),
        )
        (cfgd / "continue.yaml").write_text(cont)

        # VS Code user settings: telemetry off, Continue defaults, and (optionally) the
        # OWUI webview URL so "Project Chat" opens the shared OWUI history in code-server's
        # built-in Simple Browser (research/28 §5b).
        owui_url = (getattr(self.cfg, "owui_url", "") or "").strip().rstrip("/")
        settings = {
            "telemetry.telemetryLevel": "off",
            "continue.telemetryEnabled": False,
            "workbench.startupEditor": "readme",
            "security.workspace.trust.enabled": False,
        }
        if getattr(self.cfg, "code_ai_owui_panel", True) and owui_url:
            settings["vmctl.owuiChatUrl"] = owui_url  # consumed by PROJECT-CHAT.md / Simple Browser
        (cfgd / "settings.json").write_text(json.dumps(settings, indent=2))

        # A workspace note telling the researcher how to open the shared OWUI chat panel.
        if owui_url and getattr(self.cfg, "code_ai_owui_panel", True):
            note = (
                "# AI in this editor\n\n"
                "- **Continue** (sidebar, robot icon) is your inline coding agent. It uses our\n"
                "  self-hosted models and can drive this project's VMs + author the plugin via MCP.\n"
                "- **Project Chat (shared history):** open the Command Palette → *Simple Browser: Show*\n"
                f"  → paste `{owui_url}` to get the SAME OWUI chats as the panel beside your VM.\n"
            )
            try:
                pdir = self.plugins_dir(pid)
                pc = pdir / "PROJECT-CHAT.md"
                if not pc.exists():
                    pc.write_text(note)
            except Exception:
                pass

        # compose volume lines (8-space indent under the service's `volumes:` list)
        volumes = f"      - {epd}:/entrypoint.d:ro\n      - {cfgd}:/vmctl-config:ro\n"
        return {
            "volumes": volumes,
            "ok": True,
            "owui": bool(owui_api),
            "key": bool(key),
            "mcp_url": mcp_url,
        }

    def _seed_plugin(self, pid: str) -> None:
        """Seed a starter plugin skeleton so the editor opens on a working plugin."""
        pdir = self.plugins_dir(pid)
        if any(pdir.iterdir()):
            return
        try:
            from vmctl_core.plugins.scaffold import new_plugin

            new_plugin("hello", pdir)
        except Exception:
            (pdir / "README.md").write_text(f"# project {pid} plugin workspace\n")

    # --- lifecycle --------------------------------------------------------
    def up(self, pid: str, owui_key: str | None = None) -> dict:
        """Create/start the project's code-server + write its route. Idempotent.

        `owui_key` (optional): a per-user OWUI key to bake into the IDE agent's config so
        its chat/agent turns run as the real user (research/28 §4). Defaults to the
        service key; the call site can stay `up(pid)` for the legacy/degraded path."""
        dyn = traefik_dir(self.cfg)  # fail before any container comes up without a route
        pdir = self.plugins_dir(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        self._seed_plugin(pid)
        ai = self._render_ai_files(pid, owui_key=owui_key)  # research/28
        cf = self._compose_file(pid)
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(
            _COMPOSE.format(
                pid=pid,
                image=self.image,
                plugins_dir=pdir,
                net=self.project_net(pid),
                ai_volumes=ai.get("volumes", ""),
            )
        )
        r = self._compose(pid, "up", "-d")
        # Cross-project isolation: the container is now on its OWN net (proj_<pid>),
        # unreachable from other projects. Attach Traefik so it can still route in.
        traefik_attached = self._attach_traefik(pid)
        dyn.mkdir(parents=True, exist_ok=True)
        (dyn / f"project_{pid}.yml").write_text(_ROUTE.format(pid=pid))
        # absolute URL via the public host so "Open editor" works regardless of how the
        # SPA itself was reached (the path only resolves behind Traefik, not on :8000).
        return {
            "ok": r.returncode == 0,
            "path": f"/project_{pid}/code/",
            "url": f"{self._external_host()}/project_{pid}/code/",
            "workspace": str(pdir),
            "ai": {k: ai[k] for k in ("ok", "owui", "key", "mcp_url") if k in ai},
            "net": self.project_net(pid),
            "traefik_attached": traefik_attached,
            "log": (r.stderr or r.stdout).strip()[-400:],
        }

    def start(self, pid: str) -> dict:
        r = self._compose(pid, "start")
        return {"ok": r.returncode == 0, "log": (r.stderr or r.stdout).strip()[-200:]}

    def stop(self, pid: str) -> dict:
        """Idle-stop: keep the config volume + route, just stop the container."""
        r = self._compose(pid, "stop")
        return {"ok": r.returncode == 0}

    def down(self, pid: str, *, purge: bool = False) -> dict:
        """Tear down the container (+ config volume). NEVER touches the plugin dir
        unless purge=True (the plugin is the deliverable)."""
        # `compose down` removes THIS fragment's containers first; then we detach Traefik
        # and GC the net — but only if the wbc fragment isn't still holding it.
        self._compose(pid, "down", *(["-v"] if purge else []))
        self._teardown_net(pid)
        if self.dyn and (route := self.dyn / f"project_{pid}.yml").exists():
            route.unlink()
        return {"ok": True, "purged": purge}

    def status(self, pid: str) -> dict:
        r = self._compose(pid, "ps", "--format", "{{.Service}}={{.State}}")
        out = r.stdout.strip()
        return {
            "running": "running" in out,
            "route": bool(self.dyn and (self.dyn / f"project_{pid}.yml").exists()),
            "path": f"/project_{pid}/code/",
            "detail": out,
        }
