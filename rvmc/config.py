"""rvmc runtime configuration (env-overridable, prefix RVMC_)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# This repo's root (research-vm-controller/). The real conservation plugins are NOT
# kept in this core repo — they live in ONE external folder, each its own git-tracked
# repo, discovered by scanning for per-plugin manifest.yaml. For local dev that folder
# defaults to the sibling `rvmc-plugins/` next to this repo; deploy overrides RVMC_PLUGINS_DIR.
_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_PLUGINS_HOME = _REPO_ROOT.parent / "rvmc-plugins"


class RvmcConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RVMC_", env_file=".env", extra="ignore")

    # where the registry, overlays and rendered XML live
    state_dir: Path = Field(default=Path(".rvmc"))
    # catalog of base images (paths inside resolve relative to this file's dir)
    catalog_path: Path = Field(default=Path("bases/catalog.yaml"))
    # extra catalogs for per-artwork bases, kept out of git: every *.yaml here is loaded after
    # catalog_path (absolute paths only). Empty = none. Deploy sets RVMC_WORK_CATALOG_DIR.
    work_catalog_dir: Path | None = None
    # global plugin registry: the ONE external folder of real conservation plugins (each
    # its own git repo), kept OUT of this core repo. `plugin new` scaffolds here too.
    # Override with RVMC_PLUGINS_DIR (deploy mounts the folder); default = sibling rvmc-plugins/.
    plugins_dir: Path = Field(default=_DEFAULT_PLUGINS_HOME)
    # per-artwork drives (research/68) — one dir per artwork holding the original
    # files + helpers + every stage's output. Empty = <state_dir>/drives.
    drives_root: str = ""

    @property
    def drives_root_path(self) -> Path:
        return Path(self.drives_root) if self.drives_root else self.state_dir / "drives"

    # artwork-autopsy service (stage 1: analysis — research/68 §3.5). The compose
    # profile `autopsy` in deploy/ runs it with its drive-backend storage rooted at
    # THIS controller's drives_root. Empty = analysis feature off.
    autopsy_url: str = ""  # e.g. http://127.0.0.1:8100 (RVMC_AUTOPSY_URL)

    # evmc-catalog service (stage 3: the exhibition "done" shelf — research/29 §8). Runs
    # over the SAME drives_root; when set, list_bundles hands back the per-bundle baked-zip
    # download URL so the handoff is reachable from here. Empty = link off.
    catalog_url: str = ""  # e.g. http://127.0.0.1:8090 (RVMC_CATALOG_URL)

    # public domain the stack routes on (auth./chat./llm./app.<domain>); matches
    # STACK_DOMAIN in deploy/.env. Used by the /etc/hosts helper (rvmc.hosts).
    stack_domain: str = "vmctl.local"

    # libvirt connection + clone defaults
    libvirt_uri: str = "qemu:///system"
    network: str = "default"
    emulator: str = "/usr/bin/qemu-system-x86_64"
    # Per-project network isolation (net-isolation hardening, task #23). When on, each
    # started guest joins its project's OWN isolated libvirt net (rvmc.libvirt_net —
    # rvmc-p<idx>, 10.177.<idx>.0/24, no <forward>) instead of the shared `network`
    # above, so guests in different projects can never reach one another. Host services
    # (router/webstore/transparent) then resolve a request's project from the DESTINATION
    # gateway it hit (unspoofable) with the legacy source-IP scan as fallback, and bind
    # 0.0.0.0 to serve every project gateway. OFF keeps the shared-virbr0 behaviour; a
    # migrated project moves to its isolated net on its next start (RVMC_PER_PROJECT_NET).
    # Default ON: per-project isolation is the model (legacy shared-virbr0 projects are
    # disposable + re-created on their next start). Set RVMC_PER_PROJECT_NET=0 to opt out.
    per_project_net: bool = True

    agent_tcp_port: int = 9009

    # web server (Phase 2)
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # noVNC screen proxy.
    # security/47 (C4/Stage B): default to loopback so the raw port is NOT exposed on the
    # LAN. On the box the controller + websockify bind 0.0.0.0 (set RVMC_API_HOST=0.0.0.0 /
    # RVMC_WEBSOCKIFY_LISTEN=0.0.0.0 in the systemd unit) and a default-deny host firewall
    # restricts access: it ACCEPTs the docker bridges (172.16.0.0/12) -> :8000/:6080 before
    # the DROP policy so Traefik (on vmctl_default, gw 172.18.0.1) can reach them while a LAN
    # peer cannot. Do NOT bind 172.17.0.1 — Traefik is not on the default docker bridge, so
    # 172.17.0.1 is unreachable and the app/screen go dead (see deploy/README.md + the
    # reference firewall at deploy/rvmc-input-firewall.sh).
    websockify_port: int = 6080
    websockify_listen: str = "127.0.0.1"

    # Auth mode. Two values:
    #   "forward" (DEFAULT, the hardened multi-tenant deployment): identity comes SOLELY from
    #     Authentik forward-auth headers — no dev/cookie shim, no dev-owner fallback,
    #     headerless => 401. Group membership (below) is the only authority.
    #   "local" (opt-in single-user self-host, RVMC_AUTH_MODE=local): no auth at all. Every
    #     request is the local owner (sees + does everything); Authentik/OWUI-OIDC are not
    #     required and never called. For a solo self-hoster running the workbench locally —
    #     assumes the controller is NOT publicly exposed. This is an EXPLICIT switch, not the
    #     silent dev fallback the forward-auth stance forbids: the default stays "forward".
    # Any value other than "local" is treated as "forward" (fail closed to the hardened path).
    auth_mode: str = "forward"
    # RBAC (authentik mode): group membership is the only authority.
    admin_groups: list[str] = ["rvmc-admin"]
    owner_groups: list[str] = ["rvmc-owner"]

    # --- trusted proxy-hop shared secret (security: forged-identity hardening) ---
    # In auth_mode=forward, X-authentik-* identity is trusted ONLY when the request also
    # carries `X-RVMC-Proxy` == this value (the trusted Traefik hop injects it via the
    # strip-ak customRequestHeaders, overwriting any client copy). A request reaching :8000
    # directly (a tenant code-server container via host.docker.internal, or any LAN peer the
    # host firewall lets through the docker range) lacks it and is rejected. Empty =>
    # forward-auth fails closed (401): the header-only identity is never trusted without it.
    proxy_secret: str = ""  # RVMC_PROXY_SECRET

    # libvirt guest-bridge ranges (virbr0, 192.168.122.0/24 by default — same net as
    # wbc_guest_gateway/webstore_bind_ip below). Used ONLY by the /plugins guest-origin
    # allowance: a Flash/Director guest on this bridge hits an artwork's request-handler
    # path directly on :8000 and cannot do auth, so a client whose source IP is in one of
    # these CIDRs is allowed the backend request-handler (no plugin UI/state). Env
    # RVMC_GUEST_NETWORK_CIDRS is comma-separated.
    # NoDecode: pydantic-settings would JSON-decode a list field from the env before the
    # validator runs, so a comma-separated value failed with SettingsError.
    guest_network_cidrs: Annotated[list[str], NoDecode] = ["192.168.122.0/24"]

    @field_validator("plugins_dir", mode="after")
    @classmethod
    def _abs_plugins_dir(cls, v: Path) -> Path:
        # A relative RVMC_PLUGINS_DIR override resolves against CWD; the default is already
        # absolute (anchored at this repo). Keeps discovery independent of where rvmctl runs.
        return v if v.is_absolute() else (Path.cwd() / v).resolve()

    @field_validator("guest_network_cidrs", mode="before")
    @classmethod
    def _split_guest_cidrs(cls, v):
        # Accept a comma-separated string or a JSON array from the env
        # (RVMC_GUEST_NETWORK_CIDRS) as well as a native list from the YAML config / defaults.
        if isinstance(v, str):
            if v.lstrip().startswith("["):
                return json.loads(v)
            return [s.strip() for s in v.split(",") if s.strip()]
        return v

    # Authentik admin API — per-project forward-auth provisioning (research/07 §2.3).
    # On the box: base http://127.0.0.1 + host auth.<domain> (loopback behind Traefik);
    # token is AUTHENTIK_BOOTSTRAP_TOKEN from deploy/.env (set RVMC_AUTHENTIK_TOKEN).
    # external_host = public origin the project routes live under (app.<domain>).
    authentik_url: str = ""  # e.g. http://127.0.0.1  (RVMC_AUTHENTIK_URL)
    authentik_host: str = ""  # Host: header, e.g. auth.<domain> (RVMC_AUTHENTIK_HOST)
    authentik_token: str = ""  # admin API token (RVMC_AUTHENTIK_TOKEN)
    authentik_external_host: str = ""  # public origin, default https://app.<stack_domain>

    # /mcp gate: allow if Authentik header present OR this token matches
    # (X-RVMC-MCP-Token). No default: unset (RVMC_MCP_TOKEN) => the MCP endpoints are not mounted.
    mcp_token: str = ""

    # AI chat engine = OWUI. OWUI owns the model catalog + the agentic tool loop;
    # we do NOT pick models here. Empty => chat reports "not configured".
    owui_url: str = ""  # e.g. https://chat.research-vm.xx.yy
    owui_api_key: str = ""  # service key (per-user keys handled later)
    owui_role_sync_interval: int = 120  # auto-promoter cadence (s) — sync OWUI UI roles
    # from Authentik groups (OWUI #15551); 0 = off

    # rvmc's OWN agent (rvmc/agent.py) — a controlled tool-calling loop rvmc drives, exposed to OWUI
    # as the `agent_run` MCP tool. It reaches the LiteLLM endpoint at ``llm_url`` (below), billed to
    # the project's group key (BYO-AI) with ``llm_key`` as the fallback. ``agent_model`` is the alias
    # it drives (wants a capable tool-calling model). Empty ``llm_url``/``agent_model`` => not configured.
    agent_model: str = ""  # RVMC_AGENT_MODEL

    # per-project workspace spawner (code-server etc.) — research/24
    code_server_image: str = "codercom/code-server:latest"
    stack_network: str = "vmctl_default"  # the compose network Traefik is on
    # Cross-project isolation: each project's spawned containers (code-server + wbc/
    # redis/pywb) live on their OWN docker network `proj_<pid>` instead of the shared
    # stack net, so project A can't reach project B's containers (code-server runs
    # --auth none). The spawner `docker network connect`s this Traefik container to each
    # project net so Traefik can still route /project_<pid>/{code,wbc}/. Override if the
    # stack's Traefik container is renamed (default = live stack's name).
    traefik_container: str = "vmctl-traefik-1"
    # where the spawner + wbc write their Traefik file-provider routes (RVMC_TRAEFIK_DYNAMIC_DIR);
    # unset => spawning a code-server / wayback proxy fails instead of writing into the CWD
    traefik_dynamic_dir: Path | None = None
    spawner_work_dir: str = ""  # default: <state_dir>/projects
    # how the controller invokes docker. Plain `docker`: the service user is in the docker
    # group, and only then does a pull use its ~/.docker/config.json (registry logins such as
    # harbor.zkm.de); `sudo -n docker` would read root's config instead.
    docker_cmd: str = "docker"
    # privilege-escalation prefix for the root-only host calls (iptables, root-owned log tails)
    sudo_cmd: str = "sudo -n"
    # docker-cleanup janitor (research/59): skip per-project containers younger than
    # this many minutes (a spawn still settling / a just-created project in another
    # lane). Env: RVMC_JANITOR_MIN_AGE_MIN.
    janitor_min_age_min: int = 30

    # --- AI in code-server (research/28) ---------------------------------------
    # The spawner pre-installs + pre-configures an agentic coding assistant in each
    # project's code-server, wired to OWUI (chat/agent) + LiteLLM (autocomplete) and
    # the project's MCP at /mcp/<pid>. All self-hosted; degrades silently when OWUI /
    # keys are unset (no models => Continue just has no working model, no crash).
    code_ai_enable: bool = True  # seed Continue + config on spawn
    code_ai_extension: str = "Continue.continue"  # Open-VSX id (Apache-2.0, browser, MCP)
    # LiteLLM OpenAI-compatible base + key for the autocomplete role. When llm_key is
    # unset the spawner routes autocomplete through OWUI too (single key, both models
    # proven on the box); set a per-project LiteLLM virtual key for direct/attributed
    # autocomplete (research/28 §4). llm_url defaults to https://llm.<domain>/v1.
    llm_url: str = ""  # e.g. https://llm.example.org/v1
    llm_key: str = ""  # per-project LiteLLM virtual key (optional)
    # model aliases (RVMC_CODE_AI_CHAT_MODEL / RVMC_CODE_AI_AUTOCOMPLETE_MODEL); unset => that
    # role is left out of the generated continue.yaml
    code_ai_chat_model: str = ""  # chat/edit/apply role
    code_ai_autocomplete_model: str = ""  # autocomplete role (coder model)
    code_ai_owui_panel: bool = True  # add an OWUI webview panel (shared history)

    # per-project wayback-cache-proxy (wbc) — enableable feature, research/24 §5.2.
    # OFF by default per project; enabling renders+ups the self-hosted
    # wayback-cache-proxy + a redis
    # cache, one stack per project. No default image: build it from
    # github.com/zkmkarlsruhe/wayback-cache-proxy and pin it as <tag>@sha256 (RVMC_WBC_IMAGE);
    # unset => the wayback cache proxy is disabled.
    wbc_image: str = ""
    wbc_redis_image: str = "redis:7-alpine"  # per-project cache backend
    wbc_pywb_image: str = "webrecorder/pywb:latest"  # serves the project's WARC files
    wbc_port: int = 8888  # proxy + admin/landing UI port
    # Base URL the wbc chain's plugin (`type: local`) backends point at — rvmc's internal
    # /_plugin/<pid> route, reached from the wbc container over host.docker.internal. This is the
    # plugin-first routing seam (a legacy artwork's backend_host -> its modern-sources plugin).
    wbc_plugin_base_url: str = "http://host.docker.internal:8000/_plugin"
    wbc_pywb_port: int = 8080  # pywb replay port (internal to the stack)
    wbc_target_date: str = "20010911"  # default snapshot date (YYYYMMDD)
    wbc_access_mode: str = "open"  # open | allowlist
    wbc_speed: str = "56k"  # period-accurate throttle: 14.4k|28.8k|56k|isdn|dsl|none
    wbc_speed_user_override: bool = True  # let the visitor pick speed via the header-bar dropdown
    # HTTPS MITM: terminate TLS at the proxy with a per-stack trusted root CA so https
    # artworks resolve through the same archive chain as http. The proxy generates the
    # CA on first start (persisted to state/wbc/<pid>/ca); the controller installs it
    # into the guest's trust stores (Windows root store + Firefox enterprise-roots)
    # when it applies the proxy. Stack-wide default; per-project "https" can override.
    wbc_https: bool = True
    # --- guest reachability (research/24 §5.2, "auto-config the guest proxy") ---
    # The guest VM lives on libvirt's NAT bridge (virbr0, 192.168.122.0/24) — it is
    # NOT on the docker stack network, so it cannot resolve/reach wbc-project_<pid>
    # by its compose DNS name. We therefore PUBLISH each project's wbc proxy port on
    # the host, bound to the virbr0 gateway IP, at a deterministic per-project host
    # port. The guest points its browser proxy at <gateway>:<hostport>.
    #   host port = wbc_host_port_base + (numeric pid % wbc_host_port_span)
    # (proven on the box: a published/forwarded :<port> on 192.168.122.1 reaches the
    # container and the guest fetches through it.)
    wbc_guest_gateway: str = "192.168.122.1"  # virbr0 gateway the guest can reach
    wbc_host_port_base: int = 28800  # per-project published proxy ports start here
    wbc_host_port_span: int = 1000  # …and wrap within this many ports
    # Transparent intercept (rvmc.transparent): capture every guest's tcp :80 + DNS at the
    # host firewall for each project that needs its gateway (wbc.gateway_needed) and relay
    # it to that project's wbc/router — no guest proxy setting involved. The stack-wide
    # listener + its INPUT ACCEPT are set up at API start (wbc_transparent_* below).
    # Front-door router (P2): the in-process HTTP proxy the guest points at INSTEAD of wbc for a
    # router-flipped project (plugin rung-0 served in-process, wbc demoted to a fetch rung). Runs
    # alongside wbc; the transparent :80 door relays to it when router_primary is on.
    router_gateway_enable: bool = True
    router_gateway_port: int = (
        28080  # gateway:port the router listens on (distinct from wbc/transparent)
    )
    # PRIMARY egress: when true, the transparent :80 door relays to the router (the L0-plugin →
    # L1-proxy ladder; passing the pid it knows via a trusted X-RVMC-Pid header the single-listener
    # router keys on) instead of wbc directly — wbc becomes a fetch rung the router calls.
    router_primary: bool = False
    # VA1 retries reuse the same request id, including mutations.
    guest_call_max_attempts: int = 2
    # power stop/restart: seconds to wait for the guest's own clean shutdown before the hard
    # power-off fallback (RVMC_GRACEFUL_STOP_TIMEOUT). Per-OS overrides: Win98 halt timeout.
    graceful_stop_timeout: float = 90.0
    # agent heartbeat: every N seconds one raw ``ping`` to each running instance's agent
    # (guest_status reads the result instead of probing itself). 0 = off.
    agent_heartbeat_interval: float = 10.0
    # consecutive missed pings before guest_status / the instance view call an agent
    # unreachable; 1..N-1 misses read as "slow" (one slow ping on an emulated Mac is no outage)
    agent_unreachable_misses: int = 3
    guest_call_retry_backoff: float = 0.25
    # The mac9 tier sits on the shared libvirt NAT bridge (not an isolated rvmc-p net).
    mac9_net_bridge: str = "virbr0"
    wbc_transparent_enable: bool = True  # run the stack-wide transparent listener
    wbc_transparent_port: int = 28700  # gateway port the DNAT redirects raw :80 to
    wbc_transparent_ports: list[str] = ["80"]  # guest dports the DNAT catches
    wbc_transparent_connect_timeout: float = 20.0  # upstream (wbc proxy) connect timeout
    # :443 door: tcp :443 to the synthetic DNS pool (198.18.0.0/15) lands here; the hostname
    # comes from the pool IP / the ClientHello SNI and is CONNECTed through the project's wbc
    wbc_transparent_tls_port: int = 28701
    wbc_transparent_tls_idle_timeout: float = 300.0  # splice: close after this long w/o bytes
    # --- guest Firefox hardening for archived content (HSTS + TLS) -------------
    # Firefox keeps its OWN NSS/HSTS state. HSTS — the cached
    # SiteSecurityServiceState.txt PLUS the compiled-in preload list — forces https on
    # hundreds of domains AND refuses cert overrides/downgrades, so MITM'd archived https
    # (even with a trusted root CA) errors out. Conservation owns the VM and serves period
    # content, so HSTS enforcement is OFF in the guest browser. Applied through the
    # AutoConfig (mozilla.cfg) + per-profile user.js when the CA is installed.
    wbc_guest_disable_hsts: bool = True  # disable HSTS preload + wipe cached HSTS state
    wbc_guest_relax_tls: bool = (
        True  # allow old TLS + don't block mixed/active content (period pages)
    )
    # Stack-wide auto-enable (RVMC_WBC_AUTO_ENABLE). When true, every newly created
    # project gets its OWN wbc instance enabled automatically, inheriting the stack
    # defaults above (target_date/speed/access) — per-project config can still
    # override them later. This is the *static* boot value; the live flag + the
    # inherited defaults are managed at runtime via state/wbc-global.json (admin UI),
    # which takes precedence once written. Semantics: per-project auto-on, NOT one
    # shared proxy (a shared proxy would lose per-project WARC scoping).
    wbc_auto_enable: bool = False

    # --- guest web store (research/69) — http://vmctl.local/ inside EVERY guest ---
    # A plain-HTML, HTTP/1.0, no-TLS, no-JS file server on the virbr0 gateway that
    # serves the requesting guest ITS project's artwork drive (datalink/artwork/
    # helpers) — the always-on complement to the datalink CD. Per-project scoping is
    # by guest source IP (DHCP lease -> instance -> project); unknown IPs get 403.
    webstore_enable: bool = True
    webstore_hostname: str = "vmctl.local"  # dnsmasq dns-host record on the libvirt net
    webstore_bind_ip: str = "192.168.122.1"  # virbr0 gateway (same as wbc_guest_gateway)
    # The server binds this HIGH port (a user service can't bind :80); an idempotent
    # iptables nat REDIRECT (applied at startup via the sudo_cmd prefix) maps
    # gateway:80 -> this port so bare `http://vmctl.local/` works in legacy browsers.
    webstore_port: int = 18080
    webstore_redirect_port80: bool = True  # apply the :80 REDIRECT at startup
    # Bonus lane back: a no-JS multipart form upload into work/datalink/files/
    # (marked source=guest). Uses the shared uploads sanitizer.
    webstore_upload_enable: bool = True
    webstore_upload_max_mb: int = 512

    # --- unified file portal (research/69) — per-project/-instance file view -----
    # Cap for host-side uploads (the /files + /uploads intake) AND for a guest->host
    # pull, so a runaway file can't fill the drive or OOM the controller. Streamed to
    # disk (never fully buffered) and enforced as it flows. Aligns with the webstore
    # upload cap; kept as its own knob so the API and the legacy web store tune apart.
    files_max_mb: int = 512
    # Raw bytes per agent read_file/write_file call when a transfer loops over
    # chunks, further bounded by the negotiated VA1 max_frame.
    # Capped at 128 KiB because the virtio-serial (vioser) lane wedges on a reply that
    # overflows the host port buffer: a 128 KiB payload → ~174 KiB base64 reply transfers
    # cleanly, but ≥256 KiB stalls the WriteFile and desyncs the connect-per-RPC lane
    # (verified on the winxp/win11 goldens, 2026-07-18). TCP goldens (win2000/tiger) have
    # no such ceiling, but 128 KiB is fine for them too (more round-trips, negligible on-box).
    files_chunk_kb: int = 128


def load_config() -> RvmcConfig:
    """Load settings from a YAML config file (the source of truth), falling back
    to env/defaults. Looked up in order: $RVMC_CONFIG, ./rvmc.yaml,
    ~/vmctl/rvmc.yaml. The file wins over env so ops edits live in one place."""
    candidates = [
        os.environ.get("RVMC_CONFIG"),
        "rvmc.yaml",
        os.path.expanduser("~/vmctl/rvmc.yaml"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            with open(p) as fh:
                data = yaml.safe_load(fh.read()) or {}
            return RvmcConfig(**data)
    return RvmcConfig()
