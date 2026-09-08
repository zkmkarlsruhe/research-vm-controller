"""ResearchController — the app-level orchestrator.

Ties the backend-agnostic vmctl-core pieces (catalog, clone, registry, backend,
capture) + the noVNC proxy into the operations the CLI and web API both call.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from vmctl_core.backends.libvirt_backend import LibvirtBackend
from vmctl_core.capture import NetworkMonitor
from vmctl_core.catalog import Catalog, load_catalog
from vmctl_core.clone import clone_base
from vmctl_core.guestos import Capability, default_registry, gate_by_agent
from vmctl_core.instance import VMInstance
from vmctl_core.media import build_iso
from vmctl_core.project import Project, Registry
from vmctl_core.tools import ToolsLibrary

import rvmc

from .config import RvmcConfig
from .techniques.catalog import get_technique
from .vnc import WebsockifyManager

POWER_ACTIONS = ("start", "stop", "shutdown", "restart", "reset")


def _host_of(url: str) -> str:
    """Bare hostname from a URL (or a host-only string) — for reconciling reached vs predicted."""
    import urllib.parse

    with contextlib.suppress(Exception):
        return urllib.parse.urlparse(url if "//" in url else "//" + url).hostname or url
    return url


#: Bring-your-own-AI — how long a group's ``litellm_key`` attribute is cached before re-reading it
#: from Authentik (keys rotate rarely; a short TTL keeps a rotation from lingering).
_AI_KEY_TTL_S = 300

# The RFC3339 stamp `docker logs --timestamps` puts at the head of every line. Used to sort
# docker's two separate streams back into one chronological log.
_TS_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


class CapabilityUnsupported(RuntimeError):
    """A guest action was requested that the instance's guest OS does not support
    (research/32 capability gating). The API maps this to a clear 4xx."""


class ProjectDeleteError(RuntimeError):
    """A project teardown could not destroy one or more of its instances (e.g. a hung virsh), so
    the project was deliberately NOT removed from the registry — the domains stay tracked. The API
    maps this to a 503 so the operator retries rather than silently orphaning a live VM."""


class _Mac9GuestContext:
    """Minimal GuestContext for a Mac OS 9 instance (research/64). Satisfies the
    vmctl-core GuestContext protocol enough for MacOS9Module.read_logs: a guest_call
    that POSTs to the faceless agent's HTTP /rpc, plus the resolved base image. The
    heavyweight file/CD/key methods aren't needed by read_logs, so they delegate to
    the controller's mac9 path or are left unimplemented (read_logs never calls them)."""

    def __init__(self, controller, inst):
        self._c = controller
        self.instance_id = inst.id
        self._inst = inst
        try:
            self.base = controller.catalog().get(inst.base_id)
        except Exception:
            self.base = None

    def guest_call(self, tool: str, *, timeout: float = 20.0, **args) -> dict:
        return self._c.mac9_guest_call(self.instance_id, tool, _timeout=timeout, **args)


# --- guest-side scripts for installing the MITM root CA (run via the agent) ----
# Add a DER cert to the Windows LOCAL MACHINE ROOT store via crypt32. Works on XP
# (no certutil.exe). We open the LOCAL_MACHINE store with CertOpenStore (NOT the
# per-user CertOpenSystemStore, which pops a modal "do you trust this CA?" dialog
# that hangs the windowless agent). CERT_STORE_ADD_REPLACE_EXISTING (3) is idempotent.
_WIN_CA_INSTALL_PY = r"""
import base64, ctypes, json
from ctypes import wintypes
der = base64.b64decode("__DER_B64__")
crypt32 = ctypes.windll.crypt32
X509_ASN_ENCODING = 0x00000001
CERT_STORE_ADD_REPLACE_EXISTING = 3
CERT_STORE_PROV_SYSTEM_A = ctypes.c_char_p(9)
CERT_SYSTEM_STORE_LOCAL_MACHINE = 2 << 16
crypt32.CertOpenStore.restype = ctypes.c_void_p
crypt32.CertOpenStore.argtypes = [
    ctypes.c_char_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p]
crypt32.CertAddEncodedCertificateToStore.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD,
    wintypes.DWORD, ctypes.c_void_p]
out = {"ok": False}
h = crypt32.CertOpenStore(
    CERT_STORE_PROV_SYSTEM_A, 0, None, CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT")
if not h:
    out["error"] = "CertOpenStore(LOCAL_MACHINE\\ROOT) failed"
    print(json.dumps(out)); raise SystemExit
ok = crypt32.CertAddEncodedCertificateToStore(
    h, X509_ASN_ENCODING, der, len(der),
    CERT_STORE_ADD_REPLACE_EXISTING, None)
crypt32.CertCloseStore(h, 0)
out["ok"] = bool(ok)
if not ok:
    out["error"] = "CertAddEncodedCertificateToStore failed"
print(json.dumps(out))
"""

# Drop an AutoConfig that flips security.enterprise_roots.enabled so Firefox honours
# the Windows root store, plus a user.js in each profile. Covers Firefox 52 ESR
# (which predates policies.json). Locates the install dir + profiles dynamically.
_WIN_FF_AUTOCONFIG_PY = r"""
import os, glob, json
out = {"autoconfig": [], "user_js": [], "errors": []}
# 1) install-dir AutoConfig
ffdirs = []
for root in [os.environ.get("ProgramFiles",""), os.environ.get("ProgramFiles(x86)","")]:
    if root:
        ffdirs += glob.glob(os.path.join(root, "Mozilla Firefox"))
        ffdirs += glob.glob(os.path.join(root, "*Firefox*"))
for d in dict.fromkeys(ffdirs):
    if not os.path.isfile(os.path.join(d, "firefox.exe")):
        continue
    try:
        cfg = ("// rvmc wbc MITM CA trust\n"
               'pref("general.config.filename", "mozilla.cfg");\n'
               'pref("general.config.obscure_value", 0);\n')
        prefdir = os.path.join(d, "defaults", "pref")
        if not os.path.isdir(prefdir):
            os.makedirs(prefdir)
        open(os.path.join(prefdir, "autoconfig.js"), "w").write(cfg)
        mozcfg = ("//\n"
                  'lockPref("security.enterprise_roots.enabled", true);\n')
        open(os.path.join(d, "mozilla.cfg"), "w").write(mozcfg)
        out["autoconfig"].append(d)
    except Exception as e:
        out["errors"].append("%s: %s" % (d, e))
# 2) per-profile user.js (belt-and-braces; applies even without AutoConfig)
profroot = os.path.join(os.environ.get("APPDATA",""), "Mozilla", "Firefox", "Profiles")
if os.path.isdir(profroot):
    for prof in os.listdir(profroot):
        pp = os.path.join(profroot, prof)
        if not os.path.isdir(pp):
            continue
        try:
            with open(os.path.join(pp, "user.js"), "a") as f:
                f.write('\nuser_pref("security.enterprise_roots.enabled", true);\n')
            out["user_js"].append(prof)
        except Exception as e:
            out["errors"].append("%s: %s" % (prof, e))
print(json.dumps(out))
"""

# Linux Firefox: flip enterprise roots via a system-wide policies.json (modern FF).
_LINUX_FF_ENTERPRISE_SH = (
    "for d in /usr/lib/firefox /usr/lib/firefox-esr /opt/firefox "
    "/usr/lib64/firefox; do "
    'if [ -d "$d" ]; then mkdir -p "$d/distribution" 2>/dev/null; '
    'printf \'{"policies":{"Certificates":{"ImportEnterpriseRoots":true}}}\' '
    '> "$d/distribution/policies.json" 2>/dev/null; echo "$d"; fi; done; echo done'
)


class ResearchController:
    if TYPE_CHECKING:
        # Methods installed at import time by the APPEND-ONLY monkeypatch blocks
        # at the bottom of this module (bug reports, research/35). Declared here so
        # callers (api.py) type-check; the real bodies are the module-level
        # functions bound onto the class below.
        def create_bug_report(
            self,
            *,
            context: dict,
            trail: list,
            chat: list,
            client_errors: list,
            title: str = ...,
            note: str = ...,
            by: str = ...,
        ) -> dict: ...
        def list_bug_reports(self) -> list: ...
        def get_bug_report(self, rid: str) -> dict: ...
        def bug_screenshot_path(self, rid: str) -> Path | None: ...

    def __init__(self, config: RvmcConfig | None = None) -> None:
        self.config = config or RvmcConfig()
        self.registry = Registry(self.config.state_dir)
        novnc_dir = Path(rvmc.__file__).parent / "static" / "novnc"
        # per-artwork drives (research/68) — the artwork's canonical on-disk home;
        # skeletons are created by the provisioner (step 0), this just fixes the root.
        # Every per-project store below resolves its dir INTO the drive.
        self.drives_root = self.config.drives_root_path
        self.drives_root.mkdir(parents=True, exist_ok=True)
        # pcaps are keyed by instance -> route into the owning project's drive
        self.monitor = NetworkMonitor(
            lambda iid: self.drive(self.registry.get_instance(iid).project_id).captures_dir / "pcap"
        )
        self.vnc = WebsockifyManager(
            novnc_dir,
            Path(self.config.state_dir) / "vnc-tokens",
            port=self.config.websockify_port,
            listen=self.config.websockify_listen,
        )
        self.iso_dir = Path(self.config.state_dir) / "isos"
        self.iso_dir.mkdir(parents=True, exist_ok=True)
        self.tools = ToolsLibrary(Path(self.config.state_dir) / "tools")
        self.agent_sock_dir = Path(self.config.state_dir) / "agent-sock"
        self.agent_sock_dir.mkdir(parents=True, exist_ok=True)
        # Per-instance legacy-TCP agent proxies (win2000/win98/irix): domain -> TcpHelper.
        # Lazily started in _agent_endpoint, stopped on power-off/delete (research/58).
        self._tcp_helpers: dict = {}
        # Per-domain mutex serializing tcp_helper get-or-create/stop: two concurrent
        # first-touch guest_calls to the SAME legacy-TCP VM must not race two start()s
        # (each _LaneServer.__init__ unlinks the socket) → orphaned helper thread/fd.
        self._tcp_helper_locks: dict = {}
        self._tcp_helper_locks_guard = threading.Lock()
        # Guards lazy _media_state init: two first-touch media calls in the threadpool
        # must not each build a state dict — recorders registered in the losing copy
        # would be unreachable for stop/status.
        self._media_lock = threading.Lock()
        from .uploads import UploadStore

        self.uploads = UploadStore(lambda pid: self.drive(pid).uploads_dir)
        from .datalink import DataLinkStore

        self.datalink = DataLinkStore(lambda pid: self.drive(pid).datalink_dir)
        from .spawner import Spawner

        self.spawner = Spawner(self.config)
        # Per-project isolated libvirt nets (net-isolation, task #23). Peer of the
        # spawner's docker-net lifecycle: owns the pid->index registry + create/teardown
        # of each project's own bridge/subnet when config.per_project_net is on.
        from .libvirt_net import LibvirtNetManager

        self.libvirt_nets = LibvirtNetManager(self.config)
        # Single source-IP resolver (the legacy weak scoping on the shared virbr0), shared
        # by every front-door service via self.resolve_pid(). On a per-project isolated
        # net the DESTINATION gateway is the strong selector and this is only the fallback.
        from .webstore import IpProjectResolver

        self._ip_resolver = IpProjectResolver(
            list_instances=self.registry.list_instances,
            guest_ip=lambda inst: self.backend(inst.domain_name).guest_ip(),
        )
        from .owui import OwuiKeys, OwuiRegistrar

        self.owui = OwuiRegistrar(self.config)
        self.owui_keys = OwuiKeys(self.config)
        from .owui_chats import OwuiChats

        self.owui_chats = OwuiChats(self.config)
        from .wbc import WbcProxy

        self.wbc = WbcProxy(self.config)
        # Net-isolation: publish + reach each project's proxy on ITS OWN gateway.
        if getattr(self.config, "per_project_net", False):
            self.wbc.gateway_for = self._project_gateway
        from .bugreport import BugReportStore

        self.bugs = BugReportStore(Path(self.config.state_dir) / "bugs")
        # stage 1 (analysis): artwork-autopsy dispatch on the drive (research/68)
        from .analysis import AnalysisService

        self.analysis = AnalysisService(self)
        # helpers resolver: suggested runtimes -> tools library -> drive helpers/
        from .helpers import HelperResolver

        self.helpers = HelperResolver(self)
        # Bring-your-own-AI: cache of Authentik group -> its LiteLLM key (attributes rarely change).
        self._ai_key_cache: dict[str, tuple[float, str | None]] = {}
        # stage 3 (exhibition): promotion exporter -> <drive>/exhibition/ (research/29+68)
        from .promote import PromotionExporter

        self.promoter = PromotionExporter(self)
        # git save-points over the drive workspace (PLAN §9; backlog #1)
        from .savepoints import SavePoints

        self.savepoints = SavePoints(self)
        # research/36: per-user/per-project revocable MCP access tokens for external agents
        from .mcp_access_tokens import McpAccessTokens

        self.mcp_access_tokens = McpAccessTokens(self.config)
        # idempotent multi-subsystem project provisioner (registry + Authentik + OWUI +
        # wbc + members in ONE op) — the single source of "make this project correct".
        from .provision import ProjectProvisioner

        self.provisioner = ProjectProvisioner(self)
        # real-time collaborative Notes (Yjs CRDT over WebSocket). The hub reads/writes
        # the registry's per-project plaintext `notes` so live edits and the REST API
        # stay consistent. Lazy WS rooms; on-disk CRDT blobs under <state_dir>/notes/.
        from .notes_sync import NotesHub

        self.notes = NotesHub(
            lambda pid: self.drive(pid).notes_dir,
            read_notes=lambda pid: self.registry.get_project(pid).notes,
            write_notes=self.registry.set_project_notes,
        )
        # guest web store (research/69): the project's drive at http://vmctl.local/
        # inside every guest — the datalink CD without the insert/eject dance.
        # Started by the API lifespan; per-project scoping by guest IP, fail-closed.
        from .webstore import GuestWebStore

        self.webstore = GuestWebStore.for_controller(self)
        # transparent HTTP intercept (rvmc.transparent): redirect raw-socket period
        # clients (Director net Xtras / Flash / Java) that ignore the WinINET proxy to
        # the project's wbc proxy. Stack-wide listener started by the API lifespan;
        # per-instance DNAT applied on wbc proxy-apply when the project opts in.
        from .transparent import TransparentIntercept

        self.transparent = TransparentIntercept.for_controller(self)
        # DNS door (rvmc.dns_door): seed a project's baked HOSTNAMES (from the autopsy
        # network-config contract) as gateway-pointing libvirt dnsmasq records, so a
        # hostname-baked artwork's own DNS lookup lands on the gateway → the transparent
        # door → the router/wbc ladder (the systemic fix vs per-artwork baked-IP patching).
        # Applied on proxy-apply, cleared on proxy-clear. Best-effort.
        from .dns_door import ProjectDnsDoor

        self.dns_door = ProjectDnsDoor.for_controller(self)
        # Front-door router gateway (P2). Instantiated + served by the app lifespan
        # (rvmc.api), which owns the plugin registries the router routes to; declared
        # here so the attribute exists on the controller.
        self.router_gateway: Any = None
        # P3 dual-pipeline: per-instance transport selector (vioser primary / control-NIC
        # TCP fallback) + its health poller. Empty by default => guest_call dials the
        # primary exactly as before; a selector only exists once a poller (config-gated)
        # or an operator override creates one.
        self._transport_selectors: dict[str, Any] = {}
        self._health_pollers: dict[str, Any] = {}
        # Host side of the guest HTTP outbound-poll rung (P3 §4.10): a per-domain command
        # queue the /agent/<domain>/next|result routes drive. Always-available fallback the
        # guest dials OUTBOUND (survives a wedged vioser + inbound-blocked guests).
        from .poll_queue import PollQueue

        self.poll_queue = PollQueue()
        # source-IP -> domain memo for the source-IP poll routes (a guest_ip() virsh call per
        # instance is too slow per poll); rebuilt rate-limited.
        self._poll_ipmap: dict[str, str] = {}
        self._poll_ipmap_at = 0.0
        self._poll_ipmap_lock = threading.Lock()

    # --- per-project workspace (code-server) -----------------------------
    def code_start(self, project_id: str) -> dict:
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        return self.spawner.up(project_id)

    def code_stop(self, project_id: str) -> dict:
        return self.spawner.stop(project_id)

    def code_status(self, project_id: str) -> dict:
        return self.spawner.status(project_id)

    # --- delegated onboarding (3-tier RBAC) -------------------------------
    def project_add_member(
        self,
        project_id: str,
        *,
        username: str,
        email: str = "",
        name: str = "",
        as_admin: bool = False,
    ) -> dict:
        """Add a user to a project: ensure the Authentik user exists, then add them to
        ``proj-<pid>`` (+ ``rvmc-users`` for the OWUI role) and, if ``as_admin``, also
        ``proj-<pid>-admin``. This is the primitive behind the admin-facing "Onboard
        researcher" flow. Authorization (caller must be an admin of THIS project) is enforced
        at the API layer; here we just do the writes. Best-effort, idempotent."""
        from .auth import project_admin_group, project_group
        from .authentik import client_from_config

        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        groups = [project_group(project_id), "rvmc-users"]
        if as_admin:
            groups.append(project_admin_group(project_id))
        try:
            return client_from_config(self.config).add_user_to_groups(
                groups, username=username, email=email, name=name
            )
        except Exception as e:
            return {"ok": False, "reason": "error", "detail": str(e)}

    def ai_key_for_project(self, pid: str) -> str | None:
        """Bring-your-own-AI: the LiteLLM key for this project's owning cohort group, or None.

        Maps ``project -> its granted Authentik group carrying a ``litellm_key`` attribute -> that
        key`` (the first group that has one wins; cached). ALL budget/model scope lives on the key in
        LiteLLM — rvmc only reads the mapping and hands the key to the analysis. None (no Authentik,
        no matching group, self-host ``local`` mode) → autopsy falls back to its server-default key."""
        from .auth import project_group
        from .authentik import client_from_config

        try:
            project = self.registry.get_project(pid)
        except KeyError:
            return None
        # registry groups when granted, else the convention member group — a project
        # created without an explicit groups list has [] here, but its Authentik
        # ``proj-<pid>`` group (which carries the cohort's litellm_key) still exists
        groups = project.groups or [project_group(pid)]
        client = client_from_config(self.config)
        for group in groups:
            key = self._group_litellm_key(group, client)
            if key:
                return key
        return None

    def _group_litellm_key(self, group: str, client) -> str | None:
        """Cached read of a group's ``litellm_key`` Authentik attribute (TTL — keys rotate rarely)."""
        now = time.time()
        hit = self._ai_key_cache.get(group)
        if hit is not None and now - hit[0] < _AI_KEY_TTL_S:
            return hit[1]
        key = None
        with contextlib.suppress(Exception):  # an Authentik hiccup must never break dispatch
            key = client.group_attribute(group, "litellm_key")
        self._ai_key_cache[group] = (now, key)
        return key

    def project_members(self, project_id: str) -> dict:
        """The members + project-admins of a project, read from Authentik
        (``proj-<pid>`` / ``proj-<pid>-admin``). Best-effort."""
        from .auth import project_admin_group, project_group
        from .authentik import client_from_config

        self.registry.get_project(project_id)
        try:
            ak = client_from_config(self.config)
            members = ak.list_group_members(project_group(project_id))
            admins = ak.list_group_members(project_admin_group(project_id))
            admin_names = {a["username"] for a in admins}
            return {
                "members": [{**m, "admin": m["username"] in admin_names} for m in members],
                "admins": admins,
            }
        except Exception as e:
            return {"members": [], "admins": [], "error": str(e)}

    # --- per-project Authentik forward-auth (research/07 §2.3) ------------
    def project_access_remove(self, project_id: str) -> dict:
        """Tear down the project's Authentik forward-auth (group/provider/app/
        binding + outpost detach). Best-effort. Call on full project teardown."""
        from .authentik import client_from_config

        try:
            return client_from_config(self.config).remove_project_access(project_id)
        except Exception as e:
            return {"ok": False, "reason": "error", "detail": str(e)}

    # --- per-project wayback-cache-proxy (enableable, research/24 §5.2) ---
    def wbc_enable(self, project_id: str) -> dict:
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        r = self.wbc.enable_archiving(project_id)
        # auto-config any already-running instances in this project so an enable on a
        # live VM takes effect without a restart (best-effort per instance).
        if r.get("ok") and self.wbc.get_config(project_id).get("auto_proxy", True):
            for v in self.list_instances(project_id):
                if v.get("state") == "running":
                    self._wbc_autoconfig_instance(v["id"])
        return r

    def wbc_disable(self, project_id: str) -> dict:
        # Archiving off — but keep the gateway running if a plugin still needs it.
        self.registry.get_project(project_id)
        return self.wbc.disable_archiving(project_id)

    def wbc_status(self, project_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.status(project_id)

    # --- auto-config the guest's browser to USE the project's wbc proxy ----
    # The guest is on virbr0 and can't reach wbc-project_<pid> by docker DNS, so the
    # proxy is published at wbc.guest_proxy_addr(pid) = <virbr0 gateway>:<host port>.
    # We point the guest's WinINET/IE proxy (registry) AND WinHTTP (netsh) at it for
    # Windows, env/gsettings for Linux, via the in-guest agentbox.
    def _base_os(self, inst) -> str:
        try:
            return (self.catalog().get(inst.base_id).os or "").lower()
        except Exception:
            return ""

    def _is_windows(self, inst) -> bool:
        return "win" in self._base_os(inst)

    # === per-guest-OS capabilities (research/32) ============================
    # The single seam that replaces the _is_windows()/_base_os() fan-out: resolve
    # the catalog os label -> a GuestOS module -> its declared Capabilities, then
    # strip the agent-dependent ones when the base ships no in-guest agent
    # (BaseImage.agent == False — the Win10 golden, or Mac OS 9 which has none).
    # The UI gates off this; backend guest endpoints check it before acting.
    def _guest_module(self, inst):
        return default_registry.for_os(self._base_os(inst))

    def guest_caps(self, inst):
        """Resolved Capabilities for this instance (OS module ∩ agent presence)."""
        try:
            agent = bool(self.catalog().get(inst.base_id).agent)
        except Exception:
            agent = False
        return gate_by_agent(self._guest_module(inst).caps(), agent)

    def has_cap(self, inst, cap: Capability) -> bool:
        return self.guest_caps(inst).supports(cap)

    def require_cap(self, instance_id: str, cap: Capability):
        """Guard for guest endpoints: raise a clear 'not supported on this guest OS'
        instead of an obscure agent/transport error when the OS lacks a capability."""
        inst = self.registry.get_instance(instance_id)
        if not self.has_cap(inst, cap):
            mod = self._guest_module(inst)
            raise CapabilityUnsupported(
                f"{cap.value!r} is not supported on this guest OS "
                f"({mod.display_name}; base os {self._base_os(inst)!r})"
            )
        return inst

    # The host-side log sources are always available (they read host files/journals,
    # not the guest). The guest-side sources depend on capabilities:
    #   agentbox  -> AGENT          (the in-guest agent's own + app/crash logs)
    #   win:*     -> READ_EVENT_LOG (Windows structured event logs)
    #   journald  -> READ_LOGS      (Linux/text logs — reuses the agentbox reader)
    _HOST_LOG_SOURCES = ("qemu", "containers", "rvmc", "plugins")

    # Mac OS 9 guest-side log sources (research/64), each routed to the vmctl-core
    # MacOS9Module.read_logs(kind=...) over the HTTP agent. These reuse the SAME
    # log-viewer framework / API endpoint as Windows/Linux — no new UI.
    _MAC9_LOG_SOURCES = ("agentbox", "breadcrumb", "diagnostics")

    def guest_log_sources(self, inst) -> list[str]:
        """Which log-viewer sources apply to this instance's guest OS. Host sources
        are always present; guest sources are capability-gated so Mac OS 9 shows no
        win:*/agentbox and an agentless Win10 shows host sources only."""
        caps = self.guest_caps(inst)
        sources = list(self._HOST_LOG_SOURCES)
        # Mac OS 9 (research/64): its guest sources are read through the vmctl-core
        # MacOS9Module.read_logs over the HTTP agent — agentbox (lifecycle log),
        # breadcrumb (UP/DOWN crash record), diagnostics (live Gestalt/memory/procs).
        # AGENT/READ_LOGS are stripped by gate_by_agent on an agentless mac9 base, so
        # a stub golden shows host sources only.
        if self._is_mac9(inst):
            if caps.supports(Capability.AGENT):
                sources += list(self._MAC9_LOG_SOURCES)
            return sources
        if caps.supports(Capability.AGENT):
            sources.append("agentbox")
        if caps.supports(Capability.READ_EVENT_LOG):
            sources += ["win:System", "win:Application", "win:Security"]
        if caps.supports(Capability.READ_LOGS):
            sources.append("journald")
        return sources

    def guest_agent_runtime(self, inst) -> dict:
        """What language/runtime an external agent must target when it writes or runs
        code *inside* this guest (via guest/run, guest_python, write_file, etc.).

        This is the per-instance answer to "what can I assume in the guest?" — surfaced
        through GET /instances/{iid} and /capabilities so MCP/API-connecting agents see
        the constraint at discovery time, not after a SyntaxError. The headline case:
        the classic Mac OS 9 agent runs MacPython 2.3.3, so guest code is STRICT
        Python 2.3 (research/64). Agentless guests report available=false."""
        if not self.has_cap(inst, Capability.AGENT):
            return {
                "available": False,
                "note": "No in-guest agent on this base — no in-guest code execution.",
            }
        os_label = self._base_os(inst)
        if os_label.startswith(("mac-os-9", "macos9", "mac-os", "system-7", "system-8")):
            return {
                "available": True,
                "language": "python",
                "version": "2.3.3",
                "interpreter": "MacPython 2.3.3 (GUSI / Open Transport socket)",
                "note": (
                    "STRICT Python 2.3 syntax ONLY — not 3.x, not even 2.4+. "
                    "No conditional expression `X if C else Y` (2.5); no `with` (2.5); "
                    "no set/frozenset/sorted()/reversed()/decorators (2.4); "
                    "no stdlib `json` (2.6) — use the bundled minijson; "
                    "`print` is a statement, no b'' literals. "
                    "Toolbox via Carbon.*/MacOS/findertools; classic colon paths."
                ),
            }
        if os_label.startswith(
            ("windows-xp", "winxp", "windows-2000", "win2000", "windows-nt", "windows-9x")
        ):
            return {
                "available": True,
                "language": "python",
                "version": "3.4",
                "interpreter": "CPython 3.4 (Windows XP ceiling)",
                "note": (
                    "Write 3.4-compatible code — no f-strings (3.6) or walrus (3.8). "
                    "Batteries: ctypes, pefile, pywin32/comtypes, psutil, requests."
                ),
            }
        # Win7/Win10/Linux with an agent: a modern interpreter, no special syntax floor.
        return {
            "available": True,
            "language": "python",
            "note": "Modern CPython in-guest (no legacy syntax floor).",
        }

    # WinINET/IE per-user proxy lives here; ProxyEnable=1 + ProxyServer=host:port.
    _WININET_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def router_apply_guest_proxy(self, instance_id: str, *, by: str = "?") -> dict:
        """Point the guest at the FRONT-DOOR ROUTER (gateway:router_port) instead of wbc — the
        P2 cutover. Reuses the whole WinINET/netsh apply; the router serves the plugin directly
        (method+body native) and falls through to wbc-as-a-rung for archive content. Reversible:
        call wbc_apply_guest_proxy to point back at wbc."""
        inst = self.registry.get_instance(instance_id)
        gw = self.wbc.guest_gateway_for(inst.project_id)  # the project's own gateway when isolated
        addr = f"{gw}:{int(getattr(self.config, 'router_gateway_port', 28080))}"
        return self.wbc_apply_guest_proxy(instance_id, by=by, proxy_addr=addr)

    def wbc_apply_guest_proxy(
        self, instance_id: str, *, by: str = "?", proxy_addr: str | None = None
    ) -> dict:
        """Point the running guest's browser/system proxy at this project's wbc proxy
        (the guest-reachable <gateway>:<hostport> address), or at ``proxy_addr`` when given
        (the router front door — see router_apply_guest_proxy). Idempotent. Best-effort on
        the WinHTTP leg (some guests refuse netsh); the WinINET leg is the one IE/most
        legacy browsers honour."""
        inst = self.require_cap(instance_id, Capability.CONFIGURE_PROXY)
        pid = inst.project_id
        # Gateway, not archiving: the guest proxy is valid whenever the project needs a gateway
        # (a backend-shim plugin present OR archiving on) — a plugin-only artwork still routes here.
        if not self.wbc.gateway_needed(pid):
            raise RuntimeError(
                "wbc gateway is not needed for this project (no plugin, archiving off)"
            )
        addr = proxy_addr or self.wbc.guest_proxy_addr(pid)  # host:port (router override optional)
        # Bypass the project's OWN gateway (webstore/vmctl.local live there): swap the shared
        # virbr0 gateway in the configured bypass for this project's gateway when isolated
        # (a no-op string replace on the shared net).
        bypass = self.wbc.proxy_bypass.replace(
            self.wbc.guest_gateway, self.wbc.guest_gateway_for(pid)
        )
        applied: dict = {"proxy": addr, "os": self._base_os(inst)}
        if self._is_windows(inst):
            k = self._WININET_KEY
            self.guest_call(
                instance_id, "reg_write", key=k, name="ProxyEnable", value="1", type="REG_DWORD"
            )
            self.guest_call(
                instance_id, "reg_write", key=k, name="ProxyServer", value=addr, type="REG_SZ"
            )
            self.guest_call(
                instance_id, "reg_write", key=k, name="ProxyOverride", value=bypass, type="REG_SZ"
            )
            applied["wininet"] = True
            # Tell WinINET the proxy settings changed + refresh, so a process that
            # already opened a WinINET handle (a browser launched BEFORE apply) picks
            # up the new proxy without a restart. Best-effort (guest CPython 3.4 has
            # ctypes). INTERNET_OPTION_SETTINGS_CHANGED=39, INTERNET_OPTION_REFRESH=37.
            try:
                self.guest_call(
                    instance_id,
                    "python",
                    code=(
                        "import ctypes\n"
                        "w=ctypes.windll.wininet\n"
                        "w.InternetSetOptionW(0,39,0,0)\n"
                        "w.InternetSetOptionW(0,37,0,0)\n"
                    ),
                    timeout=20,
                )
                applied["wininet_refresh"] = True
            except Exception as e:
                applied["wininet_refresh_error"] = str(e)
            # WinHTTP (system services / non-WinINET clients). Best-effort.
            try:
                r = self.guest_call(
                    instance_id,
                    "run_shell",
                    command=f'netsh winhttp set proxy {addr} "{bypass}"',
                    timeout=20,
                )
                applied["winhttp"] = r.get("result")
            except Exception as e:
                applied["winhttp_error"] = str(e)
        else:
            # Linux guest: set a system-wide env profile + GNOME gsettings (best-effort).
            url = f"http://{addr}/"
            no_proxy = bypass.replace(";", ",").replace("<local>", "127.0.0.0/8")
            sh = (
                f'printf "http_proxy={url}\\nhttps_proxy={url}\\n'
                f'HTTP_PROXY={url}\\nHTTPS_PROXY={url}\\nno_proxy={no_proxy}\\n" '
                f"> /etc/profile.d/wbc-proxy.sh 2>/dev/null; "
                f'gsettings set org.gnome.system.proxy mode "manual" 2>/dev/null; '
                f'gsettings set org.gnome.system.proxy.http host "{self.wbc.guest_gateway_for(pid)}" 2>/dev/null; '
                f"gsettings set org.gnome.system.proxy.http port {self.wbc.host_port(pid)} 2>/dev/null; "
                f'gsettings set org.gnome.system.proxy.https host "{self.wbc.guest_gateway_for(pid)}" 2>/dev/null; '
                f"gsettings set org.gnome.system.proxy.https port {self.wbc.host_port(pid)} 2>/dev/null; "
                f"echo done"
            )
            r = self.guest_call(instance_id, "run_shell", command=sh, timeout=20)
            applied["linux"] = r.get("result")
        # If https MITM is on for this project, also install the proxy's root CA so
        # https sites validate with no warning. Best-effort: never block proxy apply.
        if self.wbc.get_config(pid).get("https", True):
            try:
                applied["ca"] = self.wbc_install_guest_ca(instance_id, by=by)
            except Exception as e:
                applied["ca_error"] = str(e)
        # Transparent intercept for raw-socket period clients (Director net Xtras,
        # Flash, Java) that ignore the WinINET proxy set above: redirect this guest's
        # tcp :80 to the wbc proxy at the host firewall. Opt-in per project. Best-effort.
        if self.wbc.get_config(pid).get("transparent", False):
            try:
                ip = self.backend(inst.domain_name).guest_ip()
                # DNAT target = the project's own gateway when isolated (the guest can only
                # route to its own /24), else the shared gateway.
                applied["transparent"] = self.transparent.apply(
                    ip, instance_id, gateway=self.wbc.guest_gateway_for(pid)
                )
            except Exception as e:
                applied["transparent_error"] = str(e)
        # DNS door: seed this project's baked hostnames (autopsy network-config) as
        # gateway-pointing dnsmasq records so a hostname-baked artwork resolves to the
        # gateway → transparent door → the ladder. Best-effort; no contract = no-op.
        try:
            applied["dns_door"] = self.dns_door.apply(pid)
        except Exception as e:
            applied["dns_door_error"] = str(e)
        self._audit(by, "wbc_proxy_apply", instance_id, project=pid, proxy=addr)
        return {"applied": True, **applied}

    def wbc_clear_guest_proxy(self, instance_id: str, *, by: str = "?") -> dict:
        """Turn the guest's browser/system proxy back off (the counterpart to apply)."""
        inst = self.require_cap(instance_id, Capability.CONFIGURE_PROXY)
        pid = inst.project_id
        if self._is_windows(inst):
            k = self._WININET_KEY
            self.guest_call(
                instance_id, "reg_write", key=k, name="ProxyEnable", value="0", type="REG_DWORD"
            )
            with contextlib.suppress(Exception):
                self.guest_call(
                    instance_id, "run_shell", command="netsh winhttp reset proxy", timeout=20
                )
        else:
            self.guest_call(
                instance_id,
                "run_shell",
                command="rm -f /etc/profile.d/wbc-proxy.sh 2>/dev/null; "
                'gsettings set org.gnome.system.proxy mode "none" 2>/dev/null; echo done',
                timeout=20,
            )
        # drop the transparent-intercept DNAT for this guest (best-effort; tag-keyed
        # so it clears even if the guest IP changed since apply).
        with contextlib.suppress(Exception):
            self.transparent.clear(instance_id)
        # remove this project's DNS-door records (best-effort). Keyed per-project, so a
        # shared hostname another live project needs is re-added by its idempotent apply.
        with contextlib.suppress(Exception):
            self.dns_door.clear(pid)
        self._audit(by, "wbc_proxy_clear", instance_id, project=pid)
        return {"cleared": True}

    def _wbc_autoconfig_instance(self, instance_id: str) -> None:
        """If the instance's project has wbc enabled + auto_proxy on, point the guest
        at the proxy. Best-effort + non-fatal: the guest agent may not be up yet (the
        start path calls this opportunistically; the UI/REST can re-apply on demand)."""
        try:
            inst = self.registry.get_instance(instance_id)
            pid = inst.project_id
            # Bring the guest gateway up if this project needs it — a backend-shim PLUGIN present
            # OR archiving enabled — then point the guest at it. So a plugin-only artwork's backend
            # is reachable with NO "enable archiving" step (gateway decoupled from archiving).
            if self.wbc.gateway_needed(pid):
                self.wbc.ensure_gateway(pid)
                if self.wbc.get_config(pid).get("auto_proxy", True):
                    # router_primary: point the guest at the front-door router (L0 plugin → L1
                    # proxy ladder); wbc becomes a fetch rung the router calls. Else keep the
                    # guest on wbc directly (additive coexistence during cutover).
                    if getattr(self.config, "router_primary", False):
                        self.router_apply_guest_proxy(instance_id, by="auto")
                    else:
                        self.wbc_apply_guest_proxy(instance_id, by="auto")
        except Exception:
            pass

    # --- install the MITM root CA into the guest's trust stores ----------
    # marc's "drop a cert all systems trust": the proxy MITMs https with a per-stack
    # root CA; the guest must trust it so on-the-fly certs validate with NO warning.
    # Windows root store covers IE/WinINET; Firefox has its OWN NSS store, so we ALSO
    # flip security.enterprise_roots.enabled (Firefox 49+ then honours the Windows
    # root store) via an AutoConfig + user.js. XP has no certutil.exe, so the Windows
    # install goes through crypt32 (CertAddEncodedCertificateToStore) in guest Python.
    def wbc_install_guest_ca(self, instance_id: str, *, by: str = "?") -> dict:
        """Push the project's MITM root CA into the guest's trust stores so https
        through the wbc proxy validates without a cert warning. Idempotent."""
        import ssl as _ssl

        inst = self.require_cap(instance_id, Capability.INSTALL_CA)
        pid = inst.project_id
        if not self.wbc.is_enabled(pid):
            raise RuntimeError("wbc is not enabled for this project")
        pem = self.wbc.ca_cert_pem(pid)
        if not pem:
            raise RuntimeError("MITM CA not generated yet (start the wbc stack first)")
        der = _ssl.PEM_cert_to_DER_cert(pem.decode("ascii", "replace"))
        out: dict = {"os": self._base_os(inst)}
        if self._is_windows(inst):
            out.update(self._install_ca_windows(instance_id, pem, der))
        else:
            out.update(self._install_ca_linux(instance_id, pem))
        self._audit(
            by,
            "wbc_ca_install",
            instance_id,
            project=pid,
            **{k: out.get(k) for k in ("root_store", "firefox")},
        )
        return {"installed": True, **out}

    def _install_ca_windows(self, instance_id: str, pem: bytes, der: bytes) -> dict:
        import base64

        res: dict = {}
        # 1) drop the cert files in the guest (PEM + DER) for reference/repair.
        self.guest_call(
            instance_id,
            "write_file",
            path=r"C:\rvmc\wbc-ca.crt",
            content=base64.b64encode(pem).decode(),
            base64=True,
        )
        self.guest_call(
            instance_id,
            "write_file",
            path=r"C:\rvmc\wbc-ca.der",
            content=base64.b64encode(der).decode(),
            base64=True,
        )
        # 2) add to the Windows ROOT store via crypt32 (works on XP — no certutil).
        der_b64 = base64.b64encode(der).decode()
        script = _WIN_CA_INSTALL_PY.replace("__DER_B64__", der_b64)
        r = self.guest_call(instance_id, "python", code=script, timeout=40)
        res["root_store"] = r.get("result") or {}
        # 3) Firefox: enterprise-roots via AutoConfig (FF reads the Windows root store).
        res["firefox"] = self._install_ca_firefox_win(instance_id)
        return res

    def _install_ca_firefox_win(self, instance_id: str) -> dict:
        """Enable security.enterprise_roots.enabled in Firefox (52 ESR has no
        policies.json) via an AutoConfig dropped into the install dir, plus a user.js
        in every profile. After this Firefox trusts the Windows root store."""
        r = self.guest_call(instance_id, "python", code=_WIN_FF_AUTOCONFIG_PY, timeout=40)
        return r.get("result") or {}

    def _install_ca_linux(self, instance_id: str, pem: bytes) -> dict:
        import base64

        # system trust store (Debian/Ubuntu): /usr/local/share/ca-certificates + update.
        self.guest_call(
            instance_id,
            "write_file",
            path="/usr/local/share/ca-certificates/wbc-mitm-ca.crt",
            content=base64.b64encode(pem).decode(),
            base64=True,
        )
        r = self.guest_call(
            instance_id, "run_shell", command="update-ca-certificates 2>&1 || true", timeout=30
        )
        # Firefox enterprise roots (modern FF reads the system store on Linux too).
        ff = self.guest_call(instance_id, "run_shell", command=_LINUX_FF_ENTERPRISE_SH, timeout=30)
        return {"root_store": r.get("result"), "firefox": ff.get("result")}

    # wbc config (target date / speed / access / live-fallback) — question 2/3
    def wbc_get_config(self, project_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.get_config(project_id)

    def wbc_set_config(self, project_id: str, **kw) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.set_config(project_id, **kw)

    # wbc WARC store — question 1 / 3
    def wbc_list_warcs(self, project_id: str) -> list[dict]:
        self.registry.get_project(project_id)
        return self.wbc.list_warcs(project_id)

    def wbc_add_warc(self, project_id: str, filename: str, data: bytes, by: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.add_warc(project_id, filename, data, by=by)

    def wbc_remove_warc(self, project_id: str, warc_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.remove_warc(project_id, warc_id)

    def wbc_reorder_warcs(self, project_id: str, order: list[str]) -> list[dict]:
        self.registry.get_project(project_id)
        return self.wbc.reorder_warcs(project_id, order)

    # wbc pre-spider crawler — question 4
    def wbc_spider(self, project_id: str, url: str, depth: int = 1, recrawl: bool = False) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.spider(project_id, url, depth=depth, recrawl=recrawl)

    def wbc_spider_status(self, project_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.spider_status(project_id)

    # wbc stack-wide auto-enable + backfill (admin) — research/24 §5.2
    def wbc_get_global(self) -> dict:
        """Stack-wide auto-enable flag + the defaults new auto-enabled projects inherit."""
        return self.wbc.get_global()

    def wbc_set_global(self, **kw) -> dict:
        return self.wbc.set_global(**kw)

    def wbc_auto_enable_on(self) -> bool:
        return self.wbc.auto_enable_on()

    def wbc_enable_all(self) -> list[dict]:
        """Enable the wbc for ALL existing projects (each its own instance)."""
        return self.wbc.enable_all([p.id for p in self.list_projects()])

    def wbc_disable_all(self, purge: bool = False) -> list[dict]:
        return self.wbc.disable_all([p.id for p in self.list_projects()], purge=purge)

    def agent_sock_path(self, domain_name: str) -> Path:
        return self.agent_sock_dir / f"{domain_name}.sock"

    # --- helpers ----------------------------------------------------------
    def catalog(self) -> Catalog:
        return load_catalog(self.config.catalog_path)

    def backend(self, domain_name: str) -> LibvirtBackend:
        return LibvirtBackend(domain_name, uri=self.config.libvirt_uri)

    def _be(self, instance_id: str):
        inst = self.registry.get_instance(instance_id)
        return inst, self.backend(inst.domain_name)

    def _set_token(self, inst: VMInstance, be: LibvirtBackend) -> str | None:
        vnc = be.vnc_endpoint()
        if vnc:
            return self.vnc.set_token(inst.id, vnc[0], vnc[1])
        return None

    # --- projects ---------------------------------------------------------
    def create_project(self, project_id: str) -> Project:
        return self.registry.create_project(project_id)

    def drive(self, project_id: str):
        """The project's artwork drive (research/68). Path wrapper only — the
        skeleton is created by the provisioner (step 0), so check ``.exists``."""
        from vmctl_core.drive import ArtworkDrive

        return ArtworkDrive(self.drives_root / project_id)

    def delete_project(self, pid: str, *, purge: bool = False, by: str = "system") -> dict:
        """Full project teardown — the mirror of ``ProjectProvisioner.ensure()``.

        Destroys all instances, removes the registry project, THEN cleans the
        per-project Authentik forward-auth (groups/provider/app/binding) and the
        OWUI tool-server. The external-side cleanups are best-effort: a failure is
        logged but never aborts the delete (the project is already gone from the
        registry, so a leftover Authentik group / OWUI tool-server must not wedge
        the operation).

        ``purge=False`` (the default) preserves the project's on-disk DATA — the
        whole artwork drive (original artwork files, uploads, datalink, plugin
        workspace, captures, notes, wbc WARCs/CA; research/68) plus the generated
        compose/code-config. ``purge=True`` is a destructive opt-in that also
        deletes the wbc stack volume, the spawner dir and the ENTIRE drive —
        including the immutable original — leaving ZERO on disk. The
        container/network/route are torn down either way."""
        import logging
        import shutil

        log = logging.getLogger(__name__)

        # Destroy every instance FIRST. If any teardown fails (e.g. virsh hangs → TimeoutExpired),
        # do NOT drop the project from the registry: removing it here would orphan a still-defined /
        # running domain + its overlay/xml outside all registry-driven reaping (delete_project /
        # docker_cleanup would never see it again). Keep the handle and surface the failure so the
        # operator can retry, exactly as for a normal in-flight teardown.
        failed: list[str] = []
        for inst in self.registry.list_instances(pid):
            try:
                self.destroy_instance(inst.id)
            except Exception as e:
                log.warning("destroy %s during project delete: %s", inst.id, e)
                failed.append(inst.id)
        if failed:
            self._audit(by, "delete_project_aborted", pid, failed=failed)
            raise ProjectDeleteError(
                f"project {pid!r} not deleted: {len(failed)} instance(s) failed to destroy "
                f"({', '.join(failed)}) — the domains are still tracked; retry once libvirt responds"
            )
        self.registry.delete_project(pid)

        # Authentik: detach provider, delete app/binding + proj-<pid>(-admin) groups.
        try:
            from .authentik import client_from_config

            client_from_config(self.config).remove_project_access(pid)
        except Exception as e:
            log.warning("authentik remove_project_access(%s) during delete: %s", pid, e)

        # OWUI: drop the VMCTL_<PID> tool-server (restart so it disappears live).
        try:
            self.owui.unregister_project(pid, restart=True)
        except Exception as e:
            log.warning("owui unregister_project(%s) during delete: %s", pid, e)

        # wbc gateway stack: up whenever the project needs a gateway (plugin present OR
        # archiving on), so tear it down on that condition — not just archiving.
        # On purge we also drop its redis cache volume. Best-effort.
        try:
            if self.wbc.gateway_needed(pid):
                self.wbc.down(pid, purge=purge)
        except Exception as e:
            log.warning("wbc.down(%s) during delete: %s", pid, e)

        # code-server workspace: tear down the container + config volume, detach
        # Traefik from the project network, drop the dynamic route. `down` keeps the
        # plugin dir (the deliverable) unless purge=True. Best-effort — an orphaned
        # container/network/route is exactly the leftover class this teardown closes.
        try:
            self.spawner.down(pid, purge=purge)
        except Exception as e:
            log.warning("spawner.down(%s) during delete: %s", pid, e)

        # Net-isolation: the project is gone, so no guest is attached -- destroy its
        # isolated libvirt net + free the index (no-op when per-project nets are off or the
        # project never got one). Best-effort, same as the docker-net teardown above.
        try:
            self.libvirt_nets.teardown(pid)
        except Exception as e:
            log.warning("libvirt_nets.teardown(%s) during delete: %s", pid, e)

        purged: list[str] = []
        if purge:
            # rmtree the per-project on-disk state. Since research/68 everything
            # per-project lives in the artwork drive (uploads/datalink/captures/
            # notes/plugin/archive), so the targets collapse to the drive + the
            # spawner's generated compose/config dir. Best-effort each, so one
            # missing/locked path can't wedge the other.
            targets = {
                "projects": self.spawner.work / f"project_{pid}",
                # the artwork drive — incl. the immutable original under artwork/;
                # this is exactly why purge is a destructive opt-in.
                "drive": self.drives_root / pid,
            }
            for label, path in targets.items():
                try:
                    if path.exists():
                        shutil.rmtree(path)
                        purged.append(label)
                except Exception as e:
                    log.warning("purge %s dir for %s failed: %s", label, pid, e)

        self._audit(by, "delete_project", pid, purge=purge, purged=purged)
        return {"deleted": pid, "purged": purge, "purged_dirs": purged}

    def list_projects(self) -> list[Project]:
        return self.registry.list_projects()

    def reap_project_containers(self, project_id: str, *, purge: bool = True) -> dict:
        """Tear down every per-project container the controller spawned for ``project_id``
        — the code-server workspace, the wbc wayback proxy (+ its redis/pywb), and the
        Authentik forward-auth — plus their compose networks and (when ``purge``) the
        per-project config volumes and Traefik route files.

        This is the *orphan reaper*: ``delete_project`` calls it so a deleted project
        leaves nothing running behind it. Each leg is best-effort + idempotent (the
        spawner/wbc ``down`` and ``remove_project_access`` already no-op on a missing
        stack), so a half-torn-down project can be reaped again safely and one failing
        leg never blocks the others. The plugin dir (the deliverable) is NEVER touched.

        ``purge=True`` (the default for a full project delete) also removes the named
        per-project config/data volumes; pass ``purge=False`` to reap the containers but
        keep the volumes."""
        result: dict = {}
        # code-server workspace container + its route + (purge) config volume.
        try:
            result["code"] = self.spawner.down(project_id, purge=purge)
        except Exception as e:
            result["code"] = {"ok": False, "error": str(e)}
        # wbc wayback proxy (pywb + redis) + its route + (purge) data.
        try:
            result["wbc"] = self.wbc.down(project_id, purge=purge)
        except Exception as e:
            result["wbc"] = {"ok": False, "error": str(e)}
        # Authentik per-project forward-auth (group/provider/app/binding + outpost).
        try:
            result["access"] = self.project_access_remove(project_id)
        except Exception as e:
            result["access"] = {"ok": False, "error": str(e)}
        return result

    # --- periodic janitor (pillar #2: orphan safety-net) ------------------
    def docker_cleanup(self, *, dry_run: bool = False) -> dict:
        """Sweep docker for **orphaned per-project resources** the on-delete reaper
        missed (a crash mid-delete, a manual ``docker rm``, a project removed from the
        registry out-of-band) and reclaim dangling junk -- without ever touching the
        live stack, named data volumes, the VMs (libvirt, not docker) or the rvmc
        service.

        This is the safety net behind :meth:`reap_project_containers`: that reaps a
        project on delete; this periodically reaps whatever slipped through. It is
        deliberately CONSERVATIVE and IDEMPOTENT -- re-running it after it has cleaned
        is a no-op, and ``dry_run=True`` returns the EXACT same plan (same classifier,
        same target lists) without removing anything.

        Returns a structured reclaim summary (see research/59 for the full contract).

        KEEP-LIST (never touched) mirrors the on-delete reaper's criteria:
          * compose projects ``vmctl`` + ``pm`` (the whole live stack: traefik, owui,
            litellm, authentik, postgres, redis, cert-sidecar, landing, portainer,
            minio, ...);
          * every NAMED data volume (only per-project *config* volumes are reclaimed);
          * the VMs (libvirt domains -- not docker, so never enumerated here);
          * the rvmc controller itself;
          * containers younger than ``RVMC_JANITOR_MIN_AGE_MIN`` (~30 min) -- could be
            a spawn still settling;
          * anything matching ``*helper*`` / ``*mac9*`` -- a live sibling/mac9 build.
        """
        import re as _re
        import subprocess
        import time as _time

        docker = self.spawner.docker  # e.g. ["sudo","-n","docker"]
        errors: list[str] = []
        min_age = int(
            getattr(self.config, "janitor_min_age_min", 0)
            or os.environ.get("RVMC_JANITOR_MIN_AGE_MIN", 30)
        )
        now = _time.time()

        def _run(args: list[str], timeout: int = 120) -> tuple[int, str, str]:
            try:
                r = subprocess.run(
                    [*docker, *args], capture_output=True, text=True, timeout=timeout
                )
                return r.returncode, r.stdout, r.stderr
            except Exception as e:
                errors.append(f"{' '.join(args)}: {e}")
                return 1, "", str(e)

        # --- the keep-list -------------------------------------------------
        KEEP_PROJECTS = {"vmctl", "pm"}  # live compose stacks
        live_pids = {p.id for p in self.list_projects()}
        # per-project resource name -> pid extractors (the established naming)
        re_ctr = _re.compile(r"^(?:code|wbc|wbc-pywb|wbc-redis)-project_([^/]+)$")
        re_net = _re.compile(r"^proj_(.+)$")
        re_vol = _re.compile(r"^(?:code|wbc)_(.+?)_(?:config|redis)$")

        def _is_protected_name(name: str) -> bool:
            low = name.lower()
            return ("helper" in low) or ("mac9" in low) or low.startswith("rvmc")

        # --- 1. containers -------------------------------------------------
        # `docker ps -a` with the compose-project label + created ts so we can apply
        # both the keep-project filter AND the min-age guard.
        rc, out, _err = _run(
            [
                "ps",
                "-a",
                "--no-trunc",
                "--format",
                '{{.ID}}\t{{.Names}}\t{{.CreatedAt}}\t{{.Label "com.docker.compose.project"}}',
            ]
        )
        orphan_ctrs: list[dict] = []  # to remove
        kept_ctrs: list[dict] = []  # live project / part of registry
        skipped_ctrs: list[dict] = []  # keep-list / too young / protected
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("\t")
                if len(parts) < 2:
                    continue
                cid, name = parts[0], parts[1]
                created = parts[2] if len(parts) > 2 else ""
                comp = parts[3] if len(parts) > 3 else ""
                entry = {"id": cid[:12], "name": name, "project": comp}
                # keep-list: the live stack's compose projects
                if comp in KEEP_PROJECTS:
                    skipped_ctrs.append({**entry, "why": "keep-project"})
                    continue
                # keep-list: helper / mac9 / rvmc-named live siblings
                if _is_protected_name(name) or (comp and _is_protected_name(comp)):
                    skipped_ctrs.append({**entry, "why": "protected-name"})
                    continue
                m = re_ctr.match(name)
                if not m:
                    # not a per-project container we own -> never touch it
                    skipped_ctrs.append({**entry, "why": "not-ours"})
                    continue
                pid = m.group(1)
                if pid in live_pids:
                    kept_ctrs.append({**entry, "pid": pid, "why": "live-project"})
                    continue
                # min-age guard: a container younger than min_age could be a spawn
                # still settling (or a project just-created in another lane).
                age_min = self._container_age_min(cid, created, now, _run)
                if age_min is not None and age_min < min_age:
                    skipped_ctrs.append({**entry, "pid": pid, "why": f"too-young({age_min}m)"})
                    continue
                # ORPHAN: a per-project container whose pid is not in the registry.
                orphan_ctrs.append({**entry, "pid": pid})

        orphan_pids = sorted({c["pid"] for c in orphan_ctrs})
        if not dry_run:
            for c in orphan_ctrs:
                rc2, _, e2 = _run(["rm", "-f", c["id"]])
                if rc2 != 0:
                    errors.append(f"rm {c['name']}: {e2.strip()}")

        # --- 2. orphan per-project networks (proj_<pid>) -------------------
        rc, out, _err = _run(["network", "ls", "--format", "{{.Name}}"])
        orphan_nets: list[str] = []
        if rc == 0:
            for name in out.split():
                m = re_net.match(name)
                if m and m.group(1) not in live_pids:
                    orphan_nets.append(name)
        if not dry_run:
            for net in orphan_nets:
                # detach any straddling traefik before rm (best-effort, idempotent)
                _run(["network", "disconnect", "-f", net, self.spawner.traefik_container])
                rc2, _, e2 = _run(["network", "rm", net])
                if rc2 != 0 and "no such network" not in e2.lower():
                    errors.append(f"network rm {net}: {e2.strip()}")

        # --- 3. orphan per-project config/data volumes --------------------
        # ONLY per-project config volumes (code_<pid>_config, wbc_<pid>_redis) for
        # pids not in the registry. Named DATA volumes (stack PG/minio/...) never
        # match this pattern, so they are structurally safe.
        rc, out, _err = _run(["volume", "ls", "--format", "{{.Name}}"])
        orphan_vols: list[str] = []
        if rc == 0:
            for name in out.split():
                m = re_vol.match(name)
                if m and m.group(1) not in live_pids:
                    orphan_vols.append(name)
        if not dry_run:
            for vol in orphan_vols:
                rc2, _, e2 = _run(["volume", "rm", vol])
                if rc2 != 0 and "no such volume" not in e2.lower():
                    errors.append(f"volume rm {vol}: {e2.strip()}")

        # --- 4. orphan traefik route files --------------------------------
        # project_<pid>.yml + project_<pid>_wbc.yml for pids not in the registry.
        orphan_routes: list[str] = []
        try:
            dyn = self.spawner.dyn
            if dyn.exists():
                rroute = _re.compile(r"^project_(.+?)(?:_wbc)?\.yml$")
                for f in dyn.iterdir():
                    m = rroute.match(f.name)
                    if m and m.group(1) not in live_pids:
                        orphan_routes.append(f.name)
                        if not dry_run:
                            try:
                                f.unlink()
                            except OSError as e:
                                errors.append(f"unlink {f.name}: {e}")
        except Exception as e:
            errors.append(f"route sweep: {e}")

        # --- 5. dangling images (prune, never tagged/in-use) --------------
        pruned_images: list[str] = []
        if dry_run:
            rc, out, _ = _run(["images", "-f", "dangling=true", "--format", "{{.ID}}"])
            if rc == 0:
                pruned_images = [i for i in out.split() if i]
        else:
            rc, out, _ = _run(["image", "prune", "-f"])
            # parse "deleted: sha256:..." lines for the summary
            pruned_images = [ln.split()[-1] for ln in out.splitlines() if "sha256:" in ln]

        # --- 6. unused networks (prune; never touches in-use stack nets) --
        pruned_nets: list[str] = []
        if not dry_run:
            rc, out, _ = _run(["network", "prune", "-f"])
            pruned_nets = [
                ln.strip()
                for ln in out.splitlines()
                if ln.strip() and "Deleted" not in ln and "Total" not in ln
            ]

        # --- 7. truly-unattached anon volumes (prune dangling) ------------
        # `volume prune` removes ONLY anonymous volumes not referenced by any
        # container; named data volumes (stack + per-project) are never anon, so
        # they are not eligible. We do NOT pass `--all`.
        pruned_anon: list[str] = []
        if dry_run:
            rc, out, _ = _run(["volume", "ls", "-f", "dangling=true", "--format", "{{.Name}}"])
            if rc == 0:
                # keep it conservative: only hex-named anon volumes (64-char) qualify
                pruned_anon = [v for v in out.split() if _re.fullmatch(r"[0-9a-f]{64}", v)]
        else:
            rc, out, _ = _run(["volume", "prune", "-f"])
            pruned_anon = [
                ln.strip() for ln in out.splitlines() if _re.fullmatch(r"[0-9a-f]{64}", ln.strip())
            ]

        return {
            "dry_run": dry_run,
            "min_age_min": min_age,
            "registry_projects": sorted(live_pids),
            "containers": {
                "orphans": orphan_ctrs,
                "orphan_pids": orphan_pids,
                "kept": kept_ctrs,
                "skipped": skipped_ctrs,
            },
            "networks": {"orphans": orphan_nets, "pruned": pruned_nets},
            "volumes": {"orphans": orphan_vols, "pruned_anon": pruned_anon},
            "images": {"pruned": pruned_images},
            "routes": {"orphans": orphan_routes},
            "reclaimed": {
                "containers": len(orphan_ctrs),
                "networks": len(orphan_nets) + len(pruned_nets),
                "volumes": len(orphan_vols) + len(pruned_anon),
                "images": len(pruned_images),
                "routes": len(orphan_routes),
            },
            "errors": errors,
        }

    @staticmethod
    def _container_age_min(cid: str, created_at: str, now: float, runner) -> int | None:
        """Best-effort age of a container in minutes. Tries ``inspect .Created`` (exact)
        and falls back to the ``ps CreatedAt`` string. Returns None when it can't parse
        -- and the caller guards with ``age is not None and age < min_age``, so an
        unparseable timestamp NEVER reaps a too-young orphan prematurely (it is only
        reached after the registry check has already classified the pid as orphaned)."""
        import datetime as _dt

        rc, out, _ = runner(["inspect", "-f", "{{.Created}}", cid])
        ts = out.strip() if rc == 0 else ""
        if not ts:
            ts = created_at or ""
        if not ts:
            return None
        try:
            # docker inspect -> 2026-06-21T10:00:00.123456789Z
            # ps CreatedAt   -> 2026-06-21 10:00:00 +0000 UTC
            t = ts.split(".")[0].replace("Z", "").replace("T", " ").strip()[:19]
            dt = _dt.datetime.strptime(t, "%Y-%m-%d %H:%M:%S")
            return max(0, int((now - dt.replace(tzinfo=_dt.UTC).timestamp()) // 60))
        except Exception:
            return None

    # --- /etc/hosts helper ------------------------------------------------
    def hosts_preview(self, host_ip: str | None = None) -> dict:
        """The name-resolution lines the stack needs (DNS is the deployer's job; this
        is the convenience helper). Returns {block, path, ip, domain}."""
        from . import hosts

        ip = host_ip or hosts.current_host_ip()
        projects = [p.id for p in self.list_projects()]
        block = hosts.hosts_block(self.config.stack_domain, ip, projects=projects)
        return {"block": block, "path": "/etc/hosts", "ip": ip, "domain": self.config.stack_domain}

    def hosts_apply(self, host_ip: str | None = None, path: str = "/etc/hosts") -> dict:
        """Write the managed block into this host's hosts file (needs root). Returns the
        apply result merged with the preview (block/ip) so callers can fall back to a
        manual paste on a permission error."""
        from . import hosts

        prev = self.hosts_preview(host_ip)
        result = hosts.apply_hosts_block(prev["block"], path=path)
        return {**result, "block": prev["block"], "ip": prev["ip"], "domain": prev["domain"]}

    # --- front-door project resolution -----------------------------------
    def resolve_pid(self, client_ip: str, dest_ip: str | None = None) -> str | None:
        """Resolve the project a guest request belongs to, for every front-door service
        (router / webstore / transparent). On a per-project isolated net the DESTINATION
        gateway the guest routed to (``dest_ip``, from the accepted socket's local addr)
        is the strong, unspoofable selector; the legacy source-IP lease scan is the
        fallback for shared-virbr0 projects. None => caller fails closed."""
        if dest_ip:
            pid = self.libvirt_nets.resolve_pid(dest_ip)
            if pid is not None:
                # Defense-in-depth: a guest must never be served another project's content.
                # Isolation already rests on isolated-net guests having no off-/24 route, but
                # if a guest ever DID reach a foreign gateway, cross-check the source: when the
                # source IP is itself on an isolated project net, it MUST be the same project as
                # the destination gateway — a mismatch fails closed. A source that is NOT on any
                # project net (the host/loopback, or the transparent relay from the gateway) is
                # left to the caller's own trust gate (e.g. the router's X-RVMC-Pid hint).
                src_pid = self.libvirt_nets.resolve_pid(client_ip)
                if src_pid is not None and src_pid != pid:
                    return None
                return pid
        return self._ip_resolver.resolve(client_ip)

    # --- instance lifecycle ----------------------------------------------
    def start_instance(self, project_id: str, base_id: str) -> VMInstance:
        if project_id not in self.registry.projects:
            raise KeyError(f"project {project_id!r} does not exist")
        base = self.catalog().get(base_id)
        iid = uuid.uuid4().hex[:6]
        domain = f"rvmc-{project_id}-{iid}"
        # Net-isolation (task #23): when on, the guest joins its project's OWN isolated
        # libvirt net (created here if absent) so it can never reach another project's
        # guests; otherwise it stays on the shared `network`. The net name is the only
        # per-project plumbing clone_base needs — the rest of the topology is derived.
        network = self.config.network
        if getattr(self.config, "per_project_net", False):
            network = self.libvirt_nets.ensure(project_id).name
        overlay, xml = clone_base(
            base,
            catalog_dir=self.config.catalog_path.parent,
            domain_name=domain,
            overlays_dir=self.registry.overlays_dir,
            xml_dir=self.registry.xml_dir,
            network=network,
            # The deployment x86 default; clone_base uses base.hw.emulator when the
            # catalog pins one (e.g. the ppc/mac99 screamer fork). x86 bases unchanged.
            emulator=self.config.emulator,
            # virtio-serial agent channel only where the guest has the driver (Linux;
            # XP needs vioser installed first) — else it triggers a Found-New-Hardware nag.
            agent_sock=(str(self.agent_sock_path(domain)) if base.hw.agent_channel else ""),
            # PipeWire pulse-server socket for the ppc/mac99 screamer -audiodev pa
            # (only emitted when the base sets hw.audio_sink). Same socket the headless
            # audio daemon + x86 capture path share (qemu runs as this user).
            pulse_server=f"unix:{os.environ.get('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')}/pulse/native",
        )
        be = self.backend(domain)
        # Roll back on a failed define/start: nothing is registered yet, so a defined
        # domain or the on-disk overlay/xml would otherwise be orphaned (invisible to
        # delete_project's registry-driven reaping).
        try:
            be.define(str(xml))
            be.start()
        except Exception:
            with contextlib.suppress(Exception):
                be.undefine()
            with contextlib.suppress(FileNotFoundError):
                Path(overlay).unlink()
            with contextlib.suppress(FileNotFoundError):
                Path(xml).unlink()
            raise
        inst = VMInstance(
            id=iid,
            project_id=project_id,
            base_id=base_id,
            domain_name=domain,
            overlay_path=str(overlay),
            xml_path=str(xml),
            created_at=datetime.now().isoformat(timespec="seconds"),
        )
        # The domain is now RUNNING but not yet in the registry. If registration fails here (a
        # registry save error, or the project was concurrently deleted), tear the live domain back
        # down — otherwise we leak a running, untracked VM + overlay/xml that delete_project's
        # registry-driven reaping can never see. (A hard crash in THIS window still needs boot-time
        # reconciliation; this closes the exception path, which is the reachable one.)
        try:
            self.registry.add_instance(inst)
        except Exception:
            with contextlib.suppress(Exception):
                be.stop()
            with contextlib.suppress(Exception):
                be.undefine()
            with contextlib.suppress(FileNotFoundError):
                Path(overlay).unlink()
            with contextlib.suppress(FileNotFoundError):
                Path(xml).unlink()
            raise
        self._set_token(inst, be)
        # If this project runs the wbc proxy with auto_proxy on, point the new guest's
        # browser at it. Best-effort: the guest agent usually isn't up at first boot, so
        # this typically no-ops here and the proxy is applied on the first reachable
        # apply (REST/UI auto-apply, or a later power start). Never blocks start.
        self._wbc_autoconfig_instance(inst.id)
        # Arm the P3 failover poller on the INITIAL boot too (config-gated, no-op off / for
        # legacy-TCP / mac9). Without this a fresh clone had no failover until a later explicit
        # power start re-armed it.
        with contextlib.suppress(Exception):
            self._start_health_poller(inst)
        return inst

    def _forget_agent_handshake(self, inst) -> None:
        """Drop the cached wire handshake for this instance. A power cycle may bring a
        rebaked/updated agent (e.g. a golden refreshed to a new version), so the next probe
        must re-negotiate instead of reporting the pre-restart version."""
        from .guest_bridge import forget_handshake

        with contextlib.suppress(Exception):
            forget_handshake(str(self.agent_sock_path(inst.domain_name)))
        with contextlib.suppress(Exception):
            forget_handshake(self._agent_endpoint(inst))

    def power_action(self, instance_id: str, action: str) -> None:
        if action not in POWER_ACTIONS:
            raise ValueError(f"unknown power action {action!r}")
        inst, be = self._be(instance_id)
        self._forget_agent_handshake(inst)  # a power cycle may swap the agent version
        if action == "start":
            be.start()
            self._set_token(inst, be)
            self._wbc_autoconfig_instance(inst.id)  # best-effort; see start_instance
            with contextlib.suppress(Exception):
                self._start_health_poller(inst)  # P3 failover poller (config-gated, no-op off)
        elif action == "stop":
            be.stop()
            self.vnc.clear_token(inst.id)
            self._stop_health_poller(inst.id)  # P3 failover poller (no-op if none)
            self._stop_tcp_helper(inst.domain_name)  # legacy-TCP proxy (no-op otherwise)
            self.poll_queue.purge(inst.domain_name)  # drop abandoned poll-rung commands
            with contextlib.suppress(Exception):
                self.transparent.clear(inst.id)  # drop the raw-socket :80 DNAT (no-op otherwise)
        elif action == "shutdown":
            be.shutdown()
            self._stop_health_poller(inst.id)  # P3 failover poller (no-op if none)
            self.poll_queue.purge(inst.domain_name)  # drop abandoned poll-rung commands
        elif action == "restart":
            # force restart = power-cycle (stop + start); reliable even when the
            # guest ignores ACPI. (graceful reboot would no-op on many guests.)
            be.stop()
            self._stop_tcp_helper(inst.domain_name)  # drop stale proxy; rebuilt on new lease
            self.poll_queue.purge(inst.domain_name)  # drop abandoned poll-rung commands
            with contextlib.suppress(Exception):
                self.transparent.clear(inst.id)  # stale :80 DNAT; re-applied on next proxy-apply
            be.start()
            self._set_token(inst, be)
        elif action == "reset":
            be.reset()

    def send_key(self, instance_id: str, keys: list[str]) -> None:
        _, be = self._be(instance_id)
        be.send_key(keys)

    # --- in-guest agent (agentbox) ---------------------------------------
    def _agent_tcp_port(self) -> int:
        return int(getattr(self.config, "agent_tcp_port", 9009))

    def _agent_tcp_token(self) -> str:
        return getattr(self.config, "agent_tcp_token", "") or ""

    def _is_legacy_tcp(self, inst) -> bool:
        """A base opts into the LEGACY-TCP agent tier by declaring an in-guest agent
        (``agent: true``) with NO virtio-serial transport (``hw.agent_channel: false``
        AND ``hw.virtio_serial: false``) — win2000/win98/irix. The agent then listens
        TCP-only (:9009) and the controller reaches it through a per-instance tcp_helper
        instead of a libvirt-bound vioser socket. (mac9 never reaches here — guest_call
        routes it to the HTTP path first.)"""
        try:
            base = self.catalog().get(inst.base_id)
        except Exception:
            return False
        return bool(base.agent) and not base.hw.agent_channel and not base.hw.virtio_serial

    def _tcp_helper_lock(self, domain_name: str) -> threading.Lock:
        """Return the per-domain mutex for tcp_helper get-or-create/stop, creating it
        on first use under a short guard lock (so the lock dict itself is race-free)."""
        with self._tcp_helper_locks_guard:
            lk = self._tcp_helper_locks.get(domain_name)
            if lk is None:
                lk = threading.Lock()
                self._tcp_helper_locks[domain_name] = lk
            return lk

    def _fallback_sock_path(self, domain_name: str) -> Path:
        """Distinct socket path for the P3 TCP-failover proxy of a VIOSER (agent_channel)
        guest. It must NOT be ``agent_sock_path`` — libvirt bound the LIVE vioser lane on
        that path, and TcpHelper unlink()s+binds over its socket, which would delete the
        real vioser channel and leave _primary_ok probing the shadow forwarder (a false
        recovery that never tears the helper down). ``<domain>.fallback.sock``."""
        return self.agent_sock_path(domain_name).with_suffix(".fallback.sock")

    def _ensure_tcp_helper(self, inst, guest_ip: str, *, fallback: bool = False):
        """Start (or reuse) the per-instance AF_UNIX->TCP proxy and return the base lane-.0
        socket path it binds. Returns None if the helper cannot bind (caller then falls back
        to the raw (ip, port) tuple). Serialized per-domain so concurrent first-touch calls
        build exactly one helper.

        ``fallback=True`` is the P3 failover proxy for a VIOSER guest whose vioser lane
        wedged: it binds a DISTINCT ``<domain>.fallback.sock`` (never the live vioser path)
        and is tracked under a separate key, so the real vioser socket stays probeable for
        genuine-recovery detection. ``fallback=False`` is the legacy-TCP tier, where
        agent_channel=false means libvirt never bound the socket, so binding the base path is
        correct."""
        from .tcp_helper import TcpHelper

        key = f"{inst.domain_name}#fallback" if fallback else inst.domain_name
        sock = (
            self._fallback_sock_path(inst.domain_name)
            if fallback
            else self.agent_sock_path(inst.domain_name)
        )
        with self._tcp_helper_lock(key):
            h = self._tcp_helpers.get(key)
            if h is not None and h.alive and h.guest_host == guest_ip:
                return h.sock_path
            if h is not None:
                h.stop()  # dead, or the guest IP changed (new DHCP lease) — rebuild
            try:
                h = TcpHelper(
                    sock,
                    guest_ip,
                    guest_port=self._agent_tcp_port(),
                    token=self._agent_tcp_token() or None,
                ).start()
            except OSError:
                return None
            self._tcp_helpers[key] = h
            return h.sock_path

    def _stop_tcp_helper(self, domain_name: str) -> None:
        """Tear down a legacy-TCP proxy AND any P3 failover proxy on power-off/delete
        (best-effort). Serialized per-domain against _ensure_tcp_helper so a stop can't
        race a concurrent start."""
        for key in (domain_name, f"{domain_name}#fallback"):
            with self._tcp_helper_lock(key):
                h = self._tcp_helpers.pop(key, None)
                if h is not None:
                    with contextlib.suppress(Exception):
                        h.stop()

    def _agent_endpoint(self, inst):
        """Resolve the transport guest_call dials for this instance:
        * LEGACY-TCP base -> the per-instance tcp_helper's unix socket, so guest_call
          keeps its vioser lane routing / per-lane locking / .0 fallback. Goes through
          _ensure_tcp_helper every time so a new DHCP lease rebuilds the proxy (the
          helper OWNS this socket file, so we must not short-circuit on its existence);
        * else vioser unix socket if libvirt bound it (agent_channel guests) — unchanged;
        * else the raw TCP (guest_ip, port) tuple — the pristine-XP path (rtl8139, no
          virtio) before drivers, and the clean fallback if the helper can't start."""
        if self._is_legacy_tcp(inst):
            ip = self.backend(inst.domain_name).guest_ip()
            if not ip:
                raise RuntimeError("agent unreachable: legacy-TCP guest IP unknown (not booted?)")
            helper_sock = self._ensure_tcp_helper(inst, ip)
            if helper_sock is not None:
                return str(helper_sock)
            return (ip, self._agent_tcp_port())  # clean fallback if the helper can't bind
        # P3 failover: if a selector has flipped this (vioser) instance to the fallback
        # transport — a wedged vioser lane on a still-alive guest — dial the agent over the
        # isolated control NIC's TCP :9009 via the tcp_helper. GUARDED: no selector / PRIMARY
        # / no control lease => the vioser primary below, i.e. the exact current behavior (a
        # no-op on any golden without a control NIC).
        from .transport_selector import Transport as _T

        _sel = self._transport_selectors.get(inst.id)
        if _sel is not None and _sel.active is _T.FALLBACK:
            control_ip = self.backend(inst.domain_name).control_ip()
            if control_ip:
                fb = self._ensure_tcp_helper(inst, control_ip, fallback=True)
                if fb is not None:
                    return str(fb)
            # control NIC not up yet — fall through to the vioser primary (best-effort)
        sock = self.agent_sock_path(inst.domain_name)
        if sock.exists():
            return str(sock)
        ip = self.backend(inst.domain_name).guest_ip()
        if not ip:
            raise RuntimeError("agent unreachable: no vioser channel + guest IP unknown")
        return (ip, self._agent_tcp_port())

    # --- P3 transport failover: per-instance health poller + operator override ---
    def _start_health_poller(self, inst) -> None:
        """Start a per-instance vioser-primary health poller (config-gated, idempotent).
        Flips the instance's selector to the control-NIC TCP fallback when the vioser
        primary wedges while qemu-ga proves the guest alive. No-op unless
        health_poll_enable is set (so the box doesn't probe every VM until goldens carry
        a control NIC), and skipped for legacy-TCP / mac9 (no vioser primary to leave)."""
        if not getattr(self.config, "health_poll_enable", False):
            return
        if inst.id in self._health_pollers or self._is_legacy_tcp(inst) or self._is_mac9(inst):
            return
        from .transport_selector import HealthPoller, TransportSelector

        sel = TransportSelector()
        self._transport_selectors[inst.id] = sel

        def _primary_ok() -> bool:
            # Probe the VIOSER primary DIRECTLY (not via _agent_endpoint, which consults
            # the selector). Short deadline; any failure counts as not-ok.
            from .guest_bridge import GuestAgentError
            from .guest_bridge import guest_call as _gc

            sock = self.agent_sock_path(inst.domain_name)
            if not sock.exists():
                return False
            try:
                _gc(str(sock), "system_info", rpc_timeout=4)
                return True
            except (GuestAgentError, OSError, RuntimeError):
                return False

        def _guest_alive() -> bool:
            # INDEPENDENT liveness (does NOT ride virtio-serial, unlike qemu-ga guest_ping,
            # which the vioser wedge we're detecting would also wedge): the LivenessOracle
            # combines qemu run-state + framebuffer-delta, and — when the guest has a control
            # NIC (post-rebake) — a direct probe of the control-NIC TCP agent (strongest signal).
            from .liveness_oracle import LivenessOracle

            try:
                oracle = LivenessOracle.for_controller(
                    self, inst, control_probe=self._control_nic_probe(inst)
                )
                return oracle.is_alive()
            except Exception:
                return False

        poller = HealthPoller(
            sel,
            primary_probe=_primary_ok,
            guest_alive_probe=_guest_alive,
            interval=float(getattr(self.config, "health_poll_interval", 5.0)),
            on_change=lambda t: self._on_transport_flip(inst, t),
        )
        self._health_pollers[inst.id] = poller
        poller.start()

    def _control_nic_probe(self, inst):
        """A ``() -> bool`` probing the FALLBACK TCP transport (``control_ip():9009``) DIRECTLY —
        the strongest INDEPENDENT liveness signal for the failover oracle. It is independent of
        the wedged vioser lane because the agent serves TCP on a separate thread (and, on a
        virtio-serial DRIVER wedge, a separate NIC driver): if it answers, the guest is alive AND
        the fallback works, so a vioser wedge should flip to it.

        ``control_ip()`` is the control-NIC lease when a guest has one, else the SOLE (artwork)
        lease — so this works SINGLE-NIC too, which is the norm now the control NIC is dropped.
        Without it the oracle sees only run-state + framebuffer, which is UNCERTAIN for an idle
        guest, so the selector would refuse to fail over even though the TCP fallback is up."""
        be = self.backend(inst.domain_name)

        def _probe() -> bool:
            from .guest_bridge import guest_call as _gc

            ip = be.control_ip()
            if not ip:
                return False
            try:
                # NB: system_info is a real TOOL; "ping" is a top-level METHOD and would error
                # through tools/call, making the probe falsely report the guest dead.
                _gc(
                    (ip, int(getattr(self.config, "agent_tcp_port", 9009))),
                    "system_info",
                    rpc_timeout=4,
                )
                return True
            except Exception:
                return False

        return _probe

    def _on_transport_flip(self, inst, transport) -> None:
        """React to a health-poller transport flip (vioser primary <-> TCP :9009 fallback):
        audit it and INVALIDATE the cached wire handshake (the new endpoint must re-initialize —
        the 'force after failover' contract). The fallback dials ``control_ip():9009`` (the
        artwork lease single-NIC), which is reachable whenever the fallback probe passed — so a
        flip is a real recovery, not a no-op."""
        from .guest_bridge import forget_handshake
        from .transport_selector import Transport as _T

        self._audit(
            "auto", "agent_transport_flip", inst.project_id, transport=transport.value, iid=inst.id
        )
        # Genuine recovery to the vioser PRIMARY: tear the fallback proxy down so it stops
        # forwarding to control_ip:9009 (and its socket file is removed). Leaving it running
        # would keep a stale shadow forwarder around for the life of the instance.
        if transport is _T.PRIMARY:
            with self._tcp_helper_lock(f"{inst.domain_name}#fallback"):
                h = self._tcp_helpers.pop(f"{inst.domain_name}#fallback", None)
                if h is not None:
                    with contextlib.suppress(Exception):
                        h.stop()
        with contextlib.suppress(Exception):
            forget_handshake(str(self.agent_sock_path(inst.domain_name)))
            forget_handshake(self._agent_endpoint(inst))

    def _stop_health_poller(self, instance_id: str) -> None:
        p = self._health_pollers.pop(instance_id, None)
        if p is not None:
            with contextlib.suppress(Exception):
                p.stop()
        self._transport_selectors.pop(instance_id, None)

    def agent_transport_status(self, instance_id: str) -> dict:
        """Which transport guest_call is dialing for this instance + failover observability.
        ``qmp_backstop`` is always True while the domain runs — the hypervisor lever
        (screendump/sendkey/reset) works even when EVERY agent transport is dead."""
        sel = self._transport_selectors.get(instance_id)
        return {
            "active": sel.active.value if sel is not None else "primary",
            "poller": instance_id in self._health_pollers,
            "flips": sel.flips if sel is not None else 0,
            "qmp_backstop": True,
        }

    def agent_reachable(self, instance_id: str) -> bool:
        """A quick liveness probe of the in-guest agent over the CURRENTLY-selected inbound
        transport (no retry, no poll fallback). False => the agent is wedged/down and only the
        QMP backstop (:meth:`qmp_backstop`) can still drive the guest."""
        inst = self.registry.get_instance(instance_id)
        if self._is_mac9(inst):
            try:
                self.mac9_guest_call(instance_id, "ping", _timeout=4)
                return True
            except Exception:
                return False
        from .guest_bridge import guest_call as _gc

        try:
            _gc(self._agent_endpoint(inst), "ping", rpc_timeout=4)
            return True
        except Exception:
            return False

    def qmp_backstop(
        self, instance_id: str, action: str, *, keys: list[str] | None = None, confirm: bool = False
    ) -> dict:
        """Drive the guest via the HYPERVISOR (QMP/virsh) — the ULTIMATE rung, independent of
        BOTH agent transports, for when the in-guest agent is fully wedged/down. Actions:

        - ``screendump`` — capture the framebuffer (agent-independent diagnosis / liveness).
        - ``sendkey`` — blind key input (``keys=[...]``), e.g. dismiss a modal wedging the agent.
        - ``reset`` — HARD power-cycle (destructive; requires ``confirm=True``).

        Available whenever the domain is defined; needs no agent."""
        _, be = self._be(instance_id)
        if action == "screendump":
            import base64

            from vmctl_core.backends import BackendError

            # The backend captures via QMP ``screendump`` -> host-side PPM->PNG, which
            # works on every arch (incl. the screamer-qemu PPC fork with no libpng).
            # If a build genuinely can't dump the framebuffer, surface a structured
            # error rather than letting the BackendError bubble up as a 409 traceback.
            try:
                img = be.screenshot()
            except BackendError as e:
                return {"action": "screendump", "ok": False, "error": str(e)}
            return {
                "action": "screendump",
                "image_b64": base64.b64encode(img).decode(),
                "mime": "image/png",
            }
        if action == "sendkey":
            be.send_key(list(keys or []))
            return {"action": "sendkey", "keys": list(keys or [])}
        if action == "reset":
            if not confirm:
                return {
                    "action": "reset",
                    "ok": False,
                    "error": "reset is a destructive hard power-cycle; pass confirm=true",
                }
            be.reset()
            return {"action": "reset", "ok": True}
        raise ValueError(f"unknown qmp_backstop action {action!r} (screendump|sendkey|reset)")

    def agent_force_transport(self, instance_id: str, transport: str) -> dict:
        """Operator override: pin the instance to 'primary' or 'fallback' (e.g. a known-bad
        vioser lane). Creates a selector if none exists."""
        from .transport_selector import Transport, TransportSelector

        t = Transport(transport)  # ValueError on a bad value
        sel = self._transport_selectors.get(instance_id)
        if sel is None:
            sel = TransportSelector()
            self._transport_selectors[instance_id] = sel
        sel.force(t)
        return self.agent_transport_status(instance_id)

    # Generic guest ops (system_info / run_shell / python / read_file / write_file
    # / …) name the x86 agentbox's vioser tools. The Mac OS 9 faceless agent exposes
    # an overlapping-but-differently-named tool set over HTTP (:9610), so a mac9
    # instance must (a) route via mac9_guest_call and (b) translate the op name to the
    # mac9 agent's real tool. Anything without a mapping passes through unchanged so a
    # caller can still reach a mac9-only tool (launch_app, osa_script, …) by name.
    _MAC9_TOOL_MAP: ClassVar[dict[str, str]] = {
        "run_shell": "exec",  # guest_run → exec
        "exec": "exec",
        "system_info": "system_info",
        "ping": "ping",
        "read_file": "read_file",
        "write_file": "write_file",
        "process_list": "process_list",
        "screenshot": "screenshot",
    }

    # Tools that are idempotent READS — safe to re-issue on ANY transport failure (including a
    # timeout, where the guest may have executed). Everything NOT listed is treated as a
    # MUTATION: re-issued only when the guest was definitely not reached, or (if it may have run)
    # relying on the agent's client_req_id dedup so a completed-but-lost mutation is not repeated.
    # Conservative on purpose — misclassifying a mutation as a read would risk a double-apply.
    _READ_TOOLS = frozenset(
        {
            "system_info",
            "ping",
            "screenshot",
            "pixel",
            "list_windows",
            "list_processes",
            "list_dir",
            "read_file",
            "get_settings",
        }
    )

    def _pull_once(self, inst, tool: str, args: dict, crid: str, timeout: float) -> dict:
        """One tool call over this instance's PULL (inbound host->guest) transport — UNIFORM
        across every agent OS: NDJSON over vioser/TCP for x86 + the legacy-TCP tier, HTTP for
        the Mac OS 9 faceless agent. Raises GuestTransportError on a transport failure so the
        one guest_call control loop can fall through to the poll rung identically for all."""
        if self._is_mac9(inst):
            mac_tool, a = self._mac9_translate(inst, tool, args)
            return self.mac9_guest_call(inst.id, mac_tool, _timeout=timeout, **a)
        from .guest_bridge import guest_call as _gc

        # Re-resolve the endpoint each call: it reflects any transport switch the health poller
        # made (vioser primary -> the single-NIC TCP fallback) between attempts.
        return _gc(
            self._agent_endpoint(inst), tool, rpc_timeout=timeout, client_req_id=crid, **args
        )

    def guest_call(self, instance_id: str, tool: str, _timeout: float = 30.0, **args) -> dict:
        """The ONE control structure for every agent OS: try the PULL transport (via
        _pull_once, uniform for x86/legacy/mac9), retry safely, fall through to the OUTBOUND
        POLL rung, then raise (the caller escalates to the QMP backstop). Mutation-safe via a
        stable client_req_id reused across every rung so a completed-but-lost call is deduped."""
        from .guest_bridge import GuestTransportError

        inst = self.registry.get_instance(instance_id)
        crid = uuid.uuid4().hex
        is_read = tool in self._READ_TOOLS
        attempts = max(1, int(getattr(self.config, "guest_call_max_attempts", 2)))
        backoff = float(getattr(self.config, "guest_call_retry_backoff", 0.25))
        last: Exception | None = None
        for i in range(attempts):
            try:
                return self._pull_once(inst, tool, args, crid, _timeout)
            except GuestTransportError as e:
                last = e
                # Pull-transport RETRY (same inbound channel): a READ retries on any failure; a
                # MUTATION only when the guest was definitely NOT reached (a timeout may be
                # executing — and retrying a still-wedged channel is pointless anyway).
                if i + 1 < attempts and (is_read or not e.reached_guest):
                    time.sleep(backoff)
                    continue
                # OUTBOUND poll rung (a DIFFERENT channel — the guest dials out, surviving a wedged
                # inbound channel entirely). A MUTATION is re-issued here even on an ambiguous
                # timeout for every NON-mac9 tier: all NDJSON 0.6.x forks carry the client_req_id
                # dedup LRU, so a completed-but-lost mutation returns the CACHED result (proven live
                # on vioser) instead of double-applying, and a pre-poll 0.3.x guest simply never
                # answers the rung (harmless). Without this a wedged single-transport legacy-TCP
                # guest (snowleopard/tiger/win2000/98, fronted by the tcp_helper that masks its
                # guest-connect failure as a host-side timeout) rescued reads but never mutations.
                # mac9 (0.5.0 HTTP, NO dedup) stays strict — poll-reissue only on a connect failure.
                can_poll = is_read or not e.reached_guest or not self._is_mac9(inst)
                if can_poll:
                    polled = self._poll_rung_call(inst, tool, args, crid, _timeout)
                    if polled is not None:
                        return polled
                raise
        raise last if last is not None else RuntimeError("guest_call: no attempt made")

    def _mac9_translate(self, inst, tool: str, args: dict):
        """Map a uniform tool call to the mac9 HTTP agent's naming (e.g. run_shell->exec) and
        drop the x86-only `timeout` kwarg; `exec` runs MacPython *code*, so command->code. No-op
        for non-mac9. Applied on BOTH the inbound pull path AND the outbound poll rung so a mac9
        guest reached over EITHER channel gets a tool name it knows (a mac9 clone that polled a
        raw `run_shell` used to answer "unknown tool"). Copies args so callers keep the originals."""
        if not self._is_mac9(inst):
            return tool, dict(args)
        mac_tool = self._MAC9_TOOL_MAP.get(tool, tool)
        a = dict(args)
        if mac_tool == "exec":
            a.pop("timeout", None)
            if "command" in a and "code" not in a:
                a["code"] = a.pop("command")
        return mac_tool, a

    def _poll_rung_call(self, inst, tool: str, args: dict, crid: str, timeout: float):
        """Attempt a guest tool over the OUTBOUND poll rung (guest dials out; survives a wedged
        inbound channel). Returns the unwrapped result, or None when the rung is disabled or no
        guest poll client answered in time. A tool-level error propagates (the tool DID run)."""
        if not getattr(self.config, "poll_rung_fallback_enable", False):
            return None
        from .guest_bridge import unwrap_tool_result

        # Translate to the mac9 tool naming on the poll path too (parity with _pull_once).
        tool, args = self._mac9_translate(inst, tool, args)
        res = self.poll_queue.call(
            inst.domain_name, tool, dict(args), timeout=timeout, client_req_id=crid
        )
        if res is None:
            return None  # no guest poll client answered — fall through to raise the transport error
        return unwrap_tool_result(res)

    def resolve_domain_by_ip(self, ip: str) -> str | None:
        """Map a polling guest's SOURCE IP to its libvirt domain — the identity for the fixed,
        domain-less source-IP poll routes. Each guest has a distinct IP on its isolated project
        net, so a guest can only present its OWN IP (no per-clone token needed; the isolation is
        the boundary). Briefly cached (one guest_ip() virsh call per instance is too slow/poll)."""
        if not ip:
            return None
        now = time.monotonic()
        # Fast path + staleness check under the lock only.
        with self._poll_ipmap_lock:
            fresh = now - self._poll_ipmap_at < 2.0
            if fresh:
                return self._poll_ipmap.get(ip)
        # Rebuild the map OUTSIDE the lock — the N sequential virsh guest_ip() calls must
        # not serialize every concurrent poll behind the lock. Take the lock only to swap
        # the finished table in (last writer wins; the extra rebuild under contention is
        # cheap next to holding the lock across N virsh calls).
        table: dict[str, str] = {}
        for inst in self.registry.list_instances():
            try:
                gip = self.backend(inst.domain_name).guest_ip()
            except Exception:
                gip = None
            if gip:
                table[str(gip)] = inst.domain_name
        with self._poll_ipmap_lock:
            self._poll_ipmap = table
            self._poll_ipmap_at = time.monotonic()
            return self._poll_ipmap.get(ip)

    def ensure_poll_input_accept(self) -> dict:
        """Open the controller API port to the guest bridges so a guest can reach the OUTBOUND
        poll rung at its gateway (10.177.<idx>.1:api_port). Interface-scoped (-i rvmc-p+) so it
        isn't exposed on the tailnet/LAN; every non-poll route still requires the proxy-secret
        auth a guest lacks. Gated by poll_rung_fallback_enable; idempotent; best-effort."""
        if not getattr(self.config, "poll_rung_fallback_enable", False):
            return {"ok": True, "skipped": "poll rung disabled"}
        import subprocess

        from .webstore import _sudo_prefix

        port = str(int(getattr(self.config, "api_port", 8000)))
        prefix = _sudo_prefix(self.config)
        # The isolated per-project bridges (rvmc-p+) carry the vioser + legacy-TCP tiers; the mac9
        # tier sits on the shared libvirt NAT bridge (virbr0, per-instance tap), so :8000 must be
        # opened there too or mac9's poll packets die under the INPUT DROP policy. Both stay
        # source-IP-identified, and the poll routes are the ONLY ones reachable without the
        # proxy-secret a guest lacks.
        ifaces = ["rvmc-p+", str(getattr(self.config, "mac9_net_bridge", "virbr0"))]
        results: dict[str, str] = {}
        try:
            for iface in ifaces:
                rule = [
                    "INPUT", "-p", "tcp", "-i", iface, "--dport", port,
                    "-m", "comment", "--comment", "rvmc-agent-poll", "-j", "ACCEPT",
                ]  # fmt: skip
                chk = subprocess.run(
                    [*prefix, "iptables", "-C", *rule], capture_output=True, text=True, timeout=10
                )
                if chk.returncode == 0:
                    results[iface] = "exists"
                    continue
                add = subprocess.run(
                    [*prefix, "iptables", "-I", *rule], capture_output=True, text=True, timeout=10
                )
                results[iface] = (
                    "added"
                    if add.returncode == 0
                    else "error: " + (add.stderr or "").strip()[-120:]
                )
            return {
                "ok": all(not v.startswith("error") for v in results.values()),
                "ifaces": results,
            }
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # --- Mac OS 9 in-guest agent (research/64) ---------------------------
    # The classic Mac OS 9 agent is a faceless MacPython app speaking PLAIN HTTP
    # JSON-RPC over the libvirt NAT (http://<guest_ip>:9610/rpc), NOT vioser and NOT
    # the MCP framing the x86 path uses. It therefore has its OWN call path; the x86
    # guest_call above is left byte-for-byte unchanged. Keyed off the guest-OS label
    # so only a mac9 instance ever reaches here.
    def _is_mac9(self, inst) -> bool:
        # ONLY the classic Mac OS (9 and earlier) HTTP-agent (:9610) bases. NOT bare
        # "mac-os" — that also matched "mac-os-x-tiger", wrongly routing the Tiger golden
        # (NDJSON-TCP :9009, legacy-TCP tier) to the mac9 HTTP helper. OS X speaks the
        # mainline agent contract, so it must fall through to _is_legacy_tcp.
        return self._base_os(inst).startswith(("mac-os-9", "macos9", "system-7", "system-8"))

    def mac9_guest_call(self, instance_id: str, tool: str, _timeout: float = 20.0, **args) -> dict:
        """Call a tool on the Mac OS 9 faceless agent over HTTP (:9610), falling back
        to the ctl failsafe (:9611) for read_file. Resolves the instance IP via the
        backend's guest_ip() (dnsmasq lease parse, research/64)."""
        from .guest_bridge import MAC9_CTL_PORT, GuestAgentError
        from .guest_bridge import mac9_guest_call as _mc

        inst = self.registry.get_instance(instance_id)
        ip = self.backend(inst.domain_name).guest_ip()
        if not ip:
            raise RuntimeError("mac9 agent unreachable: guest IP unknown (no DHCP lease yet?)")
        try:
            return _mc(ip, tool, rpc_timeout=_timeout, **args)
        except GuestAgentError:
            # ctl failsafe handles read_file/exec; try it before giving up.
            if tool in ("read_file", "exec"):
                return _mc(ip, tool, port=MAC9_CTL_PORT, rpc_timeout=_timeout, **args)
            raise

    def _mac9_context(self, inst):
        """A GuestContext for a mac9 instance whose guest_call routes over HTTP. Lets
        the vmctl-core MacOS9Module run its read_logs() as a pure strategy object."""
        return _Mac9GuestContext(self, inst)

    def guest_status(self, instance_id: str) -> dict:
        # Routes to the control lane (system_info → LANE_CONTROL) via guest_call, so a
        # status poll stays responsive even while the drive/bulk lanes are saturated.
        from .guest_bridge import GuestAgentError
        from .guest_bridge import guest_call as _gc

        inst = self.registry.get_instance(instance_id)
        # Mac OS 9: poll system_info over the HTTP agent (:9610) via the central
        # guest_call dispatch, which translates+routes for mac9. The x86 vioser
        # fast-path below is unchanged.
        if self._is_mac9(inst):
            try:
                r = self.guest_call(instance_id, "system_info", _timeout=4)
                return {"reachable": True, "info": r.get("result")}
            except (GuestAgentError, RuntimeError) as e:
                return {"reachable": False, "detail": str(e)}
        try:
            ep = self._agent_endpoint(inst)
            r = _gc(ep, "system_info", rpc_timeout=4)
            out = {"reachable": True, "info": r.get("result")}
            # Best-effort wire handshake (cached per endpoint): agent version + protocol
            # + compat verdict. A legacy (pre-handshake) agent reports compat="legacy";
            # a protocol below the host floor surfaces as compat="incompatible".
            try:
                from .guest_bridge import GuestProtocolError as _GPE
                from .guest_bridge import guest_handshake as _hs

                out["wire"] = _hs(ep, rpc_timeout=4)
            except _GPE as e:
                out["wire"] = {"compat": "incompatible", "message": str(e)}
            except Exception:
                pass
            return out
        except (GuestAgentError, RuntimeError) as e:
            return {"reachable": False, "detail": str(e)}

    def guest_screenshot(self, instance_id: str) -> tuple[bytes, str]:
        # screenshot-via-agent needs the in-guest agent. Mac OS 9 HAS an agent but
        # speaks the HTTP/paged-BMP protocol (not vioser PNG), so route it through
        # the mac9 screenshot path and return a real PNG; x86 keeps the vioser path.
        inst = self.require_cap(instance_id, Capability.AGENT)
        if self._is_mac9(inst):
            return self._mac9_screenshot_png(instance_id), "image/png"
        from .guest_bridge import guest_screenshot_png_bytes

        return guest_screenshot_png_bytes(self._agent_endpoint(inst))

    # --- display resolution (set/list) -----------------------------------
    # The golden base's baked agent predates the list_resolutions/set_resolution
    # tools, so we drive the proven ctypes (EnumDisplaySettingsW /
    # ChangeDisplaySettingsW) by sending a self-contained script through the
    # existing `python` guest tool — works on TODAY's bases without re-baking.
    # (Newer bases also carry the dedicated agent tools; this path stays valid.)
    _RES_PY = r"""
import json, ctypes
from ctypes import wintypes
class DM(ctypes.Structure):
    _fields_=[("dmDeviceName",ctypes.c_wchar*32),("dmSpecVersion",wintypes.WORD),
        ("dmDriverVersion",wintypes.WORD),("dmSize",wintypes.WORD),("dmDriverExtra",wintypes.WORD),
        ("dmFields",wintypes.DWORD),("dmOrientation",ctypes.c_short),("dmPaperSize",ctypes.c_short),
        ("dmPaperLength",ctypes.c_short),("dmPaperWidth",ctypes.c_short),("dmScale",ctypes.c_short),
        ("dmCopies",ctypes.c_short),("dmDefaultSource",ctypes.c_short),("dmPrintQuality",ctypes.c_short),
        ("dmColor",ctypes.c_short),("dmDuplex",ctypes.c_short),("dmYResolution",ctypes.c_short),
        ("dmTTOption",ctypes.c_short),("dmCollate",ctypes.c_short),("dmFormName",ctypes.c_wchar*32),
        ("dmLogPixels",wintypes.WORD),("dmBitsPerPel",wintypes.DWORD),("dmPelsWidth",wintypes.DWORD),
        ("dmPelsHeight",wintypes.DWORD),("dmDisplayFlags",wintypes.DWORD),("dmDisplayFrequency",wintypes.DWORD),
        ("dmICMMethod",wintypes.DWORD),("dmICMIntent",wintypes.DWORD),("dmMediaType",wintypes.DWORD),
        ("dmDitherType",wintypes.DWORD),("dmReserved1",wintypes.DWORD),("dmReserved2",wintypes.DWORD),
        ("dmPanningWidth",wintypes.DWORD),("dmPanningHeight",wintypes.DWORD)]
u=ctypes.windll.user32
__ACTION__
"""
    _RES_LIST = r"""
modes=set(); i=0
while True:
    dm=DM(); dm.dmSize=ctypes.sizeof(DM)
    if not u.EnumDisplaySettingsW(None,i,ctypes.byref(dm)): break
    if dm.dmBitsPerPel>=16: modes.add((int(dm.dmPelsWidth),int(dm.dmPelsHeight)))
    i+=1
cur=DM(); cur.dmSize=ctypes.sizeof(DM); current=None; bpp=None
if u.EnumDisplaySettingsW(None,-1,ctypes.byref(cur)):
    current=[int(cur.dmPelsWidth),int(cur.dmPelsHeight)]; bpp=int(cur.dmBitsPerPel)
print(json.dumps({"resolutions":[list(m) for m in sorted(modes)],"current":current,"bpp":bpp}))
"""
    _RES_SET = r"""
dm=DM(); dm.dmSize=ctypes.sizeof(DM)
dm.dmPelsWidth=%d; dm.dmPelsHeight=%d; dm.dmBitsPerPel=32; dm.dmFields=0x1C0000
ret=u.ChangeDisplaySettingsW(ctypes.byref(dm),0x00000001)
print(json.dumps({"ok":ret==0,"ret":int(ret),"width":%d,"height":%d}))
"""

    def _guest_python_json(self, instance_id: str, code: str, _timeout: float = 30.0) -> dict:
        r = self.guest_call(
            instance_id, "python", _timeout=_timeout, code=code, timeout=int(_timeout)
        ).get("result", {})
        import json as _j

        out = (r.get("stdout") or "").strip()
        try:
            return _j.loads(out.splitlines()[-1]) if out else {}
        except (ValueError, IndexError):
            raise RuntimeError(
                f"guest display script failed: {r.get('stderr') or out or r}"
            ) from None

    def list_resolutions(self, instance_id: str) -> dict:
        # Windows-only (EnumDisplaySettingsW ctypes). Capability-gate so non-Windows
        # guests (Mac OS 9) get a clean 422 instead of a guest SyntaxError/500.
        self.require_cap(instance_id, Capability.SET_RESOLUTION)
        code = self._RES_PY.replace("__ACTION__", self._RES_LIST)
        return self._guest_python_json(instance_id, code)

    def set_resolution(self, instance_id: str, width: int, height: int) -> dict:
        self.require_cap(instance_id, Capability.SET_RESOLUTION)
        w, h = int(width), int(height)
        code = self._RES_PY.replace("__ACTION__", self._RES_SET % (w, h, w, h))
        res = self._guest_python_json(instance_id, code)
        if not res.get("ok"):
            raise RuntimeError(f"set_resolution failed (ret={res.get('ret')})")
        return res

    # --- domain XML (advanced, admin-only) --------------------------------
    def _xml_backup(self, domain: str) -> Path:
        d = Path(self.config.state_dir) / "xml-backups"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{domain}.prev.xml"

    def _audit(self, who: str, action: str, target: str, **extra) -> None:
        import json as _j
        import time as _t

        rec = {
            "ts": _t.strftime("%Y-%m-%dT%H:%M:%S"),
            "who": who,
            "action": action,
            "target": target,
            **extra,
        }
        with (Path(self.config.state_dir) / "audit.log").open("a") as f:
            f.write(_j.dumps(rec) + "\n")

    def get_xml(self, instance_id: str) -> str:
        _, be = self._be(instance_id)
        return be.dumpxml()

    def set_xml(self, instance_id: str, xml: str, by: str = "?") -> None:
        inst, be = self._be(instance_id)
        self._xml_backup(inst.domain_name).write_text(be.dumpxml())  # last-known-good
        be.define_xml(xml)
        self._audit(by, "set_xml", instance_id)

    def revert_xml(self, instance_id: str, by: str = "?") -> None:
        inst, be = self._be(instance_id)
        bak = self._xml_backup(inst.domain_name)
        if not bak.exists():
            raise RuntimeError("no XML backup to revert to")
        cur = be.dumpxml()
        be.define_xml(bak.read_text())
        bak.write_text(cur)  # revert is itself undoable
        self._audit(by, "revert_xml", instance_id)

    # --- CD / ISO + tools box --------------------------------------------
    def list_isos(self) -> list[str]:
        """Insertable media: built fakeCDs (iso dir) + tools-box ISO/driver discs (by id)."""
        names = sorted(p.name for p in self.iso_dir.glob("*.iso"))
        tool_isos = sorted(
            t.id for t in self.tools.list() if t.kind in ("iso", "driver") and t.present
        )
        return names + tool_isos

    def _resolve_media(self, ref: str) -> Path:
        t = self.tools.tools.get(ref)
        if t is not None and t.kind in ("iso", "driver"):
            return self.tools.abs_path(ref)
        p = self.iso_dir / ref
        if p.is_file():
            return p
        raise KeyError(f"media {ref!r} not found")

    def insert_cd(self, instance_id: str, ref: str) -> None:
        path = self._resolve_media(ref)
        _, be = self._be(instance_id)
        be.insert_cd(str(path))

    def eject_cd(self, instance_id: str) -> None:
        _, be = self._be(instance_id)
        be.eject_cd()

    def list_tools(
        self,
        os: str | None = None,
        *,
        q: str | None = None,
        os_exact: str | None = None,
        runtime: str | None = None,
        kind: str | None = None,
        stage: str | None = None,
        present: bool | None = None,
    ) -> list[dict]:
        from dataclasses import asdict

        return [
            asdict(t)
            for t in self.tools.list(
                os=os,
                q=q,
                os_exact=os_exact,
                runtime=runtime,
                kind=kind,
                stage=stage,
                present=present,
            )
        ]

    # --- tools-box CRUD (admin) ------------------------------------------
    def get_tool(self, tool_id: str) -> dict:
        """Full record for one tool: provenance history + computed tool_card/completeness."""
        return self.tools.get(tool_id).as_detail()  # KeyError -> 404 at the API layer

    def add_tool_file(self, src: str | Path, *, by: str, **meta) -> dict:
        """Import an uploaded binary into the tools box (sha256-verified) + catalog it."""
        from dataclasses import asdict

        t = self.tools.add_file(src, move=True, by=by, **meta)
        self._audit(by, "tool_add", t.id, kind=t.kind, sha256=t.sha256)
        return asdict(t)

    def update_tool(self, tool_id: str, *, by: str, **fields) -> dict:
        from dataclasses import asdict

        t = self.tools.update(tool_id, by=by, **fields)
        self._audit(by, "tool_update", tool_id)
        return asdict(t)

    def add_tool_event(
        self, tool_id: str, *, by: str, action: str = "note", note: str = ""
    ) -> dict:
        """Append a free-form provenance event to a tool's history."""
        from dataclasses import asdict

        t = self.tools.add_event(tool_id, action, by=by, note=note)
        self._audit(by, "tool_event", tool_id, event=action)
        return asdict(t)

    def delete_tool(self, tool_id: str, *, by: str, remove_file: bool = False) -> dict:
        from dataclasses import asdict

        t = self.tools.delete(tool_id, remove_file=remove_file)
        self._audit(by, "tool_delete", tool_id, remove_file=remove_file)
        return asdict(t)

    # --- fakeCD lifecycle ------------------------------------------------
    # A fakeCD is an ISO under iso_dir packed from selected tools-box files. We
    # keep a small sidecar (iso_dir/fakecds.json) recording each disc's contents /
    # source tool_ids / built_at so the UI can list + inspect them. The ISO file
    # itself is the source of truth for "does it exist"; the sidecar is metadata.
    @property
    def _fakecd_meta(self) -> Path:
        return self.iso_dir / "fakecds.json"

    def _load_fakecd_meta(self) -> dict:
        import json

        if self._fakecd_meta.exists():
            try:
                return json.loads(self._fakecd_meta.read_text())
            except (ValueError, OSError):
                return {}
        return {}

    def _save_fakecd_meta(self, meta: dict) -> None:
        import json

        self._fakecd_meta.write_text(json.dumps(meta, indent=2))

    def build_fakecd(self, name: str, src_dir: str, label: str | None = None) -> str:
        fname = name if name.endswith(".iso") else f"{name}.iso"
        build_iso(src_dir, self.iso_dir / fname, label or name)
        return fname

    def build_fakecd_from_tools(
        self, name: str, tool_ids: list[str], label: str | None = None, *, by: str = "system"
    ) -> str:
        """Pack selected tools-box files into an insertable fakeCD ISO + record metadata."""
        import shutil
        import tempfile

        if not tool_ids:
            raise ValueError("no tools selected for the fakeCD")
        staging = Path(tempfile.mkdtemp(prefix="fakecd-"))
        contents: list[dict] = []
        try:
            for tid in tool_ids:
                t = self.tools.get(tid)  # KeyError -> 404
                if not t.present:
                    raise ValueError(f"tool {tid!r} has no file on disk (present=false)")
                src = self.tools.abs_path(tid)
                shutil.copy2(src, staging / src.name)
                contents.append({"tool_id": tid, "name": t.name, "file": src.name, "size": t.size})
            fname = self.build_fakecd(name, str(staging), label)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        meta = self._load_fakecd_meta()
        meta[fname] = {
            "name": fname,
            "tool_ids": list(tool_ids),
            "contents": contents,
            "built_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
            "built_by": by,
        }
        self._save_fakecd_meta(meta)
        self._audit(by, "fakecd_build", fname, tools=list(tool_ids))
        return fname

    def list_fakecds(self) -> list[dict]:
        """Built fakeCDs under iso_dir, enriched from the sidecar (contents/built_at).

        Anchored on the ISO files actually present so a hand-deleted .iso disappears
        and a stale sidecar entry is hidden; sidecar-less ISOs still list (minimal)."""
        meta = self._load_fakecd_meta()
        out: list[dict] = []
        for p in sorted(self.iso_dir.glob("*.iso")):
            m = meta.get(p.name, {})
            out.append(
                {
                    "name": p.name,
                    "size": p.stat().st_size,
                    "tool_ids": m.get("tool_ids", []),
                    "contents": m.get("contents", []),
                    "built_at": m.get("built_at"),
                    "built_by": m.get("built_by"),
                }
            )
        return out

    def get_fakecd(self, name: str) -> dict:
        fname = name if name.endswith(".iso") else f"{name}.iso"
        for fc in self.list_fakecds():
            if fc["name"] == fname:
                return fc
        raise KeyError(f"fakeCD {fname!r} not found")

    def delete_fakecd(self, name: str, *, by: str = "system") -> dict:
        """Remove a built fakeCD ISO + its sidecar entry."""
        fname = name if name.endswith(".iso") else f"{name}.iso"
        p = self.iso_dir / fname
        if not p.is_file():
            raise KeyError(f"fakeCD {fname!r} not found")
        p.unlink(missing_ok=True)
        meta = self._load_fakecd_meta()
        meta.pop(fname, None)
        self._save_fakecd_meta(meta)
        self._audit(by, "fakecd_delete", fname)
        return {"deleted": fname}

    def instance_view(self, inst: VMInstance) -> dict:
        be = self.backend(inst.domain_name)
        vnc = be.vnc_endpoint()
        return {
            "id": inst.id,
            "name": inst.name,
            "project": inst.project_id,
            "base": inst.base_id,
            "domain": inst.domain_name,
            "state": be.state(),
            "vnc": f"{vnc[0]}:{vnc[1]}" if vnc else None,
            "capturing": self.monitor.is_capturing(inst.id),
            "created_at": inst.created_at,
            # research/32: per-guest-OS capability gating for the UI. `os` is the
            # catalog label; `capabilities` is the resolved set (module ∩ agent);
            # `log_sources` is the log-viewer's source list for this OS.
            "os": self._base_os(inst),
            "guest_os": self._guest_module(inst).display_name,
            "capabilities": self.guest_caps(inst).as_list(),
            "log_sources": self.guest_log_sources(inst),
            "agent_runtime": self.guest_agent_runtime(inst),
            "debug": self.debug_faculties(
                inst
            ),  # research/71: eyes/ears/eval availability per guest
        }

    def capabilities_view(self, instance_id: str) -> dict:
        """Standalone capability descriptor (GET /instances/{iid}/capabilities)."""
        inst = self.registry.get_instance(instance_id)
        mod = self._guest_module(inst)
        return {
            "id": inst.id,
            "os": self._base_os(inst),
            "guest_os": mod.display_name,
            "capabilities": self.guest_caps(inst).as_list(),
            "log_sources": self.guest_log_sources(inst),
            "agent_runtime": self.guest_agent_runtime(inst),
            "debug": self.debug_faculties(
                inst
            ),  # research/71: eyes/ears/eval availability per guest
        }

    def _project_gateway(self, pid: str) -> str:
        """The gateway this project's guests can ACTUALLY reach.

        Derived from where the guests are, not from what the config would like. A domain defined
        before per-project nets were turned on still names the shared `network`, and deriving its
        gateway from the project-net index instead produced an address on a bridge the guest is not
        attached to — and, when that net had never been created, one that does not exist at all, so
        the proxy container could not even bind and the artwork lost its whole backend chain.

        Falls back to the project-net gateway when the project has no defined instance yet, which
        is the right answer for the next guest it starts.
        """
        shared = str(getattr(self.config, "network", "default"))
        for inst in self.registry.list_instances(pid):
            net = self._domain_network(inst)
            if net and net == shared:
                return self.wbc.guest_gateway
        return self.libvirt_nets.project_net(pid).gateway

    @staticmethod
    def _domain_network(inst) -> str:
        """The libvirt network the instance's first NIC joins, read off its rendered XML."""
        import xml.etree.ElementTree as _ET

        try:
            root = _ET.parse(inst.xml_path).getroot()
        except Exception:
            return ""
        src = root.find("./devices/interface/source")
        return src.get("network", "") if src is not None else ""

    def list_instances(self, project_id: str | None = None) -> list[dict]:
        return [self.instance_view(i) for i in self.registry.list_instances(project_id)]

    def stop_instance(self, instance_id: str) -> None:
        inst, be = self._be(instance_id)
        be.stop()
        self.vnc.clear_token(inst.id)
        self._stop_health_poller(inst.id)  # P3 failover poller (no-op if none)
        self._stop_tcp_helper(inst.domain_name)  # legacy-TCP proxy (no-op otherwise)
        self.poll_queue.purge(inst.domain_name)  # drop abandoned poll-rung commands
        with contextlib.suppress(Exception):
            self.transparent.clear(inst.id)  # raw-socket :80 DNAT (no-op otherwise)

    def destroy_instance(self, instance_id: str) -> None:
        inst, be = self._be(instance_id)
        be.stop()
        be.undefine()
        Path(inst.overlay_path).unlink(missing_ok=True)
        Path(inst.xml_path).unlink(missing_ok=True)
        self.vnc.clear_token(inst.id)
        self.monitor.stop(inst.id)
        self._stop_health_poller(inst.id)  # P3 failover poller (no-op if none)
        self._stop_tcp_helper(inst.domain_name)  # legacy-TCP proxy (no-op otherwise)
        self.poll_queue.purge(inst.domain_name)  # drop abandoned poll-rung commands
        with contextlib.suppress(Exception):
            self.transparent.clear(inst.id)  # raw-socket :80 DNAT (no-op otherwise)
        self.registry.remove_instance(instance_id)

    def rename_instance(
        self, instance_id: str, name: str | None, *, by: str = "system"
    ) -> VMInstance:
        """Set/clear the friendly display name. The hash id stays the stable internal
        id; an empty/whitespace name clears it (falls back to the id in the UI).

        Goes through registry.set_instance_name(): get_instance() returns a deep
        copy, so assigning to it and calling registry.save() persisted nothing."""
        inst = self.registry.set_instance_name(instance_id, name)
        self._audit(by, "rename_instance", instance_id, name=inst.name)
        return inst

    # --- settings ---------------------------------------------------------
    def get_settings(self, instance_id: str) -> dict:
        _, be = self._be(instance_id)
        return be.get_settings()

    def set_settings(self, instance_id: str, **kw) -> None:
        _, be = self._be(instance_id)
        be.set_settings(**kw)

    # --- screen -----------------------------------------------------------
    def screenshot(self, instance_id: str) -> bytes:
        inst, be = self._be(instance_id)
        # Mac OS 9 (ppc/mac99): the hypervisor `virsh screenshot` 409s on the
        # screamer-qemu fork (no libpng). Route to the in-guest agent's screenshot
        # tool instead, reassemble the paged BMP, and convert BMP->PNG controller-
        # side so the API returns a real PNG exactly like x86. The x86 path below is
        # left byte-for-byte unchanged.
        if self._is_mac9(inst):
            return self._mac9_screenshot_png(instance_id)
        return be.screenshot()

    def _mac9_screenshot_png(self, instance_id: str) -> bytes:
        """mac9 PNG screenshot: agent BMP (paged) -> reassemble -> PNG. Raises a
        RuntimeError (-> 409) only if the agent is genuinely unreachable; the OS
        itself fully supports this, so it is NOT a CapabilityUnsupported case."""
        from .guest_bridge import GuestAgentError, bmp_to_png, mac9_screenshot_bmp

        inst = self.registry.get_instance(instance_id)
        ip = self.backend(inst.domain_name).guest_ip()
        if not ip:
            raise RuntimeError("mac9 screenshot unavailable: guest IP unknown (no DHCP lease yet?)")
        try:
            bmp = mac9_screenshot_bmp(ip)
        except GuestAgentError as e:
            raise RuntimeError(f"mac9 screenshot via agent failed: {e}") from e
        return bmp_to_png(bmp)

    def pointer_input(
        self, instance_id: str, dx: int = 0, dy: int = 0, click: str | None = None
    ) -> dict:
        """RELATIVE pointer control via QMP input-send-event. Works regardless of the
        guest's broken absolute-cursor mapping (e.g. Mac OS 9 over VNC, where usb-mouse
        is relative and noVNC's absolute positions desync) — the on-screen pointer-pad
        / keyboard-nav drives this. Sends relative motion and/or a button click."""
        import json
        import subprocess

        inst = self.registry.get_instance(instance_id)
        events: list[dict] = []
        if dx:
            events.append({"type": "rel", "data": {"axis": "x", "value": int(dx)}})
        if dy:
            events.append({"type": "rel", "data": {"axis": "y", "value": int(dy)}})
        btn = {"left": "left", "right": "right", "middle": "middle", "double": "left"}.get(
            click or ""
        )
        if btn:
            for _ in range(2 if click == "double" else 1):
                events.append({"type": "btn", "data": {"button": btn, "down": True}})
                events.append({"type": "btn", "data": {"button": btn, "down": False}})
        if not events:
            return {"ok": False, "error": "no-op"}
        cmd = {"execute": "input-send-event", "arguments": {"events": events}}
        try:
            r = subprocess.run(
                [
                    "virsh",
                    "-c",
                    self.config.libvirt_uri,
                    "qemu-monitor-command",
                    inst.domain_name,
                    json.dumps(cmd),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return {"ok": r.returncode == 0, "error": (r.stderr.strip()[:200] or None)}
        except Exception as e:
            return {"ok": False, "error": str(e)[:200]}

    def pointer_abs(self, instance_id: str, x: int, y: int, click: str | None = None) -> dict:
        """ABSOLUTE pointer move (+ optional click) at framebuffer pixel (x, y), driven
        over the guest's real VNC/RFB pointer channel — NOT qemu input-send-event.

        The out-of-band see-act-verify input primitive: pair it with a screendump and a
        caller clicks a target read off the screenshot, with no in-guest agent. Supersedes
        the relative ``pointer_input`` pointer-pad on guests that map the VNC absolute
        pointer 1:1 — on Mac OS 9 that needs the USB Tablet INIT (research/64 +
        assets/mac9-usb-tablet); without an absolute-pointer driver the guest ignores it,
        so ``pointer_input`` (relative) stays the fallback.
        """
        from .vnc_input import VncError, pointer_action

        _inst, be = self._be(instance_id)
        ep = be.vnc_endpoint()
        if not ep:
            return {"ok": False, "error": "no VNC endpoint for this instance"}
        do_click = click in ("left", "click", "double")
        try:
            res = pointer_action(
                ep[0], ep[1], int(x), int(y), click=do_click, double=(click == "double")
            )
            return {"ok": True, **res}
        except VncError as e:
            return {"ok": False, "error": str(e)[:200]}
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}

    def vnc_info(self, instance_id: str) -> dict:
        inst, be = self._be(instance_id)
        # security/47 (C4): mint a fresh random per-view token each time the screen is
        # opened (rotates the previous grant) and hand back the Traefik /websockify path.
        # The iid is NEVER the token.
        token = self._set_token(inst, be)
        return {
            "port": self.config.websockify_port,
            "path": self.vnc.viewer_path(token) if token else "",
            "token": token or "",
        }

    # --- snapshots --------------------------------------------------------
    # PPC/mac99 limitation (research/64): a mac99 domain carries its disks ONLY as
    # raw `-drive` qemu:commandline args (no managed <disk> element libvirt can see),
    # so virsh has no disk to select for a snapshot — every snapshot-create-as form
    # is rejected ("nothing selected" / "internal+full system require all disks" /
    # "too many disk snapshot requests"). This is a hard hypervisor-side limit, not a
    # transient error, so the MUTATING snapshot ops return a clean 422 with the
    # reason on a mac9 instance instead of a raw 409. (Listing stays a harmless no-op
    # — there are never any snapshots to list.) x86 is unaffected.
    def _no_snapshots_on_mac9(self, inst) -> None:
        if self._is_mac9(inst):
            raise CapabilityUnsupported(
                "snapshots are not supported on this guest OS "
                f"({self._guest_module(inst).display_name}; base os {self._base_os(inst)!r}): a ppc/mac99 domain's disks ride in raw "
                "qemu:commandline -drive args with no managed <disk> for virsh to "
                "select, so snapshot-create-as is rejected by libvirt."
            )

    def snapshot_create(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        self._no_snapshots_on_mac9(inst)
        be.snapshot_create(name)

    def snapshot_list(self, instance_id: str) -> list[str]:
        _, be = self._be(instance_id)
        return be.snapshot_list()

    def snapshot_revert(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        self._no_snapshots_on_mac9(inst)
        be.snapshot_revert(name)
        # Drop any poll-rung command enqueued before the revert — it must not execute
        # against the reverted state.
        self.poll_queue.purge(inst.domain_name)

    def snapshot_delete(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        self._no_snapshots_on_mac9(inst)
        be.snapshot_delete(name)

    # --- capture ----------------------------------------------------------
    def capture_start(self, instance_id: str) -> dict:
        inst, be = self._be(instance_id)
        tap = be.tap_interface()
        if not tap:
            raise RuntimeError("no tap device (is the VM running?)")
        # Legacy-TCP guests carry the agent's control traffic on the guest NIC (:9009),
        # so it lands on the tap. Keep it out of the conservator's pcap (the tcp_helper's
        # capture-exclusion intent, research/58). vioser guests have nothing to exclude.
        exclude = None
        if self._is_legacy_tcp(inst):
            exclude = f"tcp port {self._agent_tcp_port()}"
        return self.monitor.start(instance_id, tap, exclude=exclude)

    def capture_stop(self, instance_id: str) -> dict:
        return self.monitor.stop(instance_id)

    def capture_status(self, instance_id: str) -> dict:
        return self.monitor.status(instance_id)

    def capture_recent(self, instance_id: str, count: int = 100) -> list[dict]:
        return self.monitor.recent(instance_id, count)

    # --- capture_summary (research/31): digestible "what does it reach?" ----
    def capture_summary(self, instance_id: str, max_items: int = 50) -> dict:
        """AI-readable digest of the captured traffic (HTTP/DNS/TLS-SNI + other),
        instead of a raw packet dump. capture_search stays for drilling in."""
        return self.monitor.summarize(instance_id, max_items)

    # --- close the loop: verify a revival + write the outcome back ----------
    def visual_liveness(self, instance_id: str) -> dict:
        """EXTRACT visual-liveness signals from the framebuffer + run-state alone, via the
        virtio-serial-INDEPENDENT :class:`~rvmc.liveness_oracle.LivenessOracle`. This is the ONLY
        liveness signal on an AGENTLESS guest (DOS) or a wedged-agent guest, where the in-guest
        ``guest-ping`` can't answer: ``verdict`` is ``alive`` (screen rendering / control-NIC up) |
        ``uncertain`` (idle desktop or unprobeable) | ``dead`` (qemu reports crashed/shut-off). Works on
        EVERY guest tier — x86 (WinXP+/9x/2000/DOS) via ``virsh screenshot`` and PPC/Mac OS 9 via the
        agent-routed screenshot. Doctrine: this EXTRACTS signals; the agent/researcher JUDGES. Never
        raises."""
        from .liveness_oracle import LivenessOracle

        inst = self.registry.get_instance(instance_id)  # KeyError -> 404
        be = self.backend(inst.domain_name)
        out: dict = {"verdict": "uncertain", "run_state": ""}
        with contextlib.suppress(Exception):
            out["run_state"] = (be.state() or "").strip().lower()
        try:
            # Read the framebuffer via the mac9-AWARE self.screenshot: on PPC/Mac OS 9 the screamer-qemu
            # fork 409s on backend.screenshot, so self.screenshot routes it through the in-guest agent.
            # This makes the rendering signal work on EVERY guest tier, not just x86. (The failover
            # selector keeps for_controller/backend.screenshot for its virtio-serial independence; this
            # agent-facing path just wants the real frame, wherever it comes from.)
            oracle = LivenessOracle(
                domain_state=be.state, screendump=lambda: self.screenshot(instance_id)
            )
            out["verdict"] = oracle.probe().value
        except Exception as e:  # a probe failure is a signal, not a crash
            out["error"] = str(e)
        return out

    def verify_running(
        self, instance_id: str, expect_process: str = "", max_items: int = 50
    ) -> dict:
        """EXTRACT deterministic revival signals for an instance — guest liveness, whether an expected
        process is running, and what the artwork reached on the network vs what the autopsy predicted.
        Doctrine: this EXTRACTS signals; the agent/researcher JUDGES 'revived'. Never raises."""
        inst = self.registry.get_instance(instance_id)  # KeyError -> 404
        pid = inst.project_id
        out: dict = {
            "instance_id": instance_id,
            "guest_alive": False,
            "processes": [],
            "process_running": None,
            "network": {},
            "endpoints": {},
            "note": "",
        }
        # 1) guest liveness + process list (via the in-guest agent)
        try:
            procs = self.guest_call(instance_id, "list_processes").get("result") or []
            out["guest_alive"] = True
            names = [str(p.get("name") if isinstance(p, dict) else p) for p in procs]
            out["processes"] = names[:60]
            if expect_process:
                out["process_running"] = any(expect_process.lower() in n.lower() for n in names)
        except Exception as e:
            out["note"] = f"guest agent unreachable: {e}"
        # 2) what it reached on the network (from the capture)
        reached: set[str] = set()
        try:
            summ = self.capture_summary(instance_id, max_items)
            for h in summ.get("http", []) or []:
                if isinstance(h, dict) and h.get("host"):
                    reached.add(h["host"])
            for d in summ.get("dns", []) or []:
                if isinstance(d, dict) and d.get("name"):
                    reached.add(d["name"])
            for s in summ.get("tls_sni", []) or []:
                reached.add(
                    (s if isinstance(s, str) else (s.get("host") if isinstance(s, dict) else ""))
                    or ""
                )
            out["network"] = {"reached_hosts": sorted(h for h in reached if h)}
        except Exception as e:
            out["network"] = {"error": str(e)}
        # 3) reconcile against the autopsy's predicted endpoints (best-effort)
        with contextlib.suppress(Exception):
            rep = self.analysis.report(pid)
            layers = (rep.get("manifest") or {}).get("layers") or {}
            predicted = [
                (ep.get("url") if isinstance(ep, dict) else str(ep))
                for ep in (layers.get("network") or {}).get("endpoints", []) or []
            ]
            pred_hosts = {_host_of(u) for u in predicted if u}
            reached_hosts = {h for h in reached if h}
            out["endpoints"] = {
                "predicted": sorted(pred_hosts),
                "reached": sorted(pred_hosts & reached_hosts),
                "missed": sorted(pred_hosts - reached_hosts),
                "unexpected": sorted(reached_hosts - pred_hosts),
            }
        # 4) visual liveness — run-state + whether the framebuffer is actually rendering. This is
        #    virtio-serial-INDEPENDENT, so it's the ONLY liveness signal on an agentless guest (DOS) or
        #    a wedged-agent guest, where step 1's guest-ping can't answer. See rvmc.liveness_oracle.
        rendering: dict = {"verdict": "uncertain"}
        with contextlib.suppress(Exception):
            rendering = self.visual_liveness(instance_id)
        out["rendering"] = rendering
        # A definitively RENDERING framebuffer proves the work is up even when no agent answers — so
        # "looks alive" now means "the agent says a process is up" OR "the screen is painting".
        render_alive = rendering.get("verdict") == "alive"
        out["looks_alive"] = bool(
            (out["guest_alive"] and out["process_running"] in (None, True)) or render_alive
        )
        return out

    # ── DEBUG FACULTIES (research/71): the SAME eyes / ears / eval for every guest OS ─────────────
    # Uniform tools with per-OS backends + honest availability; a host-side FLOOR (framebuffer + host
    # capture) guarantees eyes+ears on EVERY tier incl. agentless DOS. Extract signals; the agent JUDGES.

    def read_screen(self, instance_id: str) -> dict:
        """EYES: the current screen as TEXT. OCR the framebuffer (host-side, works on EVERY tier incl.
        agentless DOS and PPC/Mac OS 9) and, where a guest agent runs, merge the window-tree titles. The
        OS writes most failure causes on screen (a missing-DLL dialog, Mac OS 9's 'could not be opened
        because X could not be found', a licence/date error), so this is the agent's primary diagnostic
        eye. Extracts text; the agent JUDGES. Never raises."""
        from . import debug

        inst = self.registry.get_instance(instance_id)
        out: dict = {
            "available": False,
            "tier": self._base_os(inst),
            "text": "",
            "windows": [],
            "via": [],
        }
        if debug.tesseract_path() is None:
            out["why"] = "OCR unavailable: tesseract not installed on host"
        else:
            with contextlib.suppress(Exception):
                txt = debug.ocr_png(self.screenshot(instance_id))
                if txt is not None:
                    out["text"], out["available"] = txt, True
                    out["via"].append("ocr")
        if self.has_cap(
            inst, Capability.AGENT
        ):  # window-tree text where a guest agent runs (Windows)
            with contextlib.suppress(Exception):
                wins = self.guest_call(instance_id, "list_windows").get("result") or []
                titles = [w.get("title") if isinstance(w, dict) else str(w) for w in wins]
                out["windows"] = [t for t in titles if t][:40]
                if out["windows"]:
                    out["available"] = True
                    if "window-tree" not in out["via"]:
                        out["via"].append("window-tree")
        out.update(debug.scan_failure_text("\n".join([out["text"], *out["windows"]])))
        return out

    def read_logs(self, instance_id: str, source: str = "", count: int = 50) -> dict:
        """EARS: the guest's OWN logs, unified across tiers behind one tool. Windows-NT → event log;
        Mac OS 9 → the agent's lifecycle/crash/diagnostics logs; Linux → journal/dmesg; agentless/DOS →
        none (reported honestly). Extracts entries; the agent JUDGES. Never raises."""
        inst = self.registry.get_instance(instance_id)
        out: dict = {
            "available": False,
            "tier": self._base_os(inst),
            "sources": self.guest_log_sources(inst),
            "entries": [],
        }
        try:
            if self.has_cap(inst, Capability.READ_EVENT_LOG):
                ev = self.guest_event_log(instance_id, log=(source or "System"), count=count)
                out["entries"] = ev.get("events", []) or []
                out["log"] = source or "System"
                out["available"] = True
            elif self._is_mac9(inst):
                res = self.guest_call(instance_id, "read_logs", kind=(source or "agentbox")).get(
                    "result"
                )
                out["entries"] = res if isinstance(res, list) else ([res] if res else [])
                out["log"] = source or "agentbox"
                out["available"] = bool(out["entries"])
            elif self.has_cap(inst, Capability.READ_LOGS):  # Linux / text
                cmd = f"journalctl -n {count} --no-pager 2>/dev/null || dmesg | tail -n {count}"
                res = (
                    self.guest_call(instance_id, "run_shell", command=cmd, timeout=20).get("result")
                    or {}
                )
                text = str(res.get("stdout") or res.get("output") or "")
                out["entries"] = [{"msg": ln} for ln in text.splitlines() if ln.strip()][:count]
                out["log"] = "journal"
                out["available"] = bool(out["entries"])
            else:
                out["why"] = "no readable guest logs on this tier (agentless / unsupported)"
        except Exception as e:  # a log-read failure is a signal, not a crash
            out["why"] = f"log read failed: {e}"
        return out

    def launch_probe(
        self, instance_id: str, command: str, expect_process: str = "", timeout: int = 30
    ) -> dict:
        """EVAL: launch the entry point and report WHY it did/didn't come up — spawned? exit code? the
        stderr / dialog text that names a missing runtime or DLL? Windows / Linux / Win9x via the
        in-guest shell; Mac OS 9 launches via the Finder (drive it + read_screen); agentless (DOS) is
        unsupported. Extracts signals; the agent JUDGES. Never raises."""
        from . import debug

        inst = self.registry.get_instance(instance_id)
        out: dict = {
            "available": False,
            "tier": self._base_os(inst),
            "spawned": None,
            "command": command,
        }
        if not self.has_cap(inst, Capability.AGENT):
            out["why"] = (
                "agentless guest — launch by hand (send_key / insert_cd) then use read_screen"
            )
            return out
        if self._is_mac9(inst):
            out["why"] = (
                "Mac OS 9 launches via the Finder, not a shell — drive it, then read_screen / read_logs"
            )
            return out
        t0 = time.monotonic()
        try:
            res = (
                self.guest_call(
                    instance_id, "run_shell", command=command, timeout=timeout, _timeout=timeout + 5
                ).get("result")
                or {}
            )
        except Exception as e:
            out["why"] = f"launch failed to dispatch: {e}"
            return out
        stderr = str(res.get("stderr") or "")
        stdout = str(res.get("stdout") or res.get("output") or "")
        out.update(
            {
                "available": True,
                "exit_code": res.get("exit_code", res.get("code")),
                "stderr": stderr[:2000],
                "took_s": round(time.monotonic() - t0, 1),
            }
        )
        if expect_process:
            with contextlib.suppress(Exception):
                procs = self.guest_call(instance_id, "list_processes").get("result") or []
                names = [p.get("name") if isinstance(p, dict) else str(p) for p in procs]
                out["spawned"] = any(expect_process.lower() in str(n).lower() for n in names)
        out.update(debug.scan_failure_text(stderr + "\n" + stdout))
        return out

    def check_running(self, instance_id: str, expect_process: str = "") -> dict:
        """EVAL: the rvmc→evmc PROMOTE GATE. Composes verify_running (agent / process / network) with
        the framebuffer rendering verdict into a single ``promotable`` judgment + the reasons against
        it. The researcher/agent still makes the call; this states the case. Never raises."""
        v = self.verify_running(instance_id, expect_process)
        rendering = (v.get("rendering") or {}).get("verdict", "uncertain")
        missed = (v.get("endpoints") or {}).get("missed", []) or []
        reasons: list[str] = []
        if not v.get("looks_alive"):
            reasons.append("not alive — no live process and the screen is not rendering")
        if rendering == "dead":
            reasons.append("qemu reports the machine crashed / shut off")
        if missed:
            reasons.append(
                f"{len(missed)} predicted endpoint(s) never reached: {', '.join(missed[:5])}"
            )
        return {
            "tier": self._base_os(self.registry.get_instance(instance_id)),
            "promotable": bool(v.get("looks_alive")) and rendering != "dead",
            "alive": v.get("looks_alive"),
            "renders": rendering,
            "endpoints": v.get("endpoints", {}),
            "reasons": reasons,
        }

    def debug_faculties(self, inst) -> dict:
        """The per-guest DEBUG faculty availability (research/71) — advertised in instance_capabilities
        so the agent knows its eyes/ears/eval on THIS guest before it calls. Host-side faculties are
        always on; in-guest ones follow the guest caps. ``hear_network``/``hear_audio`` are the existing
        capture_summary / audio_status ears (always cross-tier)."""
        from . import debug

        agent = self.has_cap(inst, Capability.AGENT)
        ocr = debug.tesseract_path() is not None
        mac9 = self._is_mac9(inst)
        return {
            "read_screen": "full" if (ocr and agent and not mac9) else ("ocr" if ocr else "none"),
            "visual_liveness": "full",
            "hear_network": "full",
            "hear_audio": "full",
            "read_logs": (
                "event-log"
                if self.has_cap(inst, Capability.READ_EVENT_LOG)
                else "mac9"
                if mac9
                else "journal"
                if self.has_cap(inst, Capability.READ_LOGS)
                else "none"
            ),
            "launch_probe": "none" if not agent else ("mac9-limited" if mac9 else "full"),
            "check_running": "full",
        }

    def record_revival(
        self, instance_id: str, revived: bool, *, notes: str = "", snapshot: str = "", by: str = "?"
    ) -> dict:
        """Close the loop: persist the revival OUTCOME to the artwork's drive
        (``work/revival.json``) and move the lifecycle stage to ``workbench``. Auto-saves a screenshot
        as evidence + snapshots the verify signals. This is what makes a driven revival durable and
        feeds the exhibition stage."""
        from datetime import datetime

        inst = self.registry.get_instance(instance_id)
        pid = inst.project_id
        drive = self.drive(pid)
        if not drive.exists:
            return {"ok": False, "error": f"no drive for project {pid!r}"}
        evidence = ""
        with contextlib.suppress(Exception):  # evidence is nice-to-have, never blocks the record
            shot = self.screenshot_save(instance_id, by=by)
            evidence = shot.get("name") or shot.get("path") or ""
        verify = None
        with contextlib.suppress(Exception):
            verify = self.verify_running(instance_id)
        record = {
            "revived": bool(revived),
            "at": datetime.now(UTC).isoformat(),
            "instance_id": instance_id,
            "base": getattr(inst, "base_id", ""),
            "snapshot": snapshot,
            "evidence_screenshot": evidence,
            "verify": verify,
            "notes": notes,
            "by": by,
        }
        drive.work_dir.mkdir(parents=True, exist_ok=True)
        (drive.work_dir / "revival.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        m = (
            drive.load()
        )  # move the lifecycle marker forward (recording a revival = we're in workbench)
        m.stage = "workbench"
        drive.save(m)
        self._audit(by, "record_revival", pid, revived=bool(revived), instance=instance_id)
        return {"ok": True, **record}

    def revival_plan(self, project_id: str) -> dict:
        """Compile the autopsy report into an ORDERED, executable revival plan — each step a concrete
        ``{n, tool, args, why}`` the agent (or an executor) can run directly (D1: the prose runbook
        becomes actions). ``"$vm"`` in an arg = the instance id returned by the ``start_vm`` step.
        Deterministic — the agent still adapts as it goes; this gives it the exact sequence + args."""
        try:
            rep = self.analysis.report(project_id)
        except KeyError:
            return {"steps": [], "notes": ["no autopsy report yet — run the analysis first"]}
        man = rep.get("manifest") or {}
        sug = rep.get("suggestions") or {}
        matches: list = []
        with contextlib.suppress(Exception):
            matches = self.analysis.status(project_id).get("catalog_matches") or []
        matches = matches or rep.get("catalog_matches") or []
        base = matches[0] if matches else None
        entry = man.get("entry_point") or {}
        entry_path = entry.get("path") if isinstance(entry, dict) else None
        endpoints = ((man.get("layers") or {}).get("network") or {}).get("endpoints", []) or []
        sug_tools = sug.get("suggested_tools") or []

        steps: list[dict] = []

        def add(tool: str, args: dict, why: str) -> None:
            steps.append({"n": len(steps) + 1, "tool": tool, "args": args, "why": why})

        add("autopsy_report", {}, "review what the work is + the suggested plan")
        add(
            "start_vm",
            {"base": base or "<pick the closest era golden from list_catalog>"},
            f"boot the era-correct golden ({base})"
            if base
            else "no catalog match — choose the closest",
        )
        add(
            "capture_start",
            {"instance_id": "$vm"},
            "arm network capture BEFORE the artwork phones home",
        )
        for t in sug_tools[:6]:
            tid = t.get("tool_id") if isinstance(t, dict) else str(t)
            if tid:
                add("helpers_add", {"tool_id": tid}, f"stock the runtime it needs: {tid}")
        if entry_path:
            add(
                "guest_run",
                {"instance_id": "$vm", "command": f'cmd /c start "" "{entry_path}"'},
                f"launch the entry point {entry_path} (adapt the command per the guest OS)",
            )
        else:
            add(
                "guest_run",
                {"instance_id": "$vm", "command": "<launch the entry point>"},
                "no entry point resolved — launch the work manually",
            )
        add(
            "verify_running",
            {
                "instance_id": "$vm",
                "expect_process": os.path.basename(entry_path) if entry_path else "",
            },
            "check it's alive + reached the expected endpoints",
        )
        add(
            "record_revival",
            {"instance_id": "$vm", "revived": "<true|false>", "notes": "<what runs>"},
            "persist the outcome to the drive",
        )

        # Applicable revival techniques from the SHARED library — the agent pulls each recipe via
        # revival_technique(id). Keeps the deterministic plan and the agent's playbook in sync (one
        # source of truth) instead of hard-coding "→ wbc" here.
        hosts = sorted(
            {_host_of(u) for ep in endpoints if isinstance(ep, dict) and (u := ep.get("url"))}
        )
        hosts = [h for h in hosts if h]
        technique_ids: list[str] = []
        if sug_tools:
            technique_ids.append("supply-the-missing-runtime")
        if hosts:
            technique_ids += ["dead-host-archive-replay", "live-endpoint-reshim"]
        technique_ids.append("freeze-known-good")
        techniques = [
            {"id": t.id, "when_to_use": t.when_to_use}
            for tid in technique_ids
            if (t := get_technique(tid)).id == tid  # only real techniques (unknown → fallback)
        ]

        notes: list[str] = []
        if hosts:
            notes.append(
                "the artwork reaches: "
                + ", ".join(hosts)
                + " — pick a network technique: dead-host-archive-replay (any period response) or "
                "live-endpoint-reshim (endpoint still live but drifted); revival_technique(id) for the recipe"
            )
        return {
            "base": base,
            "entry_point": entry_path,
            "steps": steps,
            "techniques": techniques,
            "notes": notes,
        }

    # --- capture transactions: properly-bound HTTP request<->response -------
    def capture_transactions(
        self, instance_id: str, max_items: int = 200, with_bodies: bool = True
    ) -> dict:
        """Devtools-style HTTP transactions: each response bound to its request
        via tshark's own ``http.request_in`` link (keep-alive/pipelining safe),
        with headers, body previews and wbc/archive markers. Heavier than
        capture_summary — for the Requests view's expandable detail."""
        return self.monitor.transactions(instance_id, max_items, with_bodies)

    # --- per-project file uploads + push-to-VM (research task 13) ----------
    def list_uploads(self, project_id: str) -> list[dict]:
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        return self.uploads.list(project_id)

    def add_upload(self, project_id: str, filename: str, data: bytes, by: str) -> dict:
        self.registry.get_project(project_id)
        rec = self.uploads.add(project_id, filename, data, by)
        self._audit(
            by, "upload_add", project_id, upload=rec["id"], name=rec["name"], size=rec["size"]
        )
        return rec

    def get_upload(self, project_id: str, upload_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.uploads.get(project_id, upload_id)

    def delete_upload(self, project_id: str, upload_id: str, by: str) -> dict:
        self.registry.get_project(project_id)
        rec = self.uploads.delete(project_id, upload_id)
        self._audit(by, "upload_delete", project_id, upload=upload_id, name=rec.get("name"))
        return rec

    # --- chunked host<->guest byte transfer (research/69 file portal) --------
    # The agent's read_file/write_file speak one JSON-RPC line per call; a whole-file
    # payload above ~1 MB strains the single-line framing. These loop the new agent
    # offset/eof args so files of any size move reliably over the ON-BOX agent path
    # (vioser AF_UNIX / guest TCP over virbr0) — never through the edge/tailnet.
    def _files_max_bytes(self) -> int:
        return int(self.config.files_max_mb) * 1024 * 1024

    def _files_chunk_bytes(self) -> int:
        return max(1, int(self.config.files_chunk_kb)) * 1024

    def _push_bytes_to_guest(self, instance_id: str, data: bytes, dest_path: str) -> dict:
        """Write ``data`` into the guest at ``dest_path``, looping write_file with the
        agent's ``offset`` arg so files above the single-line ceiling transfer reliably.

        SYMMETRIC with :meth:`_pull_guest_bytes`: a non-chunking agent (mac9 / old
        goldens) IGNORES ``offset``, so a naive offset loop would make every chunk
        overwrite at 0 and leave only the LAST chunk on the guest (silent corruption).
        We therefore only chunk when the agent proves it honours ``offset`` (its
        write_file reply echoes the new end ``offset``); mac9 and any agent that ignores
        the arg fall back to a single whole-file write."""
        import base64 as _b64

        inst = self.registry.get_instance(instance_id)
        chunk = self._files_chunk_bytes()
        total = len(data)

        def _whole(payload: bytes) -> dict:
            b64 = _b64.b64encode(payload).decode("ascii")
            if self._is_mac9(inst):
                # mac9's HTTP agent takes the payload as ``data_b64`` (not content/base64);
                # sending content/base64 wrote 0 bytes. Single-shot (mac9 doesn't chunk).
                return self.guest_call(instance_id, "write_file", path=dest_path, data_b64=b64)
            return self.guest_call(
                instance_id, "write_file", path=dest_path, content=b64, base64=True
            )

        # Small file, or mac9's non-chunking HTTP agent: single-shot whole-file write.
        if total <= chunk or self._is_mac9(inst):
            return _whole(data)

        # First chunk at offset 0 (offset 0 truncates then writes — harmless either way).
        # Inspect the reply: a chunk-aware agent echoes ``offset`` (the new end position);
        # an agent that ignored the arg does not → re-write the whole file in one shot so
        # a legacy agent never ends up with just the last chunk.
        res: dict = {}
        off = 0
        first = True
        while off < total:
            piece = data[off : off + chunk]
            b64 = _b64.b64encode(piece).decode("ascii")
            res = self.guest_call(
                instance_id, "write_file", path=dest_path, content=b64, base64=True, offset=off
            )
            if first and "offset" not in res.get("result", {}):
                # non-chunking agent: it ignored offset and wrote piece at 0.
                return _whole(data)
            first = False
            off += len(piece)
        return res

    def _pull_guest_bytes(self, instance_id: str, guest_path: str) -> bytes:
        """Read a whole file out of the guest, looping read_file with the agent's
        ``offset``/``eof`` args. Enforces the ``files_max_mb`` cap. Falls back to a
        single generous read for non-chunking agents (mac9 / old goldens: no ``eof``
        key in the reply)."""
        import base64 as _b64

        inst = self.registry.get_instance(instance_id)
        cap = self._files_max_bytes()
        chunk = self._files_chunk_bytes()

        def _decode(res: dict) -> bytes:
            if "base64" in res:
                return _b64.b64decode(res["base64"])
            if "data_b64" in res:  # mac9's HTTP agent returns the payload under data_b64
                return _b64.b64decode(res["data_b64"])
            if "text" in res:
                return res["text"].encode("utf-8")
            raise RuntimeError(f"guest read_file returned no data: {res!r}")

        # mac9 has its own (non-chunking) HTTP agent — single-shot within the cap.
        if self._is_mac9(inst):
            res = self.guest_call(
                instance_id, "read_file", path=guest_path, binary=True, max_bytes=cap
            ).get("result", {})
            return _decode(res)

        chunks: list[bytes] = []
        off = 0
        first = True
        while True:
            res = self.guest_call(
                instance_id, "read_file", path=guest_path, binary=True, offset=off, max_bytes=chunk
            ).get("result", {})
            if first and "eof" not in res:
                # old / non-chunking agent: it ignored offset and read from the start.
                # Re-read the whole file in one shot with a generous cap.
                res = self.guest_call(
                    instance_id, "read_file", path=guest_path, binary=True, max_bytes=cap
                ).get("result", {})
                return _decode(res)
            first = False
            piece = _decode(res)
            chunks.append(piece)
            off += len(piece)
            if off > cap:
                raise RuntimeError(f"guest file exceeds the max transfer size ({cap} bytes)")
            if res.get("eof") or not piece:
                break
        return b"".join(chunks)

    def push_upload_to_guest(
        self, instance_id: str, upload_id: str, dest_path: str, by: str
    ) -> dict:
        """Push a stored project upload into the running guest at dest_path (the
        research workflow: get a file the researcher uploaded onto their VM). Chunked
        so files above the single-line/1MB ceiling transfer reliably."""
        inst = self.registry.get_instance(instance_id)
        data = self.uploads.read(inst.project_id, upload_id)
        res = self._push_bytes_to_guest(instance_id, data, dest_path)
        self._audit(
            by,
            "upload_push",
            instance_id,
            project=inst.project_id,
            upload=upload_id,
            dest=dest_path,
            size=len(data),
        )
        return {
            "pushed": upload_id,
            "dest": dest_path,
            "bytes": len(data),
            "result": res.get("result"),
        }

    # --- host<->guest data-link (CD hack: universal RO host->guest) ----------
    # Append-only block. A per-project shared folder (the drive's work/datalink/files,
    # research/68) surfaced to the guest as a CD-ROM: drop files in -> rebuild ISO -> insert_cd.
    # Universal (works on XP/9x/legacy, no guest drivers). guest->host is the agent
    # round-trip in datalink_pull. See rvmc/datalink.py for the per-OS matrix.
    # --- artwork intake: the original bundle in <drive>/artwork/ (research/68) --
    # The immutable original. Upload once at project start; analysis + datalink +
    # promotion all read from here. Deleting is allowed (mistakes happen before
    # analysis) but audited — everything else treats the dir as read-only.
    def artwork_list(self, project_id: str) -> list[dict]:
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        adir = self.drive(project_id).artwork_dir
        out = []
        for p in sorted(adir.iterdir()) if adir.is_dir() else []:
            if p.is_file():
                st = p.stat()
                out.append(
                    {
                        "name": p.name,
                        "size": st.st_size,
                        "modified_at": datetime.fromtimestamp(st.st_mtime).isoformat(
                            timespec="seconds"
                        ),
                    }
                )
        return out

    def artwork_add(self, project_id: str, filename: str, data: bytes, by: str) -> dict:
        from .uploads import sanitize_filename

        self.registry.get_project(project_id)
        drive = self.drive(project_id)
        name = sanitize_filename(filename)
        dest = drive.artwork_dir / name
        if dest.exists():
            raise FileExistsError(
                f"{name!r} already in artwork/ — the original is immutable; "
                "delete it explicitly first if this was a mistake"
            )
        drive.artwork_dir.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        self._audit(by, "artwork_add", project_id, name=name, size=len(data))
        return {"name": name, "size": len(data)}

    def artwork_add_stream(self, project_id: str, fileobj, filename: str, by: str) -> dict:
        """Stream the artwork's ORIGINAL bundle to disk (never fully buffered) under the
        ``files_max_mb`` cap. Refuses a name collision (the original is immutable) and
        raises ValueError if the cap is hit (deleting the partial). Streaming counterpart
        to :meth:`artwork_add`."""
        from .uploads import sanitize_filename

        self.registry.get_project(project_id)
        drive = self.drive(project_id)
        name = sanitize_filename(filename)
        dest = drive.artwork_dir / name
        if dest.exists():
            raise FileExistsError(
                f"{name!r} already in artwork/ — the original is immutable; "
                "delete it explicitly first if this was a mistake"
            )
        drive.artwork_dir.mkdir(parents=True, exist_ok=True)
        cap = self._files_max_bytes()
        chunk = self._files_chunk_bytes()
        size = 0
        try:
            with dest.open("wb") as out:
                while True:
                    data = fileobj.read(chunk)
                    if not data:
                        break
                    if isinstance(data, str):  # text-mode file-like -> bytes
                        data = data.encode("utf-8")
                    size += len(data)
                    if size > cap:
                        raise ValueError(f"artwork exceeds the max size ({cap} bytes)")
                    out.write(data)
        except Exception:
            dest.unlink(missing_ok=True)  # never leave a partial/corrupt original
            raise
        self._audit(by, "artwork_add", project_id, name=name, size=size)
        return {"name": name, "size": size}

    def artwork_delete(self, project_id: str, name: str, by: str) -> dict:
        from .uploads import sanitize_filename

        self.registry.get_project(project_id)
        p = self.drive(project_id).artwork_dir / sanitize_filename(name)
        if not p.is_file():
            raise KeyError(f"artwork file {name!r} not found")
        p.unlink()
        self._audit(by, "artwork_delete", project_id, name=name)
        return {"deleted": name}

    def _datalink_extra(self, project_id: str) -> dict:
        """Graft trees for the data-link disc (research/68 §3.4): the drive's
        artwork/ + helpers/ ride along as CD subdirs whenever they have content."""
        d = self.drive(project_id)
        return {
            name: p
            for name, p in (("artwork", d.artwork_dir), ("helpers", d.helpers_dir))
            if p.is_dir() and any(p.iterdir())
        }

    def datalink_list(self, project_id: str) -> dict:
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        return {
            "files": self.datalink.list(project_id),
            "status": self.datalink.status(project_id, self._datalink_extra(project_id)),
        }

    def datalink_add(self, project_id: str, filename: str, data: bytes, by: str) -> dict:
        self.registry.get_project(project_id)
        rec = self.datalink.add(project_id, filename, data, source="host")
        self._audit(by, "datalink_add", project_id, name=rec["name"], size=rec["size"])
        return rec

    def datalink_add_stream(self, project_id: str, fileobj, filename: str, by: str) -> dict:
        """Stream a file into the project's data-link folder (never fully buffered) under
        the ``files_max_mb`` cap. Raises ValueError if the cap is hit (deleting the
        partial). Streaming counterpart to :meth:`datalink_add`."""
        self.registry.get_project(project_id)
        rec = self.datalink.add_stream(
            project_id, filename, fileobj, source="host", max_bytes=self._files_max_bytes()
        )
        self._audit(by, "datalink_add", project_id, name=rec["name"], size=rec["size"])
        return rec

    def datalink_read(self, project_id: str, name: str) -> bytes:
        self.registry.get_project(project_id)
        return self.datalink.read(project_id, name)

    def datalink_delete(self, project_id: str, name: str, by: str) -> dict:
        self.registry.get_project(project_id)
        rec = self.datalink.delete(project_id, name)
        self._audit(by, "datalink_delete", project_id, name=rec["name"])
        return rec

    def datalink_build(self, project_id: str, force: bool = False, by: str = "?") -> dict:
        """(Re)build the project's data-link folder into an ISO (no-op if unchanged)."""
        self.registry.get_project(project_id)
        res = self.datalink.build(project_id, force=force, extra=self._datalink_extra(project_id))
        if res["rebuilt"]:
            self._audit(by, "datalink_build", project_id, files=res["files"])
        return res

    def datalink_attach(self, instance_id: str, force: bool = False, by: str = "?") -> dict:
        """Build the project's data-link ISO and insert it into the instance's CD-ROM.
        The guest sees the shared folder as a CD. Universal RO host->guest.

        On x86 the CD is hot-swapped live (`change-media`). On ppc/mac99 there is no
        managed CD device and no working IDE-CD hot-plug, so the attach rewrites the
        persistent domain to carry the ISO and HARD-REBOOTS the guest so OS 9 mounts
        the disc at boot — the agent then comes back in ~3-4 min. The response flags
        ``rebooted`` so callers know to wait for the guest to return."""
        inst = self.registry.get_instance(instance_id)
        res = self.datalink.build(
            inst.project_id, force=force, extra=self._datalink_extra(inst.project_id)
        )
        _, be = self._be(instance_id)
        rebooted = self._is_mac9(inst)
        be.insert_cd(str(self.datalink.iso_path(inst.project_id)))
        self._audit(
            by,
            "datalink_attach",
            instance_id,
            project=inst.project_id,
            files=res["files"],
            rebuilt=res["rebuilt"],
        )
        out = {"attached": True, "project": inst.project_id, **res}
        if rebooted:
            out["rebooted"] = True
            out["note"] = (
                "ppc/mac99: attached at boot — the guest was rebooted to "
                "mount the CD; the agent returns in ~3-4 min."
            )
        return out

    def datalink_detach(self, instance_id: str, by: str = "?") -> dict:
        """Eject the data-link CD from the instance."""
        inst, be = self._be(instance_id)
        be.eject_cd()
        self._audit(by, "datalink_detach", instance_id, project=inst.project_id)
        return {"detached": True}

    def datalink_pull(
        self, instance_id: str, guest_path: str, name: str | None = None, by: str = "?"
    ) -> dict:
        """guest->host: read a file from inside the guest (via the agentbox) and store
        it in the project's data-link folder so it shows up host-side. Chunked (loops
        the agent offset/eof) so files above the single-line/1MB ceiling pull reliably.
        name defaults to the guest basename."""
        inst = self.registry.get_instance(instance_id)
        data = self._pull_guest_bytes(instance_id, guest_path)
        dest = name or guest_path.replace("\\", "/").rstrip("/").split("/")[-1] or "pulled"
        rec = self.datalink.add(inst.project_id, dest, data, source="guest")
        self._audit(
            by,
            "datalink_pull",
            instance_id,
            project=inst.project_id,
            src=guest_path,
            name=rec["name"],
            size=rec["size"],
        )
        return {
            "pulled": guest_path,
            "stored_as": rec["name"],
            "bytes": rec["size"],
            "project": inst.project_id,
        }

    # --- unified file portal (research/69) -----------------------------------
    # ONE per-project/-instance file view over the three existing stores (uploads +
    # datalink + artwork), each tagged with a source badge, plus per-file download,
    # push-to-VM and pull-from-VM. A file is addressed by (source, key): uploads by
    # their id, datalink/artwork by name. Everything is ON-BOX — pushes/pulls ride the
    # local agent path, downloads stream off the local drive. No new storage; this is a
    # facade so the UI/agents see one list instead of three.
    _FILE_SOURCES = ("upload", "datalink", "artwork")

    def list_files(self, project_id: str) -> dict:
        """Unified per-project file list over uploads + datalink + artwork, each entry
        tagged with its ``source`` badge and (for datalink) its host/guest ``origin``."""
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        out: list[dict] = []
        for u in self.uploads.list(project_id):
            out.append(
                {
                    "source": "upload",
                    "key": u["id"],
                    "name": u["name"],
                    "size": u["size"],
                    "sha256": u.get("sha256"),
                    "modified_at": u.get("uploaded_at"),
                    "by": u.get("by"),
                }
            )
        for d in self.datalink.list(project_id):
            out.append(
                {
                    "source": "datalink",
                    "key": d["name"],
                    "name": d["name"],
                    "size": d["size"],
                    "sha256": d.get("sha256"),
                    "modified_at": d.get("modified_at"),
                    "origin": d.get("source"),
                }
            )
        for a in self.artwork_list(project_id):
            out.append(
                {
                    "source": "artwork",
                    "key": a["name"],
                    "name": a["name"],
                    "size": a["size"],
                    "sha256": None,
                    "modified_at": a.get("modified_at"),
                }
            )
        return {"files": out}

    def file_path(self, project_id: str, source: str, key: str):
        """The on-disk (path, download_name) for a project file, for streaming a
        download. Validates the file exists within its store. KeyError -> 404."""
        from .datalink import safe_name
        from .uploads import sanitize_filename

        self.registry.get_project(project_id)
        if source == "upload":
            rec = self.uploads.get(project_id, key)  # KeyError if missing
            return self.uploads.blob_path(project_id, key), rec["name"]
        if source == "datalink":
            p = self.datalink.files_dir(project_id) / safe_name(key)
            if not p.is_file():
                raise KeyError(f"data-link file {key!r} not found in project {project_id!r}")
            return p, p.name
        if source == "artwork":
            p = self.drive(project_id).artwork_dir / sanitize_filename(key)
            if not p.is_file():
                raise KeyError(f"artwork file {key!r} not found in project {project_id!r}")
            return p, p.name
        raise KeyError(f"unknown file source {source!r}")

    def file_bytes(self, project_id: str, source: str, key: str) -> bytes:
        """Read a project file's bytes (used to push it into a guest)."""
        path, _ = self.file_path(project_id, source, key)
        return Path(path).read_bytes()

    def add_upload_stream(self, project_id: str, fileobj, filename: str, by: str) -> dict:
        """Stream an upload to disk (never fully buffered) under the ``files_max_mb``
        cap, then index it in the uploads store. Raises ValueError if the cap is hit."""
        self.registry.get_project(project_id)
        rec = self.uploads.add_stream(
            project_id, filename, fileobj, by, max_bytes=self._files_max_bytes()
        )
        self._audit(
            by, "upload_add", project_id, upload=rec["id"], name=rec["name"], size=rec["size"]
        )
        return rec

    def push_file_to_guest(
        self, instance_id: str, source: str, key: str, dest_path: str, by: str
    ) -> dict:
        """Push any project file (upload/datalink/artwork) into the running guest at
        dest_path. Chunked over the on-box agent path. Admin-gated at the API."""
        inst = self.registry.get_instance(instance_id)
        data = self.file_bytes(inst.project_id, source, key)
        res = self._push_bytes_to_guest(instance_id, data, dest_path)
        self._audit(
            by,
            "file_push",
            instance_id,
            project=inst.project_id,
            source=source,
            key=key,
            dest=dest_path,
            size=len(data),
        )
        return {
            "pushed": {"source": source, "key": key},
            "dest": dest_path,
            "bytes": len(data),
            "result": res.get("result"),
        }

    # === conservation plugins: author + bind (the workbench deliverable) =======
    # "research VM brings the artwork up -> build the plugin -> bind it into the vm
    # controller". The plugin is authored in the SAME per-project dir code-server edits
    # (spawner.plugins_dir(pid) == the drive's work/plugin/, bind-mounted into the editor),
    # then BOUND: loaded into a per-project PluginRegistry the controller serves. The
    # global config.plugins_dir registry (api.reload_plugins) is untouched by this path.
    #
    # Each project's bound plugins live in their own registry so a per-project plugin is
    # served + state-readable WITHOUT leaking across projects. Registries are held by the
    # api layer (it owns the web/state surface); the controller owns the authoring/bind
    # mechanics + file I/O so both REST and MCP go through one place.

    def plugin_spec(self) -> dict:
        """The self-describing plugin contract: manifest schema + the registry
        `register_*` methods with signatures + the dir layout. An author (human or AI)
        writes exactly to this. Sourced from vmctl-core so it can't drift from the loader."""
        from vmctl_core.plugins import plugin_spec as _spec

        return _spec()

    def plugin_dir(self, project_id: str) -> Path:
        """The project's plugin workspace (== what code-server edits)."""
        self.registry.get_project(project_id)  # KeyError -> 404 if missing
        d = self.spawner.plugins_dir(project_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _safe_plugin_path(self, project_id: str, rel: str) -> Path:
        """Resolve `rel` inside the project's plugin workspace, rejecting escapes
        (absolute paths, .. traversal, symlink breakout)."""
        root = self.plugin_dir(project_id).resolve()
        if not rel or rel.strip() in (".", "/"):
            raise ValueError("path required")
        if rel.startswith("/") or rel.startswith("\\"):
            raise ValueError(f"absolute paths not allowed: {rel!r}")
        from pathlib import PurePosixPath

        if any(part == ".." for part in PurePosixPath(rel).parts):
            raise ValueError(f"path traversal not allowed: {rel!r}")
        candidate = (root / rel).resolve()
        # final guard: the resolved path (after any symlinks) must stay under root.
        if candidate != root and root not in candidate.parents:
            raise ValueError(f"path escapes the plugin workspace: {rel!r}")
        return candidate

    def plugin_scaffold(self, project_id: str, name: str, by: str = "?") -> dict:
        """Scaffold a new plugin skeleton (manifest.yaml + plugin.py + web/index.html)
        in the project's workspace. Returns the created dir + the files written."""
        from vmctl_core.plugins import new_plugin

        root = self.plugin_dir(project_id)
        created = new_plugin(name, root)
        self._audit(by, "plugin_scaffold", project_id, plugin=created.name)
        return {
            "plugin": created.name,
            "dir": str(created.relative_to(root)),
            "files": sorted(str(p.relative_to(root)) for p in created.rglob("*") if p.is_file()),
        }

    def list_plugin_files(self, project_id: str) -> list[dict]:
        """Every file in the project's plugin workspace (relative path + size)."""
        root = self.plugin_dir(project_id)
        return [
            {"path": str(p.relative_to(root)), "size": p.stat().st_size}
            for p in sorted(root.rglob("*"))
            if p.is_file()
        ]

    def read_plugin_file(self, project_id: str, rel: str) -> dict:
        """Read a file from the project's plugin workspace (utf-8 text)."""
        p = self._safe_plugin_path(project_id, rel)
        if not p.is_file():
            raise KeyError(f"plugin file not found: {rel}")
        return {"path": rel, "content": p.read_text(encoding="utf-8", errors="replace")}

    def write_plugin_file(self, project_id: str, rel: str, content: str, by: str = "?") -> dict:
        """Create/overwrite a file in the project's plugin workspace (utf-8). Makes
        parent dirs. This is how the AI authors manifest.yaml / plugin.py / web/*."""
        p = self._safe_plugin_path(project_id, rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        self._audit(by, "plugin_write", project_id, file=rel, size=len(content))
        return {"path": rel, "size": len(content)}

    # ======================================================================
    # === log viewer ========================================================
    # Surface a VM's HOST-side logs (the libvirt/qemu domain log + the project's
    # container logs) and its GUEST Windows event logs (System/Application/Security
    # via the in-guest agent). Append-only block — see the "log viewer" task.
    # ======================================================================

    # the libvirt/qemu per-domain log; one file per domain under the system
    # libvirt log dir. Domain names are rvmc-<project>-<id> (see start_instance).
    _QEMU_LOG_DIR = Path("/var/log/libvirt/qemu")

    def _qemu_log_path(self, inst) -> Path:
        return self._QEMU_LOG_DIR / f"{inst.domain_name}.log"

    def _tail_file(self, path: Path, lines: int) -> str:
        """Tail the last `lines` of a (possibly root-owned) text file. Reads via the
        configured docker_cmd's sudo prefix when a direct read is denied, so the
        qemu log (root-owned under /var/log/libvirt) is reachable from the service
        user the same way docker/virsh already are."""
        import shlex
        import subprocess

        try:
            with path.open("r", errors="replace") as f:
                data = f.read()
            return "\n".join(data.splitlines()[-lines:])
        except FileNotFoundError:
            return f"(no qemu log at {path})"
        except PermissionError:
            pass
        # fall back to a privileged tail using the same escalation docker_cmd uses
        # (e.g. "sudo -n"). docker_cmd is "<sudo...> docker"; drop the trailing "docker".
        prefix = shlex.split(self.config.docker_cmd)
        if prefix and prefix[-1] == "docker":
            prefix = prefix[:-1]
        try:
            r = subprocess.run(
                [*prefix, "tail", "-n", str(lines), str(path)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if r.returncode == 0:
                return r.stdout.rstrip("\n")
            return f"(cannot read {path}: {r.stderr.strip() or 'permission denied'})"
        except Exception as e:
            return f"(cannot read {path}: {e})"

    def _docker_logs(self, container: str, lines: int) -> str:
        """`docker logs --tail N <container>` via the configured docker_cmd. Returns a
        marker string (never raises) so one missing container doesn't sink the view."""
        import shlex
        import subprocess

        # --timestamps: most containers log without a clock of their own (the wbc proxy prints
        # bare "[PROXY] GET ..."), so docker's receive time is the only timestamp there is, and a
        # log viewer without one is unreadable. It also gives us a sort key — see below.
        cmd = [
            *shlex.split(self.config.docker_cmd),
            "logs",
            "--timestamps",
            "--tail",
            str(lines),
            container,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except Exception as e:
            return f"(docker logs {container} failed: {e})"
        if r.returncode != 0:
            err = (r.stderr or "").strip()
            if "No such container" in err or "no such container" in err:
                return f"(container {container} not running)"
            return f"(docker logs {container}: {err or 'error'})"
        # docker returns stdout and stderr as two SEPARATE streams. Concatenating them put every
        # stderr line after every stdout line, which silently reordered the log — an error and the
        # request that caused it ended up in different halves of the view. Merge and sort by the
        # timestamp prefix instead; lines without one keep their relative position at the end.
        merged = [ln for ln in ((r.stdout or "") + (r.stderr or "")).splitlines() if ln]
        merged.sort(key=lambda ln: ln.split(" ", 1)[0] if _TS_PREFIX.match(ln) else "\uffff")
        return "\n".join(merged) or f"(container {container}: no output)"

    def _project_containers(self, project_id: str) -> list[str]:
        """The per-project container names whose logs we surface (code-server +, if the
        wbc gateway is running, the proxy / redis sidecars, plus pywb when archiving).
        Mirrors the names the spawner + wbc compose files set as container_name."""
        names = [f"code-project_{project_id}"]
        try:
            if self.wbc.gateway_needed(project_id):
                names += [
                    f"wbc-project_{project_id}",
                    f"wbc-redis-project_{project_id}",
                ]
                if self.wbc.is_enabled(project_id):
                    names += [f"wbc-pywb-project_{project_id}"]
        except Exception:
            pass
        return names

    def instance_logs(self, instance_id: str, source: str = "qemu", lines: int = 200) -> dict:
        """Host-side logs for an instance.

        source="qemu"       -> tail of the libvirt/qemu domain log for this VM.
        source="containers" -> per-project container logs (code-server + wbc stack),
                               one section per container.
        Returns {source, domain, project, logs:[{name, text}]}.
        """
        inst = self.registry.get_instance(instance_id)
        lines = max(1, min(int(lines), 5000))
        out: dict = {"source": source, "domain": inst.domain_name, "project": inst.project_id}
        if source == "qemu":
            path = self._qemu_log_path(inst)
            out["logs"] = [{"name": str(path), "text": self._tail_file(path, lines)}]
        elif self._is_mac9(inst) and source in self._MAC9_LOG_SOURCES:
            # research/64: route mac9 guest sources to the vmctl-core module's
            # read_logs over the HTTP agent. Note "agentbox" is mac9's lifecycle log
            # here (NOT the Windows drwtsn32/app-log reader) — the _is_mac9 guard
            # picks the right reader, so this MUST precede the _EXTRA_LOG_SOURCES
            # branch (which also owns "agentbox" for Windows/Linux).
            self._require_log_source_cap(inst, source)
            out["logs"] = self._mac9_instance_logs(inst, source, lines)
        elif source == "containers":
            out["logs"] = [
                {"name": c, "text": self._docker_logs(c, lines)}
                for c in self._project_containers(inst.project_id)
            ]
        elif source in self._EXTRA_LOG_SOURCES:
            # additional conservation-debugging sources — see the appended
            # "log viewer: extra sources" block below. The guest-side ones
            # (agentbox, journald) are capability-gated per OS (research/32): a
            # Mac OS 9 / agentless guest has no in-guest agent to read them.
            self._require_log_source_cap(inst, source)
            out["logs"] = self._extra_instance_logs(inst, source, lines)
        else:
            raise ValueError(
                f"unknown log source {source!r} "
                f"(use 'qemu', 'containers', {', '.join(repr(s) for s in self._EXTRA_LOG_SOURCES)})"
            )
        return out

    # ========================================================================
    # === log viewer: extra sources (APPENDED BLOCK) =========================
    # More log sources for born-digital-art conservation debugging, all framed
    # by "why does this artwork VM behave this way?". Each is cheap (tail N),
    # clearly labelled, and never raises (one bad source returns a marker line,
    # not a 500 — the same robustness rule the qemu/container readers follow).
    #
    #   rvmc     -> the controller's OWN journal (journalctl --user -u rvmc),
    #               filtered to THIS instance/domain/project — the spawn / agent
    #               / wbc / audio actions + errors the controller itself took.
    #   plugins  -> this project's per-project plugin registry load errors +
    #               tracebacks (a dry re-load via the SAME loader bind uses, so a
    #               broken conservation plugin's stack trace is visible here).
    #   agentbox -> guest-side: the in-guest agent's own activity AND app/crash
    #               logs (Dr. Watson drwtsn32.log, plus the agent + common app
    #               log locations) tailed in one in-guest pass via the `python`
    #               tool — "what did the agent / the artwork actually do/crash on".
    #
    # NOTE: the wbc proxy's per-URL access log (hits/misses/archived-vs-live) is
    # already surfaced: the proxy writes it to stdout, so it's in the `containers`
    # source under wbc-project_<pid>. No separate source needed for it.
    #   journald -> guest-side (Linux): the in-guest journald/syslog tail via the
    #               agent — the Linux analogue of the Windows win:* event logs.
    _EXTRA_LOG_SOURCES = ("rvmc", "plugins", "agentbox", "journald")

    # which capability each guest-side source needs (host sources need none).
    _LOG_SOURCE_CAP: ClassVar[dict[str, Capability]] = {
        "agentbox": Capability.AGENT,
        "journald": Capability.READ_LOGS,
        # mac9 guest sources (research/64) all ride the in-guest agent.
        "breadcrumb": Capability.AGENT,
        "diagnostics": Capability.AGENT,
    }

    def _require_log_source_cap(self, inst, source: str) -> None:
        cap = self._LOG_SOURCE_CAP.get(source)
        if cap is not None and not self.has_cap(inst, cap):
            mod = self._guest_module(inst)
            raise CapabilityUnsupported(
                f"log source {source!r} is not supported on this guest OS "
                f"({mod.display_name}; base os {self._base_os(inst)!r})"
            )

    def _extra_instance_logs(self, inst, source: str, lines: int) -> list[dict]:
        if source == "rvmc":
            return self._rvmc_journal_logs(inst, lines)
        if source == "plugins":
            return self._plugin_load_logs(inst, lines)
        if source == "agentbox":
            return self._guest_agent_logs(inst, lines)
        if source == "journald":
            return self._guest_journald_logs(inst, lines)
        return [{"name": source, "text": f"(unhandled source {source!r})"}]

    def _mac9_instance_logs(self, inst, source: str, lines: int) -> list[dict]:
        """Surface a Mac OS 9 guest-side source (research/64) via the vmctl-core
        MacOS9Module.read_logs over the HTTP agent. ``source`` is the viewer source
        name == the module's ``kind`` (agentbox/breadcrumb/diagnostics). Returns the
        framework's ``[{name, text}]`` shape (LogRecords rendered one-per-line, with
        level + source prefixes so the existing viewer shows warnings/errors). Never
        raises a 500 — one bad source becomes a marker line, like the other readers."""
        mod = self._guest_module(inst)
        try:
            ctx = self._mac9_context(inst)
            records = mod.read_logs(ctx, kind=source, count=lines)
        except Exception as e:
            return [{"name": source, "text": f"(mac9 {source} unavailable: {e})"}]
        text = self._render_log_records(records)
        return [{"name": source, "text": text or f"(no {source} output)"}]

    @staticmethod
    def _render_log_records(records) -> str:
        """Render vmctl-core LogRecord[] to plain text for the log viewer's {name,text}.
        Keeps it human-readable: '[LEVEL] (source) ts message', omitting empty fields."""
        lines = []
        for r in records:
            parts = []
            level = getattr(r, "level", "") or ""
            if level:
                parts.append(f"[{level.upper()}]")
            src = getattr(r, "source", "") or ""
            if src:
                parts.append(f"({src})")
            ts = getattr(r, "ts", "") or ""
            if ts:
                parts.append(ts)
            parts.append(getattr(r, "message", "") or "")
            lines.append(" ".join(parts))
        return "\n".join(lines)

    def _guest_journald_logs(self, inst, lines: int) -> list[dict]:
        """Tail the guest's journald/syslog via the in-guest agent (Linux). The
        Linux analogue of the Windows event log; gated by READ_LOGS so it is never
        offered on Windows/Mac OS 9. Best-effort, never raises a 500."""
        cmd = f"journalctl -n {int(lines)} --no-pager 2>/dev/null || tail -n {int(lines)} /var/log/syslog 2>/dev/null"
        try:
            r = self.guest_call(inst.id, "run_shell", _timeout=30, command=cmd, timeout=25)
            text = (r.get("result", {}).get("stdout") or "").strip()
            return [{"name": "journald", "text": text or "(no guest journal output)"}]
        except Exception as e:
            return [{"name": "journald", "text": f"(guest journald unavailable: {e})"}]

    # --- rvmc controller journal (this instance/project) ------------------
    def _rvmc_journal_logs(self, inst, lines: int) -> list[dict]:
        """Tail the controller's own systemd-user journal (`journalctl --user -u
        rvmc`) and keep only the lines that mention THIS VM — by domain name,
        instance id, or project id. That isolates the controller's spawn / agent /
        wbc / audio actions + tracebacks for this one artwork from the global log.
        Falls back to the raw tail (clearly labelled) if nothing matches, so an
        unfiltered-but-present journal is never silently empty."""
        import subprocess

        needles = [n for n in (inst.domain_name, inst.id, inst.project_id) if n]
        # pull a generous window so the per-VM lines survive filtering, then trim.
        window = max(lines * 20, 2000)
        cmd = [
            "journalctl",
            "--user",
            "-u",
            "rvmc",
            "--no-pager",
            "-o",
            "short-iso",
            "-n",
            str(window),
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except FileNotFoundError:
            return [
                {
                    "name": "journalctl --user -u rvmc",
                    "text": "(journalctl not available on this host)",
                }
            ]
        except Exception as e:
            return [{"name": "journalctl --user -u rvmc", "text": f"(journal read failed: {e})"}]
        if r.returncode != 0:
            err = (r.stderr or "").strip()
            return [
                {"name": "journalctl --user -u rvmc", "text": f"(journalctl: {err or 'error'})"}
            ]
        all_lines = (r.stdout or "").splitlines()
        matched = [ln for ln in all_lines if any(n in ln for n in needles)]
        if matched:
            text = "\n".join(matched[-lines:])
            label = f"journalctl --user -u rvmc | grep {inst.domain_name} (+iid/pid)"
        else:
            # no per-VM lines in the window — show the raw recent tail instead of
            # an empty pane (the controller may not have touched this VM lately).
            text = "\n".join(all_lines[-lines:]) or "(rvmc journal empty)"
            label = (
                f"journalctl --user -u rvmc (no lines mention "
                f"{inst.domain_name}/{inst.id}/{inst.project_id} in last {window}; raw tail)"
            )
        return [{"name": label, "text": text}]

    # --- per-project plugin load errors / tracebacks ---------------------
    def _plugin_load_logs(self, inst, lines: int) -> list[dict]:
        """Dry-reload this project's plugins through the SAME loader `bind_project_plugins`
        uses, capturing the loader's ERROR-level output (it logs + swallows load failures),
        so a broken conservation plugin's traceback is visible in the log viewer. Read-only:
        we bind into a throwaway registry and never touch the api layer's live one."""
        import io
        import logging as _logging

        from vmctl_core.plugins import PluginRegistry, load_plugins

        pdir = self.spawner.plugins_dir(inst.project_id)
        buf = io.StringIO()
        handler = _logging.StreamHandler(buf)
        handler.setLevel(_logging.ERROR)
        runtime_log = _logging.getLogger("vmctl_core.plugins.runtime")
        runtime_log.addHandler(handler)
        loaded = []
        fatal = None
        try:
            loaded = load_plugins(pdir, PluginRegistry())
        except Exception as e:
            fatal = f"{type(e).__name__}: {e}"
        finally:
            runtime_log.removeHandler(handler)
        errors = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        if fatal:
            errors.append(fatal)
        head = [f"# plugin dir: {pdir}", f"# loaded OK: {len(loaded)}"]
        if loaded:
            head += [
                f"#   - {p.manifest.id} ({p.manifest.name} v{p.manifest.version})" for p in loaded
            ]
        head.append(f"# load errors: {len(errors)}")
        body = "\n".join(errors[-lines:]) if errors else "(no plugin load errors)"
        return [
            {
                "name": f"plugin registry — project {inst.project_id}",
                "text": "\n".join(head) + "\n\n" + body,
            }
        ]

    # --- guest-side: agent + app/crash logs (Dr. Watson etc.) ------------
    # One in-guest pass: a self-contained Python script (run via the agent's
    # `python` tool, stdlib-only so it works on the golden XP Py3.4 base) finds
    # and tails the high-value guest log files. We DON'T hardcode one path — we
    # scan a curated list of locations + a couple of shallow globs, because where
    # an artwork (or the agent) writes its log varies wildly across bases/apps.
    _GUEST_AGENT_LOG_PY = r"""
import json, os, glob
TAIL = __TAIL__
out = {"files": [], "error": None}

def env(*names):
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return None

windir = env("windir", "SystemRoot") or "C:\\WINDOWS"
sysdrive = env("SystemDrive") or "C:"
allusers = env("ALLUSERSPROFILE") or (sysdrive + "\\Documents and Settings\\All Users")
appdata = env("APPDATA")
localapp = env("LOCALAPPDATA")
temp = env("TEMP", "TMP")
userprofile = env("USERPROFILE")

# explicit, high-value files first (Dr. Watson + the agent's own log if any)
candidates = [
    os.path.join(allusers, "Application Data", "Microsoft", "Dr Watson", "drwtsn32.log"),
    os.path.join(allusers, "Microsoft", "Windows", "WER", "drwtsn32.log"),
    os.path.join(windir, "drwtsn32.log"),
    os.path.join(windir, "system32", "drwtsn32.log"),
    "C:\\rvmc-agent.log", "C:\\agentbox.log", "C:\\rvmc\\agent.log",
    os.path.join(temp or "", "rvmc-agent.log") if temp else None,
    os.path.join(temp or "", "agentbox.log") if temp else None,
]
# shallow globs for app + agent logs in the usual write-able spots
globs = []
for base in (temp, appdata, localapp, userprofile):
    if base:
        globs.append(os.path.join(base, "*.log"))
        globs.append(os.path.join(base, "*", "*.log"))
globs.append(os.path.join(windir, "*.log"))
globs.append("C:\\*.log")

# registry hive transaction logs share the .log suffix but are binary noise
NOISE = ("ntuser.dat", "usrclass.dat", "system.log", "software.log",
         "sam.log", "security.log", "default.log")
seen = set()
paths = []
for c in candidates:
    if c and c.lower() not in seen and os.path.isfile(c):
        seen.add(c.lower()); paths.append(c)
for g in globs:
    try:
        for c in glob.glob(g):
            lc = c.lower()
            if lc in seen or not os.path.isfile(c):
                continue
            if any(os.path.basename(lc).startswith(n) for n in NOISE):
                continue
            # skip giant/binary-ish noise: cap at 5MB
            try:
                if os.path.getsize(c) > 5 * 1024 * 1024:
                    continue
            except OSError:
                continue
            seen.add(lc); paths.append(c)
    except Exception:
        pass

# newest first, cap how many files we return so the pane stays cheap
def mtime(p):
    try:
        return os.path.getmtime(p)
    except OSError:
        return 0
paths.sort(key=mtime, reverse=True)
paths = paths[:12]

for p in paths:
    try:
        with open(p, "rb") as f:
            try:
                f.seek(-64 * 1024, os.SEEK_END)
            except OSError:
                f.seek(0)
            raw = f.read()
        txt = raw.decode("utf-8", "replace")
        lines = txt.splitlines()[-TAIL:]
        out["files"].append({"path": p, "mtime": mtime(p), "text": "\n".join(lines)})
    except Exception as e:
        out["files"].append({"path": p, "mtime": 0, "text": "(read failed: %s)" % e})

print(json.dumps(out))
"""

    def _guest_agent_logs(self, inst, lines: int) -> list[dict]:
        """Surface guest-side debug logs via the in-guest agent: the artwork app's
        crash/error logs (Dr. Watson drwtsn32.log + app .log files in Temp/AppData)
        and the agent's own log if it writes one. One in-guest python pass, stdlib
        only (works on the XP Py3.4 base). Returns one section per discovered file."""
        from .guest_bridge import GuestAgentError

        per_file = max(20, min(int(lines), 2000))
        code = self._GUEST_AGENT_LOG_PY.replace("__TAIL__", str(per_file))
        try:
            res = self.guest_call(inst.id, "python", _timeout=40, code=code, timeout=35).get(
                "result", {}
            )
        except (GuestAgentError, RuntimeError) as e:
            return [{"name": "guest agent/app logs", "text": f"(guest unreachable: {e})"}]
        stdout = (res.get("stdout") or "").strip()
        stderr = (res.get("stderr") or "").strip()
        import json as _j

        try:
            data = _j.loads(stdout.splitlines()[-1]) if stdout else {}
        except (ValueError, IndexError):
            return [
                {
                    "name": "guest agent/app logs",
                    "text": f"(could not parse guest output)\nstdout: {stdout}\nstderr: {stderr}",
                }
            ]
        files = data.get("files") or []
        if not files:
            return [
                {
                    "name": "guest agent/app logs",
                    "text": "(no Dr. Watson / agent / app *.log files found in the "
                    "scanned locations: Temp, AppData, %windir%, C:\\)",
                }
            ]
        import time as _t

        out = []
        for fobj in files:
            mt = fobj.get("mtime") or 0
            try:
                stamp = _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(mt)) if mt else "?"
            except Exception:
                stamp = "?"
            out.append(
                {
                    "name": f"{fobj.get('path', '?')}  (modified {stamp})",
                    "text": fobj.get("text") or "(empty)",
                }
            )
        return out

    # === end log viewer: extra sources =====================================
    # ========================================================================

    # --- guest Windows event logs (via the in-guest agentbox) -------------
    # XP has NO wevtutil.exe (Vista+), and the golden agentbox interpreter (Python
    # 3.4 on XP) ships only the stdlib — NO pywin32 (win32evtlog) / comtypes / wmi.
    # The one dependency-free path that works across the whole base range is raw
    # ctypes against advapi32's classic Event Logging API (OpenEventLogW /
    # GetNumberOfEventLogRecords / GetOldestEventLogRecord / ReadEventLogW), parsing
    # the EVENTLOGRECORD struct ourselves. We try win32evtlog first (modern bases
    # that DO have pywin32 get fully-formatted messages), then fall back to ctypes
    # (which recovers level/time/source/event_id + the record's embedded insertion
    # strings — a readable message without the source's message DLL).
    _GUEST_EVTLOG_PY = r"""
import json, sys
LOG = "__LOG__"; COUNT = __COUNT__
out = {"log": LOG, "events": [], "error": None, "via": None}
LEVELS = {1:"Error",2:"Warning",4:"Information",8:"AuditSuccess",16:"AuditFailure",0:"Information"}

def via_pywin32():
    import win32evtlog, win32evtlogutil
    h = win32evtlog.OpenEventLog(None, LOG)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    evs = []; got = 0
    while got < COUNT:
        recs = win32evtlog.ReadEventLog(h, flags, 0)
        if not recs:
            break
        for ev in recs:
            if got >= COUNT:
                break
            try:
                msg = (win32evtlogutil.SafeFormatMessage(ev, LOG) or "").strip()
            except Exception:
                msg = ""
            t = ev.TimeGenerated
            try:
                ts = t.Format() if hasattr(t, "Format") else str(t)
            except Exception:
                ts = str(t)
            evs.append({"record": int(getattr(ev, "RecordNumber", 0) or 0),
                        "level": LEVELS.get(int(ev.EventType), str(ev.EventType)),
                        "time": ts, "source": str(ev.SourceName),
                        "event_id": int(ev.EventID & 0xFFFF),
                        "message": msg or "(no message text)"})
            got += 1
    win32evtlog.CloseEventLog(h)
    return evs

def via_ctypes():
    import ctypes, time
    from ctypes import wintypes
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenEventLogW.restype = wintypes.HANDLE
    adv.OpenEventLogW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    # CRITICAL on x64 (Win10): the event-log HANDLE is a 64-bit pointer. Any advapi32
    # call that takes it MUST declare its argtypes — without them ctypes defaults the
    # argument to a C `int` (32-bit) and a >2^31 handle raises
    # "ArgumentError: argument 1: OverflowError: int too long to convert". XP/Win7 ran
    # a 32-bit interpreter so the handle fit and the bug never surfaced. Declare the
    # HANDLE-taking calls explicitly so the pointer is passed as c_void_p on every bitness.
    adv.GetNumberOfEventLogRecords.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    adv.GetNumberOfEventLogRecords.restype = wintypes.BOOL
    adv.CloseEventLog.argtypes = [wintypes.HANDLE]
    adv.CloseEventLog.restype = wintypes.BOOL
    h = adv.OpenEventLogW(None, ctypes.c_wchar_p(LOG))
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    EVENTLOG_SEQUENTIAL_READ = 0x0001
    EVENTLOG_BACKWARDS_READ = 0x0008
    nrec = wintypes.DWORD(0)
    adv.GetNumberOfEventLogRecords(h, ctypes.byref(nrec))
    if nrec.value == 0:
        adv.CloseEventLog(h); return []
    want = min(COUNT, nrec.value)
    buf = ctypes.create_string_buffer(0x10000)
    needed = wintypes.DWORD(0); read = wintypes.DWORD(0)
    # ReadEventLogW(handle, flags, offset, buffer, nbytes, *bytesread, *minbytes)
    adv.ReadEventLogW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD,
                                  ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    # BACKWARDS|SEQUENTIAL hands records back newest-first in one or more calls.
    flags = EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ
    evs = []
    while len(evs) < want:
        ok = adv.ReadEventLogW(h, flags, 0, buf, ctypes.sizeof(buf),
                               ctypes.byref(read), ctypes.byref(needed))
        if not ok or read.value == 0:
            break
        off = 0
        raw = buf.raw[:read.value]
        while off < read.value and len(evs) < want:
            # EVENTLOGRECORD: Length(0) Reserved(4) RecordNumber(8) TimeGenerated(12)
            # TimeWritten(16) EventID(20) EventType(24,WORD) NumStrings(26,WORD)
            # EventCategory(28) ... ReservedFlags(30) ClosingRecordNumber(32)
            # StringOffset(36) UserSidLength(40) UserSidOffset(44) DataLength(48)
            # DataOffset(52) then SourceName (WCHAR*) + Computer (WCHAR*) at byte 56.
            length = int.from_bytes(raw[off:off+4], "little")
            if length <= 0 or off + length > read.value:
                break
            rec = raw[off:off+length]
            recnum = int.from_bytes(rec[8:12], "little")
            tgen = int.from_bytes(rec[12:16], "little")
            eid = int.from_bytes(rec[20:24], "little") & 0xFFFF
            etype = int.from_bytes(rec[24:26], "little")
            nstr = int.from_bytes(rec[26:28], "little")
            stroff = int.from_bytes(rec[36:40], "little")
            # SourceName: WCHAR string starting at offset 56
            def wstr_at(b, start):
                end = start
                while end + 1 < len(b) and not (b[end] == 0 and b[end+1] == 0):
                    end += 2
                return b[start:end].decode("utf-16-le", "replace"), end + 2
            source, after_src = wstr_at(rec, 56)
            # insertion strings (the readable payload) live at StringOffset
            strings = []
            p = stroff
            for _ in range(nstr):
                if p >= length:
                    break
                s, p = wstr_at(rec, p)
                strings.append(s)
            msg = "  ".join(x for x in strings if x).strip()
            try:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(tgen))
            except Exception:
                ts = str(tgen)
            evs.append({"record": recnum,
                        "level": LEVELS.get(etype, str(etype)),
                        "time": ts, "source": source, "event_id": eid,
                        "message": msg or "(no insertion strings; needs source message DLL)"})
            off += length
    adv.CloseEventLog(h)
    return evs[:want]  # already newest-first (BACKWARDS read)

try:
    try:
        out["events"] = via_pywin32(); out["via"] = "win32evtlog"
    except ImportError:
        out["events"] = via_ctypes(); out["via"] = "ctypes/advapi32"
except Exception as e:
    out["error"] = "%s: %s" % (type(e).__name__, e)
sys.stdout.write(json.dumps(out))
"""

    _GUEST_EVTLOGS = ("System", "Application", "Security")

    def guest_event_log(self, instance_id: str, log: str = "System", count: int = 50) -> dict:
        """Read the most-recent `count` entries of a guest Windows event log (System /
        Application / Security) via the in-guest agent. Returns
        {log, events:[{record, level, time, source, event_id, message}], error?}.
        Uses win32evtlog in the agentbox interpreter (works XP..Win7+)."""
        self.require_cap(instance_id, Capability.READ_EVENT_LOG)
        log = (log or "System").strip()
        # normalise to a known log name (case-insensitively) but allow custom names too
        for known in self._GUEST_EVTLOGS:
            if log.lower() == known.lower():
                log = known
                break
        else:
            # A custom name is interpolated raw into the guest Python source
            # (LOG = "__LOG__"), so restrict it to characters that can't break out of
            # that string literal. Real Windows event-log/channel names only use these.
            import re

            if not re.fullmatch(r"[A-Za-z0-9 /_.\-]+", log):
                raise ValueError(f"invalid event-log name {log!r}")
        count = max(1, min(int(count), 500))
        code = self._GUEST_EVTLOG_PY.replace("__LOG__", log).replace("__COUNT__", str(count))
        r = self.guest_call(instance_id, "python", _timeout=60, code=code, timeout=55).get(
            "result", {}
        )
        import json as _j

        stdout = (r.get("stdout") or "").strip()
        if not stdout:
            return {
                "log": log,
                "events": [],
                "error": (r.get("stderr") or "no output from guest").strip(),
            }
        try:
            return _j.loads(stdout.splitlines()[-1])
        except (ValueError, IndexError):
            return {"log": log, "events": [], "error": f"unparseable guest output: {stdout[:500]}"}

    # === friendly VM hardware form (researcher-facing common knobs) ============
    # Append-only block. Reads/writes only the handful of XML elements the
    # conservation workflow cares about (memory, vCPUs, display, NIC, sound,
    # boot, USB tablet, machine type) + autostart (virsh, lives outside the XML).
    # Reuses get_xml()/set_xml() so the last-known-good backup + audit still
    # apply; raw-XML edit stays the admin "Advanced" escape hatch.
    #
    # Allowed enums (kept here so the API/UI and validation agree on one source):
    _HW_DISPLAY_MODELS = ("qxl", "vga", "cirrus", "virtio")
    _HW_NET_MODELS = ("rtl8139", "e1000", "pcnet", "ne2k_pci", "virtio", "none")
    _HW_SOUND_MODELS = ("none", "ac97", "ich6", "sb16", "es1370", "pcspk")
    _HW_BOOT_DEVS = ("hd", "cdrom")
    _HW_MACHINES = ("pc-i440fx", "q35")
    # `autostart` is the only knob that applies immediately (it's a virsh flag, not
    # part of the domain XML). Everything else is written to the persistent config
    # via `virsh define`, which never touches a *running* domain — those changes all
    # take effect on the next shutdown/boot. So when the VM is running, every
    # XML-backed change below is reported as deferred.
    _HW_XML_KEYS = (
        "memory_mb",
        "vcpus",
        "display_model",
        "video_ram_kib",
        "net_model",
        "sound_model",
        "boot",
        "usb_tablet",
        "machine",
    )

    def _hw_persistent_xml(self, be) -> str:
        """The persistent (inactive) domain XML — what's actually *defined*, which
        includes pending changes that haven't taken effect yet because the VM is
        running. Falls back to the live XML for transient domains."""
        import subprocess

        try:
            p = subprocess.run(
                ["virsh", "-c", self.config.libvirt_uri, "dumpxml", "--inactive", be.name],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return be.dumpxml()
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout
        return be.dumpxml()

    @staticmethod
    def _hw_machine_family(machine: str) -> str:
        """Map a concrete machine string (pc-i440fx-10.0, q35, pc-q35-8.2…) to the
        coarse family the form exposes."""
        m = (machine or "").lower()
        if "q35" in m:
            return "q35"
        return "pc-i440fx"

    def get_hardware(self, instance_id: str) -> dict:
        """Parse the current domain XML into the friendly form's fields.

        Returns {memory_mb, vcpus, display_model, video_ram_kib, net_model,
        sound_model, boot, usb_tablet, autostart, machine}. Unknown/absent
        devices come back as "none"/sensible defaults so the form always renders.
        """
        import xml.etree.ElementTree as _ET

        _, be = self._be(instance_id)
        # read the persistent config so the form reflects pending changes that
        # only apply on next boot (a running domain's live XML hides them)
        root = _ET.fromstring(self._hw_persistent_xml(be))

        # memory (libvirt stores KiB; the unit attr is effectively always KiB on
        # dumpxml but honour it defensively)
        mem_el = root.find("memory")
        mem_kib = int((mem_el.text or "0").strip() or 0) if mem_el is not None else 0
        # only KiB/MiB seen in practice; treat MiB if ever emitted
        if (
            mem_el is not None
            and mem_el.get("unit", "KiB") != "KiB"
            and mem_el.get("unit") in ("MiB", "M")
        ):
            mem_kib *= 1024
        vcpu_el = root.find("vcpu")
        vcpus = int((vcpu_el.text or "1").strip() or 1) if vcpu_el is not None else 1

        # display
        video = root.find("./devices/video/model")
        display_model = video.get("type") if video is not None else "none"
        video_ram_kib = int(video.get("vram") or 0) if video is not None else 0

        # NIC (first interface)
        nic = root.find("./devices/interface/model")
        net_model = nic.get("type") if nic is not None else "none"

        # sound
        snd = root.find("./devices/sound")
        sound_model = snd.get("model") if snd is not None else "none"

        # boot device (os/boot dev, first entry)
        boot_el = root.find("./os/boot")
        boot = boot_el.get("dev") if boot_el is not None else "hd"

        # USB tablet (absolute pointer)
        usb_tablet = any(inp.get("type") == "tablet" for inp in root.findall("./devices/input"))

        # machine type
        os_type = root.find("./os/type")
        machine = self._hw_machine_family(os_type.get("machine", "") if os_type is not None else "")

        autostart = bool(be.get_settings().get("autostart"))

        return {
            "memory_mb": mem_kib // 1024,
            "vcpus": vcpus,
            "display_model": display_model,
            "video_ram_kib": video_ram_kib,
            "net_model": net_model,
            "sound_model": sound_model,
            "boot": boot,
            "usb_tablet": usb_tablet,
            "autostart": autostart,
            "machine": machine,
        }

    def set_hardware(self, instance_id: str, changes: dict, by: str = "?") -> dict:
        """Apply ONLY the friendly knobs to the domain XML and redefine it.

        `changes` is a dict with any subset of the get_hardware() keys; None/absent
        values are left untouched. Returns
        {applied:[...], deferred:[...], shutdown_required:bool, running:bool, note}.
        Device-topology changes (NIC/sound/machine/display) are written to the
        persistent config but only take effect on the next boot — we report that
        rather than failing.
        """
        import xml.etree.ElementTree as _ET

        _inst, be = self._be(instance_id)
        running = be.is_running()

        # normalise: drop keys explicitly set to None
        changes = {k: v for k, v in (changes or {}).items() if v is not None}

        # autostart lives outside the XML — apply via the existing settings path.
        autostart = changes.pop("autostart", None)

        applied: list[str] = []
        deferred: list[str] = []

        if changes:
            self._validate_hw(changes)
            # edit the persistent config (so we preserve, not clobber, any pending
            # changes) and redefine it
            root = _ET.fromstring(self._hw_persistent_xml(be))
            self._apply_hw_to_xml(root, changes)
            new_xml = _ET.tostring(root, encoding="unicode")
            # set_xml backs up last-known-good + audits + validates + redefines
            self.set_xml(instance_id, new_xml, by=by)
            # `virsh define` never touches a running domain — all XML knobs defer
            # to next boot while it runs; applied immediately when it's off.
            for k in changes:
                (deferred if running else applied).append(k)

        if autostart is not None:
            be.set_settings(autostart=bool(autostart))
            applied.append("autostart")

        self._audit(
            by,
            "set_hardware",
            instance_id,
            changes={**changes, **({"autostart": autostart} if autostart is not None else {})},
        )

        shutdown_required = bool(deferred)
        if shutdown_required:
            note = (
                "Saved. Some changes (" + ", ".join(deferred) + ") apply on the next shutdown/boot."
            )
        else:
            note = "Saved."
        return {
            "applied": applied,
            "deferred": deferred,
            "shutdown_required": shutdown_required,
            "running": running,
            "note": note,
            "hardware": self.get_hardware(instance_id),
        }

    def _validate_hw(self, changes: dict) -> None:
        def _check(key, allowed):
            if key in changes and changes[key] not in allowed:
                raise ValueError(f"{key}={changes[key]!r} not one of {allowed}")

        _check("display_model", self._HW_DISPLAY_MODELS)
        _check("net_model", self._HW_NET_MODELS)
        _check("sound_model", self._HW_SOUND_MODELS)
        _check("boot", self._HW_BOOT_DEVS)
        _check("machine", self._HW_MACHINES)
        if "memory_mb" in changes and int(changes["memory_mb"]) < 64:
            raise ValueError("memory_mb must be >= 64")
        if "vcpus" in changes and not (1 <= int(changes["vcpus"]) <= 64):
            raise ValueError("vcpus must be 1..64")
        if "video_ram_kib" in changes and int(changes["video_ram_kib"]) < 1024:
            raise ValueError("video_ram_kib must be >= 1024")

    def _apply_hw_to_xml(self, root, changes: dict) -> None:
        """Mutate the parsed domain tree in place for the given friendly knobs."""
        import xml.etree.ElementTree as _ET

        devices = root.find("devices")
        if devices is None:
            devices = _ET.SubElement(root, "devices")

        # --- memory (KiB) -> memory + currentMemory ---
        if "memory_mb" in changes:
            kib = str(int(changes["memory_mb"]) * 1024)
            for tag in ("memory", "currentMemory"):
                el = root.find(tag)
                if el is None:
                    el = _ET.SubElement(root, tag)
                el.set("unit", "KiB")
                el.text = kib

        # --- vCPUs ---
        if "vcpus" in changes:
            el = root.find("vcpu")
            if el is None:
                el = _ET.SubElement(root, "vcpu")
            el.text = str(int(changes["vcpus"]))

        # --- machine family (preserve the versioned suffix style minimally) ---
        if "machine" in changes:
            os_type = root.find("./os/type")
            if os_type is not None:
                fam = changes["machine"]
                # use the bare family alias; libvirt resolves to the newest version
                os_type.set("machine", "q35" if fam == "q35" else "pc")

        # --- boot device ---
        if "boot" in changes:
            os_el = root.find("os")
            if os_el is not None:
                boots = os_el.findall("boot")
                if boots:
                    boots[0].set("dev", changes["boot"])
                    for extra in boots[1:]:
                        os_el.remove(extra)
                else:
                    _ET.SubElement(os_el, "boot", {"dev": changes["boot"]})

        # --- display adapter + video RAM ---
        if "display_model" in changes or "video_ram_kib" in changes:
            video = devices.find("video")
            if video is None:
                video = _ET.SubElement(devices, "video")
            model = video.find("model")
            if model is None:
                model = _ET.SubElement(video, "model")
            if "display_model" in changes:
                model.set("type", changes["display_model"])
            if "video_ram_kib" in changes:
                vr = str(int(changes["video_ram_kib"]))
                # qxl needs ram + vram + vgamem; the others just use vram. Set them
                # together so the adapter has enough on either side of a switch.
                model.set("vram", vr)
                if model.get("type") == "qxl":
                    model.set("ram", vr)
                    model.set("vgamem", vr)

        # --- NIC model (first interface) ---
        if "net_model" in changes:
            want = changes["net_model"]
            iface = devices.find("interface")
            if want == "none":
                if iface is not None:
                    devices.remove(iface)
            else:
                if iface is None:
                    iface = _ET.SubElement(devices, "interface", {"type": "network"})
                    _ET.SubElement(iface, "source", {"network": self.config.network})
                m = iface.find("model")
                if m is None:
                    m = _ET.SubElement(iface, "model")
                m.set("type", want)

        # --- sound card ---
        if "sound_model" in changes:
            want = changes["sound_model"]
            snd = devices.find("sound")
            if want == "none":
                if snd is not None:
                    devices.remove(snd)
            else:
                if snd is None:
                    snd = _ET.SubElement(devices, "sound")
                snd.set("model", want)
                # an explicit audio backend keeps qemu from defaulting to 'none'
                if root.find("./devices/audio") is None:
                    _ET.SubElement(devices, "audio", {"id": "1", "type": "spice"})

        # --- USB tablet (absolute pointer) ---
        if "usb_tablet" in changes:
            tablet = next(
                (i for i in devices.findall("input") if i.get("type") == "tablet"),
                None,
            )
            if changes["usb_tablet"]:
                if tablet is None:
                    _ET.SubElement(devices, "input", {"type": "tablet", "bus": "usb"})
            else:
                if tablet is not None:
                    devices.remove(tablet)

    def export_domain_xml(self, instance_id: str) -> tuple[str, str]:
        """Raw domain XML for download. Returns (xml, suggested_filename)."""
        inst, be = self._be(instance_id)
        return be.dumpxml(), f"{inst.domain_name}.xml"

    # ======================================================================
    # === MEDIA CAPTURE + STREAMING (append-only block) ====================
    # Screenshots-to-project, screen recording (ported exhibition VideoRecorder)
    # and VM-audio streaming. State lives in the artwork drive (research/68):
    # work/captures/{screenshots,recordings}/ (pcaps sit beside them in pcap/).
    # See rvmc/media_capture.py.
    # ======================================================================
    def _media(self):
        """Lazily build the media stores + per-instance recorder/streamer maps
        (kept off __init__ so this stays an append-only block)."""
        m = getattr(self, "_media_state", None)
        if m is None:
            with self._media_lock:
                m = getattr(self, "_media_state", None)
                if m is None:
                    from .media_capture import RecordingStore, ScreenshotStore

                    m = {
                        "shots": ScreenshotStore(
                            lambda pid: self.drive(pid).captures_dir / "screenshots"
                        ),
                        "recstore": RecordingStore(
                            lambda pid: self.drive(pid).captures_dir / "recordings"
                        ),
                        "recorders": {},  # iid -> VideoRecorder
                        "streamers": {},  # iid -> AudioStreamer
                    }
                    self._media_state = m
        return m

    # --- screenshots ------------------------------------------------------
    def screenshot_save(self, instance_id: str, by: str = "?") -> dict:
        """Take a host screenshot and SAVE it to the project's capture dir."""
        inst, be = self._be(instance_id)
        png = be.screenshot()
        rec = self._media()["shots"].save(inst.project_id, png)
        self._audit(by, "screenshot_save", instance_id, project=inst.project_id, file=rec["name"])
        return rec

    def screenshot_list(self, instance_id: str) -> list[dict]:
        inst = self.registry.get_instance(instance_id)
        return self._media()["shots"].list(inst.project_id)

    def screenshot_path(self, instance_id: str, name: str):
        inst = self.registry.get_instance(instance_id)
        return self._media()["shots"].path(inst.project_id, name)

    def screenshot_delete(self, instance_id: str, name: str, by: str = "?") -> bool:
        inst = self.registry.get_instance(instance_id)
        ok = self._media()["shots"].delete(inst.project_id, name)
        if ok:
            self._audit(by, "screenshot_delete", instance_id, project=inst.project_id, file=name)
        return ok

    def screenshot_periodic_status(self, instance_id: str) -> dict:
        return self._media()["shots"].periodic_status(instance_id)

    def screenshot_periodic_start(
        self, instance_id: str, interval: float = 30.0, by: str = "?"
    ) -> dict:
        inst, be = self._be(instance_id)
        shots = self._media()["shots"]
        st = shots.start_periodic(instance_id, inst.project_id, lambda: be.screenshot(), interval)
        self._audit(
            by, "screenshot_periodic_start", instance_id, project=inst.project_id, interval=interval
        )
        return st

    def screenshot_periodic_stop(self, instance_id: str, by: str = "?") -> dict:
        st = self._media()["shots"].stop_periodic(instance_id)
        inst = self.registry.get_instance(instance_id)
        self._audit(by, "screenshot_periodic_stop", instance_id, project=inst.project_id)
        return st

    # --- screen recording -------------------------------------------------
    def _recorder(self, instance_id: str, fps: int = 10, fmt: str = "webm"):
        from .media_capture import VideoRecorder

        m = self._media()
        inst, be = self._be(instance_id)
        rec = m["recorders"].get(instance_id)
        if rec is None or not rec.is_recording():
            rec = VideoRecorder(
                shot=lambda screen: be.screenshot(screen),
                capture_dir=m["recstore"].pdir(inst.project_id),
                fps=fps,
                fmt=fmt,
            )
            m["recorders"][instance_id] = rec
        return inst, rec

    def record_status(self, instance_id: str) -> dict:
        rec = self._media()["recorders"].get(instance_id)
        return rec.get_status() if rec else {"recording": False, "file": None}

    def record_start(
        self, instance_id: str, fps: int = 10, fmt: str = "webm", by: str = "?"
    ) -> dict:
        inst, rec = self._recorder(instance_id, fps=fps, fmt=fmt)
        st = rec.start()
        self._audit(by, "record_start", instance_id, project=inst.project_id, file=st.get("file"))
        return st

    def record_stop(self, instance_id: str, by: str = "?") -> dict:
        rec = self._media()["recorders"].get(instance_id)
        if rec is None:
            return {"recording": False, "file": None}
        st = rec.stop()
        inst = self.registry.get_instance(instance_id)
        self._audit(by, "record_stop", instance_id, project=inst.project_id, file=st.get("file"))
        return st

    def recording_list(self, instance_id: str) -> list[dict]:
        inst = self.registry.get_instance(instance_id)
        return self._media()["recstore"].list(inst.project_id)

    def recording_path(self, instance_id: str, name: str):
        inst = self.registry.get_instance(instance_id)
        return self._media()["recstore"].path(inst.project_id, name)

    def recording_delete(self, instance_id: str, name: str, by: str = "?") -> bool:
        inst = self.registry.get_instance(instance_id)
        ok = self._media()["recstore"].delete(inst.project_id, name)
        if ok:
            self._audit(by, "recording_delete", instance_id, project=inst.project_id, file=name)
        return ok

    # --- audio streaming --------------------------------------------------
    # --- host audio daemon (headless PipeWire + per-VM null sinks) ----------
    # Provisioning lives in deploy/audio-daemon-setup.sh; these helpers drive the
    # running daemon via pactl. On this box QEMU (qemu:///system, qemu.conf
    # user="scharc") and rvmc share uid 1000 -> /run/user/1000 -> one PipeWire
    # socket, so no cross-user wiring is needed.
    def _sink_name(self, instance_id: str) -> str:
        return f"rvmc-{instance_id}"

    def _pactl_env(self):
        import os as _os

        env = dict(_os.environ)
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{_os.getuid()}")
        return env

    def audio_daemon_ok(self) -> bool:
        """True iff a PipeWire/Pulse server is up and answering pactl."""
        import shutil as _sh
        import subprocess as _sp

        if not _sh.which("pactl"):
            return False
        try:
            return (
                _sp.run(
                    ["pactl", "info"], capture_output=True, timeout=4, env=self._pactl_env()
                ).returncode
                == 0
            )
        except Exception:
            return False

    def _pactl_sink_exists(self, name: str) -> bool:
        import subprocess as _sp

        try:
            r = _sp.run(
                ["pactl", "list", "short", "sinks"],
                capture_output=True,
                text=True,
                timeout=4,
                env=self._pactl_env(),
            )
        except Exception:
            return False
        return r.returncode == 0 and any(
            line.split("\t")[1:2] == [name] for line in r.stdout.splitlines() if "\t" in line
        )

    def audio_ensure_sink(self, instance_id: str) -> dict:
        """Idempotently create the per-VM null sink rvmc-<iid> (and thus its
        .monitor source) on the running daemon. No-op if the daemon is down."""
        import subprocess as _sp

        name = self._sink_name(instance_id)
        if not self.audio_daemon_ok():
            return {"ok": False, "sink": name, "reason": "audio daemon not running"}
        if self._pactl_sink_exists(name):
            return {"ok": True, "sink": name, "created": False}
        try:
            _sp.run(
                [
                    "pactl",
                    "load-module",
                    "module-null-sink",
                    f"sink_name={name}",
                    f"sink_properties=device.description=rvmc-{instance_id}",
                ],
                capture_output=True,
                text=True,
                timeout=6,
                check=True,
                env=self._pactl_env(),
            )
        except Exception as e:
            return {"ok": False, "sink": name, "reason": str(e)}
        return {"ok": True, "sink": name, "created": True}

    def audio_remove_sink(self, instance_id: str) -> dict:
        """Unload the per-VM null sink (frees the daemon module). Best-effort."""
        import subprocess as _sp

        name = self._sink_name(instance_id)
        if not self.audio_daemon_ok():
            return {"ok": True, "sink": name, "removed": False}
        try:
            r = _sp.run(
                ["pactl", "list", "short", "modules"],
                capture_output=True,
                text=True,
                timeout=4,
                env=self._pactl_env(),
            )
            for line in r.stdout.splitlines():
                if "module-null-sink" in line and f"sink_name={name}" in line:
                    mod_id = line.split("\t", 1)[0]
                    _sp.run(
                        ["pactl", "unload-module", mod_id],
                        capture_output=True,
                        timeout=6,
                        env=self._pactl_env(),
                    )
        except Exception as e:
            return {"ok": False, "sink": name, "reason": str(e)}
        return {"ok": True, "sink": name, "removed": True}

    def audio_source(self, instance_id: str):
        """Resolve the host-readable audio source for a VM, or None if no source
        exists right now. Returns (source, ffmpeg_fmt).

        Convention (see set_audio_capture / docs): a capture-enabled VM's QEMU
        pipewire audiodev plays into the per-VM null sink rvmc-<iid>; we capture
        that sink's monitor rvmc-<iid>.monitor. A future zero-daemon backend may
        instead write raw PCM to <state_dir>/audio/<iid>.pcm. We probe the FIFO
        first, then the live monitor (only if the daemon AND the sink exist), so
        audio_status.available is honest: no daemon/sink -> None -> WS 4404."""
        sd = Path(self.config.state_dir)
        fifo = sd / "audio" / f"{instance_id}.pcm"
        if fifo.exists():
            return (str(fifo), "s16le")
        name = self._sink_name(instance_id)
        if self.audio_daemon_ok() and self._pactl_sink_exists(name):
            return (f"{name}.monitor", "pulse")
        return None

    def audio_streamer(self, instance_id: str):
        """Get/create the AudioStreamer for a VM (None if no source available)."""
        from .media_capture import AudioStreamer

        self.registry.get_instance(instance_id)  # validate
        src = self.audio_source(instance_id)
        if src is None:
            return None
        m = self._media()
        s = m["streamers"].get(instance_id)
        if s is None or s.source != src[0]:
            s = AudioStreamer(instance_id, src[0], src[1])
            m["streamers"][instance_id] = s
        return s

    def audio_status(self, instance_id: str) -> dict:
        src = self.audio_source(instance_id)
        s = self._media()["streamers"].get(instance_id)
        daemon = self.audio_daemon_ok()
        sink = self._sink_name(instance_id)
        return {
            "available": src is not None,
            "source": src[0] if src else None,
            "format": src[1] if src else None,
            "streaming": bool(s and s.is_running()),
            "daemon": daemon,  # host audio server up?
            "sink": sink,  # per-VM null sink name
            "sink_present": daemon and self._pactl_sink_exists(sink),
            "hint": (
                None
                if src is not None
                else (
                    "configure audio (POST .../audio/capture) + boot the VM"
                    if daemon
                    else "host audio daemon not running — run deploy/audio-daemon-setup.sh"
                )
            ),
        }

    def set_audio_capture(
        self, instance_id: str, enable: bool = True, sound_model: str = "ich6", by: str = "?"
    ) -> dict:
        """Make a VM's sound host-capturable so it can be streamed to the browser.

        Two coordinated halves:
          1. Host: ensure the per-VM null sink rvmc-<iid> exists on the running
             PipeWire daemon (its .monitor is what the streamer captures).
          2. Domain: rewrite <audio> to libvirt's native PipeWire backend whose
             output PLAYS INTO that null sink (QEMU `out.name=<sink>`), and ensure
             a <sound> card exists (coordinates with the Hardware form's
             sound_model). Applies on next boot (define never touches a running
             domain), so the caller must reboot the VM for guest audio to route.

        Requires the host audio daemon (deploy/audio-daemon-setup.sh). With it
        down, the sink can't be created and audio_status.available stays False
        (the websocket then closes 4404). enable=False reverts <audio> to 'none'
        and unloads the null sink."""
        import os as _os
        import xml.etree.ElementTree as _ET

        inst, be = self._be(instance_id)
        root = _ET.fromstring(self._hw_persistent_xml(be))
        devices = root.find("devices")
        if devices is None:
            devices = _ET.SubElement(root, "devices")

        # sound card (reuse the same model set the Hardware form validates)
        if enable and sound_model not in self._HW_SOUND_MODELS:
            raise ValueError(f"sound_model={sound_model!r} not one of {self._HW_SOUND_MODELS}")
        snd = devices.find("sound")
        if enable:
            if snd is None:
                snd = _ET.SubElement(devices, "sound")
            snd.set("model", sound_model)
        # rewrite <audio>
        for a in devices.findall("audio"):
            devices.remove(a)
        sink = self._sink_name(instance_id)
        sink_result = None
        if enable:
            sink_result = self.audio_ensure_sink(instance_id)
            runtime_dir = _os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{_os.getuid()}")
            au = _ET.SubElement(
                devices, "audio", {"id": "1", "type": "pipewire", "runtimeDir": runtime_dir}
            )
            # name == target sink (QEMU out.name); streamName is the cosmetic
            # stream label that shows up in the graph.
            _ET.SubElement(au, "output", {"name": sink, "streamName": f"rvmc-{instance_id}"})
        else:
            _ET.SubElement(devices, "audio", {"id": "1", "type": "none"})
            self.audio_remove_sink(instance_id)

        self.set_xml(instance_id, _ET.tostring(root, encoding="unicode"), by=by)
        self._audit(
            by,
            "set_audio_capture",
            instance_id,
            project=inst.project_id,
            enable=enable,
            sound_model=sound_model if enable else None,
        )
        out = {
            "ok": True,
            "enable": enable,
            "note": "applies on next boot/restart",
            "audio_status": self.audio_status(instance_id),
        }
        if sink_result is not None:
            out["sink"] = sink_result
        return out


# ===========================================================================
# APPEND-ONLY: guest Firefox hardening for archived content through the wbc proxy
# ---------------------------------------------------------------------------
# Problem: even with the MITM root CA trusted (the HTTPS work above), Firefox
# still refuses archived https because of HSTS — the cached
# SiteSecurityServiceState.txt PLUS the compiled-in preload list force https on
# many domains AND forbid cert overrides/downgrades. Conservation owns the VM and
# serves period content, so HSTS must be OFF in the guest browser. While we're in
# the profile we also (a) point Firefox's OWN proxy (type=1) at the wbc address —
# more robust than relying on FF reading WinINET via type=5 — and (b) relax
# over-strict TLS / mixed-content so old period pages render.
#
# All of this rides the SAME AutoConfig (mozilla.cfg lockPref) + per-profile
# user.js mechanism the CA-install path already uses (Firefox 52 ESR predates
# policies.json). Folded into wbc_apply_guest_proxy + the CA-install path so it
# happens automatically when a VM gets the wbc proxy. The flags live in
# rvmc/config.py (wbc_guest_firefox_proxy / _disable_hsts / _relax_tls).
# ===========================================================================

# Windows guest: rewrite the FF AutoConfig (mozilla.cfg) so it carries BOTH the
# enterprise-roots line (CA trust, idempotent) AND our HSTS/proxy/TLS prefs; then
# append the same prefs to every profile's user.js and wipe the cached HSTS store.
# Placeholders __PROXY_HOST__/__PROXY_PORT__/__NO_PROXY__/__FLAGS_JSON__ are filled
# by the controller. Self-contained (XP guest Python 3.4). Prints JSON.
_WIN_FF_HARDEN_PY = r"""
import os, glob, json
FLAGS = __FLAGS_PY__
HOST = "__PROXY_HOST__"
PORT = int("__PROXY_PORT__")
NOPROXY = "__NO_PROXY__"
out = {"autoconfig": [], "user_js": [], "hsts_cleared": [], "errors": []}

# The pref lines we want everywhere. enterprise_roots stays so this block is also
# a valid CA-trust apply (idempotent w/ the CA path). Build lockPref() for the
# AutoConfig and user_pref() for user.js from one source of truth.
def _prefs():
    p = [("security.enterprise_roots.enabled", True)]
    if FLAGS.get("proxy"):
        p += [
            ("network.proxy.type", 1),
            ("network.proxy.http", HOST),
            ("network.proxy.http_port", PORT),
            ("network.proxy.ssl", HOST),
            ("network.proxy.ssl_port", PORT),
            ("network.proxy.share_proxy_settings", True),
            ("network.proxy.no_proxies_on", NOPROXY),
            ("network.proxy.allow_hijacking_localhost", True),
        ]
    if FLAGS.get("hsts"):
        p += [
            ("network.stricttransportsecurity.preloadlist", False),
            ("security.cert_pinning.enforcement_level", 0),
        ]
    if FLAGS.get("tls"):
        p += [
            ("security.mixed_content.block_active_content", False),
            ("security.mixed_content.block_display_content", False),
            ("security.tls.version.min", 1),   # allow TLS 1.0 for period servers
            ("security.tls.insecure_fallback_hosts", ""),
            ("security.ssl.enable_ocsp_stapling", False),
            ("security.OCSP.enabled", 0),
        ]
    return p

def _fmt(fn, k, v):
    if isinstance(v, bool):
        val = "true" if v else "false"
    elif isinstance(v, int):
        val = str(v)
    else:
        val = '"%s"' % v
    return '%s("%s", %s);\n' % (fn, k, val)

PREFS = _prefs()

# 1) install-dir AutoConfig (mozilla.cfg) — rewrite in full from our pref set so a
#    re-apply is idempotent and never duplicates lines.
ffdirs = []
for root in [os.environ.get("ProgramFiles",""), os.environ.get("ProgramFiles(x86)","")]:
    if root:
        ffdirs += glob.glob(os.path.join(root, "Mozilla Firefox"))
        ffdirs += glob.glob(os.path.join(root, "*Firefox*"))
for d in dict.fromkeys(ffdirs):
    if not os.path.isfile(os.path.join(d, "firefox.exe")):
        continue
    try:
        prefdir = os.path.join(d, "defaults", "pref")
        if not os.path.isdir(prefdir):
            os.makedirs(prefdir)
        open(os.path.join(prefdir, "autoconfig.js"), "w").write(
            "// rvmc wbc: AutoConfig (CA trust + HSTS off + proxy)\n"
            'pref("general.config.filename", "mozilla.cfg");\n'
            'pref("general.config.obscure_value", 0);\n')
        cfg = "//\n"  # mozilla.cfg MUST start with a comment line
        for k, v in PREFS:
            cfg += _fmt("lockPref", k, v)
        # FF 52 ESR's enterprise_roots is unreliable on XP, so ALSO import the MITM
        # root CA straight into the profile's NSS trust DB at startup via the
        # privileged AutoConfig JS context (x509certdb.addCertFromBase64 with the
        # "trust as CA for TLS" flag "C,,"). Idempotent: NSS dedupes by cert.
        CA_B64 = "__CA_B64__"
        if CA_B64 and CA_B64 != "":
            cfg += (
                "try {\n"
                '  var certdb = Components.classes["@mozilla.org/security/x509certdb;1"]\n'
                "    .getService(Components.interfaces.nsIX509CertDB);\n"
                '  certdb.addCertFromBase64("' + CA_B64 + '", "C,,", "");\n'
                "} catch(e) {}\n")
        open(os.path.join(d, "mozilla.cfg"), "w").write(cfg)
        out["autoconfig"].append(d)
    except Exception as e:
        out["errors"].append("autoconfig %s: %s" % (d, e))

# 2) per-profile user.js (belt-and-braces) + 3) wipe cached HSTS state.
profroot = os.path.join(os.environ.get("APPDATA",""), "Mozilla", "Firefox", "Profiles")
if os.path.isdir(profroot):
    for prof in os.listdir(profroot):
        pp = os.path.join(profroot, prof)
        if not os.path.isdir(pp):
            continue
        try:
            block = "\n// rvmc wbc hardening (CA trust + HSTS off + proxy + TLS)\n"
            for k, v in PREFS:
                block += _fmt("user_pref", k, v)
            with open(os.path.join(pp, "user.js"), "a") as f:
                f.write(block)
            out["user_js"].append(prof)
        except Exception as e:
            out["errors"].append("user_js %s: %s" % (prof, e))
        if FLAGS.get("hsts"):
            # empty the dynamic HSTS/HPKP store so cached pins don't override prefs.
            for name in ("SiteSecurityServiceState.txt", "SecurityPreloadState.txt"):
                fp = os.path.join(pp, name)
                try:
                    if os.path.isfile(fp):
                        open(fp, "w").close()   # truncate to empty
                        out["hsts_cleared"].append(os.path.join(prof, name))
                except Exception as e:
                    out["errors"].append("hsts %s: %s" % (fp, e))
print(json.dumps(out))
"""

# Linux guest: same intent via per-profile user.js + HSTS wipe (FF reads the
# system store for the CA already; here we add proxy/HSTS/TLS prefs).
_LINUX_FF_HARDEN_SH = r"""
python3 - "$@" <<'PYEOF' 2>/dev/null || python - "$@" <<'PYEOF'
import os, json, glob
FLAGS = __FLAGS_PY__
HOST = "__PROXY_HOST__"; PORT = int("__PROXY_PORT__"); NOPROXY = "__NO_PROXY__"
out = {"user_js": [], "hsts_cleared": [], "errors": []}
def prefs():
    p = []
    if FLAGS.get("proxy"):
        p += [("network.proxy.type",1),("network.proxy.http",HOST),("network.proxy.http_port",PORT),
              ("network.proxy.ssl",HOST),("network.proxy.ssl_port",PORT),
              ("network.proxy.share_proxy_settings",True),("network.proxy.no_proxies_on",NOPROXY)]
    if FLAGS.get("hsts"):
        p += [("network.stricttransportsecurity.preloadlist",False),("security.cert_pinning.enforcement_level",0)]
    if FLAGS.get("tls"):
        p += [("security.mixed_content.block_active_content",False),("security.tls.version.min",1)]
    return p
def fmt(k,v):
    val = "true" if v is True else "false" if v is False else (str(v) if isinstance(v,int) else '"%s"'%v)
    return 'user_pref("%s", %s);\n'%(k,val)
for base in [os.path.expanduser("~/.mozilla/firefox"), "/root/.mozilla/firefox"]:
    for pp in glob.glob(os.path.join(base, "*.*")):
        if not os.path.isdir(pp): continue
        try:
            with open(os.path.join(pp,"user.js"),"a") as f:
                f.write("\n// rvmc wbc hardening\n"+"".join(fmt(k,v) for k,v in prefs()))
            out["user_js"].append(pp)
        except Exception as e:
            out["errors"].append(str(e))
        if FLAGS.get("hsts"):
            fp=os.path.join(pp,"SiteSecurityServiceState.txt")
            try:
                if os.path.isfile(fp): open(fp,"w").close(); out["hsts_cleared"].append(fp)
            except Exception as e: out["errors"].append(str(e))
print(json.dumps(out))
PYEOF
"""


def _wbc_apply_guest_firefox(self, instance_id: str, *, by: str = "?") -> dict:
    """Harden the guest's Firefox profile(s) so archived content loads through the
    wbc proxy: disable HSTS (preload + wipe cached state), point FF's OWN proxy at
    the wbc address, and relax over-strict TLS/mixed-content for period pages.
    Rides the AutoConfig + user.js mechanism. Idempotent; best-effort.

    Folded into wbc_apply_guest_proxy and the CA-install path. Gated by the
    config flags wbc_guest_firefox_proxy / _disable_hsts / _relax_tls."""
    inst = self.registry.get_instance(instance_id)
    pid = inst.project_id
    cfg = self.config
    flags = {
        "proxy": bool(getattr(cfg, "wbc_guest_firefox_proxy", True)),
        "hsts": bool(getattr(cfg, "wbc_guest_disable_hsts", True)),
        "tls": bool(getattr(cfg, "wbc_guest_relax_tls", True)),
    }
    if not any(flags.values()):
        return {"firefox_hardened": False, "reason": "all flags off"}
    host = self.wbc.guest_gateway_for(pid)
    port = self.wbc.host_port(pid)
    # FF's no_proxies_on is a comma-separated list (NOT the WinINET ';' form).
    no_proxy = (
        self.wbc.proxy_bypass.replace(self.wbc.guest_gateway, host)
        .replace("<local>", "localhost")
        .replace(";", ", ")
    )
    flags_py = repr(flags)  # a Python dict literal the guest evals inline (True/False)
    # MITM root CA as single-line base64 DER, imported into FF's own NSS DB at
    # startup (enterprise_roots is flaky on FF52/XP). Empty when https MITM is off.
    ca_b64 = ""
    try:
        if self.wbc.get_config(pid).get("https", True):
            pem = self.wbc.ca_cert_pem(pid)
            if pem:
                import base64 as _b64
                import ssl as _ssl

                der = _ssl.PEM_cert_to_DER_cert(pem.decode("ascii", "replace"))
                ca_b64 = _b64.b64encode(der).decode("ascii")
    except Exception:
        ca_b64 = ""

    def _fill(tpl: str) -> str:
        return (
            tpl.replace("__PROXY_HOST__", host)
            .replace("__PROXY_PORT__", str(port))
            .replace("__NO_PROXY__", no_proxy)
            .replace("__CA_B64__", ca_b64)
            .replace("__FLAGS_PY__", flags_py)
        )

    out: dict = {
        "os": self._base_os(inst),
        "flags": flags,
        "proxy": f"{host}:{port}",
        "no_proxies_on": no_proxy,
    }
    if self._is_windows(inst):
        r = self.guest_call(instance_id, "python", code=_fill(_WIN_FF_HARDEN_PY), timeout=45)
        out["result"] = r.get("result") or {}
    else:
        r = self.guest_call(
            instance_id, "run_shell", command=_fill(_LINUX_FF_HARDEN_SH), timeout=45
        )
        out["result"] = r.get("result")
    self._audit(by, "wbc_firefox_harden", instance_id, project=pid, flags=flags, proxy=out["proxy"])
    return {"firefox_hardened": True, **out}


# Fold the Firefox hardening into the proxy-apply flow: run the original, then add
# the FF step (best-effort — never block the proxy apply on it). Append-only wrap.
_orig_wbc_apply_guest_proxy = ResearchController.wbc_apply_guest_proxy

# Thread-local, NOT a controller attribute: the whole apply→CA-install→harden chain
# runs synchronously on one request thread, and concurrent applies to *different*
# instances share the single controller — a shared flag would let thread B's CA
# install mask thread A's pending harden.
_wbc_ff_state = threading.local()


def _wbc_apply_guest_proxy_with_firefox(
    self, instance_id: str, *, by: str = "?", proxy_addr: str | None = None
) -> dict:
    _wbc_ff_state.harden_done = False  # re-entrancy guard for this apply
    res = _orig_wbc_apply_guest_proxy(self, instance_id, by=by, proxy_addr=proxy_addr)
    # The original may have already run FF harden via the (wrapped) CA-install leg.
    # Only run it here if that didn't happen (e.g. https MITM off for the project).
    if not getattr(_wbc_ff_state, "harden_done", False):
        try:
            res["firefox"] = self._wbc_apply_guest_firefox(instance_id, by=by)
        except Exception as e:
            res["firefox_error"] = str(e)
    _wbc_ff_state.harden_done = False
    return res


# Fold into the CA-install path too, so installing the CA (which already touches
# the FF AutoConfig for enterprise-roots) leaves HSTS off + the proxy wired.
_orig_wbc_install_guest_ca = ResearchController.wbc_install_guest_ca


def _wbc_install_guest_ca_with_firefox(self, instance_id: str, *, by: str = "?") -> dict:
    res = _orig_wbc_install_guest_ca(self, instance_id, by=by)
    try:
        res["firefox_harden"] = self._wbc_apply_guest_firefox(instance_id, by=by)
        _wbc_ff_state.harden_done = True  # let the proxy-apply wrapper skip a 2nd run
    except Exception as e:
        res["firefox_harden_error"] = str(e)
    return res


# Dynamic method-patching (APPEND-ONLY design); mypy can't model class-attr rebinding,
# so each install carries a targeted ignore.
ResearchController._wbc_apply_guest_firefox = _wbc_apply_guest_firefox  # type: ignore[attr-defined]
ResearchController.wbc_apply_guest_proxy = _wbc_apply_guest_proxy_with_firefox  # type: ignore[method-assign]
ResearchController.wbc_install_guest_ca = _wbc_install_guest_ca_with_firefox  # type: ignore[method-assign]


# ===========================================================================
# APPEND-ONLY: per-guest-OS cert profile for the wbc MITM (research/30)
# ---------------------------------------------------------------------------
# Problem: the proxy historically signed the root CA + every leaf SHA-256, but
# Windows 2000 / XP pre-SP3 have NO SHA-2 in CryptoAPI — they physically cannot
# compute the hash to verify the signature, so the chain fails regardless of
# trust. Those guests need a SHA-1 CA + SHA-1 leaves (RSA PKCS#1 v1.5). SHA-1
# still validates on modern Windows for a MANUALLY-installed root (the 2017 SHA-1
# distrust hits only Microsoft-trusted-program roots — Advisory 4010323), so SHA-1
# is the safe universal fallback.
#
# The proxy now keeps TWO stack root CAs (ca.crt = SHA-256, ca-sha1.crt = SHA-1)
# and mints leaves with the hash matching the project's cert_profile. Here we:
#   1. pick the profile per guest: static map from the catalog os label, refined by
#      a runtime SP/build probe (ver / registry CSDVersion). Bias to SHA-1 (the
#      "lower" profile) whenever the SP is unknown — wrong-low still works, while
#      wrong-high (SHA-256 to a pre-SP3 XP) silently fails the handshake.
#   2. tell the proxy which leaf hash/CA to mint for this project (set_cert_profile).
#   3. install the MATCHING CA into the guest (install BOTH is harmless and simplest
#      — research/30 §6), still via the LOCAL_MACHINE\ROOT crypt32 path above.
# SNI carries no guest OS, so the leaf hash is a per-project knob, not per-connection.
# ===========================================================================

# Static map: catalog os label substring -> default cert profile. Conservative —
# XP defaults to legacy_nosha2 (SHA-1) because the label rarely encodes the SP, and
# the SP is exactly the SHA-2 dividing line (XP SP3 gained SHA-2, RTM/SP1/SP2 lack
# it). The runtime probe below bumps a confirmed SP3 / patched guest up to SHA-256.
_WBC_OS_PROFILE = (
    # (substring, profile) — first match wins; ordering matters (most specific first)
    ("windows-2000", "legacy_nosha2"),
    ("win2000", "legacy_nosha2"),
    ("windows-nt", "legacy_nosha2"),
    ("server-2003", "legacy_nosha2"),
    ("win2003", "legacy_nosha2"),
    ("windows-xp", "legacy_nosha2"),
    ("winxp", "legacy_nosha2"),
    ("windows-vista", "legacy_sha2"),
    ("windows-7", "legacy_sha2"),
    ("win7", "legacy_sha2"),
    ("server-2008", "legacy_sha2"),
    ("windows-8", "modern"),
    ("win8", "modern"),
    ("windows-10", "modern"),
    ("win10", "modern"),
    ("windows-11", "modern"),
    ("win11", "modern"),
)


def _wbc_static_cert_profile(os_label: str) -> str:
    """Default cert profile from the catalog os label alone (no guest probe).
    Unknown / generic 'windows' -> legacy_nosha2 (SHA-1, the universal safe choice)."""
    s = (os_label or "").lower()
    for sub, prof in _WBC_OS_PROFILE:
        if sub in s:
            return prof
    # any other windows -> conservative SHA-1; non-windows never reaches here.
    return "legacy_nosha2"


def _wbc_runtime_refine_profile(self, instance_id: str, base_profile: str) -> tuple[str, dict]:
    """Refine the static profile with a live SP/build probe (research/30 §6 step 2).

    Only ever bumps a legacy_nosha2 guest UP to legacy_sha2 when the SP/build proves
    SHA-2 support (XP SP3 = build 2600 + 'Service Pack 3'; patched 2003). Never
    downgrades. Best-effort + silent: on any probe failure we keep base_profile,
    which is the conservative SHA-1 choice. Returns (profile, probe_detail)."""
    detail: dict = {"base": base_profile}
    if base_profile != "legacy_nosha2":
        return base_profile, detail  # sha2/modern already; nothing to gain
    csd = ""
    build = ""
    try:
        r = self.guest_call(
            instance_id,
            "reg_read",
            key=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            name="CSDVersion",
        )
        csd = (r.get("result") or {}).get("raw") or ""
    except Exception as e:
        detail["csd_error"] = str(e)
    try:
        r = self.guest_call(
            instance_id,
            "reg_read",
            key=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            name="CurrentBuildNumber",
        )
        build = (r.get("result") or {}).get("raw") or ""
    except Exception as e:
        detail["build_error"] = str(e)
    if not csd:
        # fall back to `ver` (e.g. "Microsoft Windows XP [Version 5.1.2600]") — note
        # `ver` alone does NOT carry the SP string, so this mostly confirms the build.
        try:
            r = self.guest_call(instance_id, "run_shell", command="ver", timeout=15)
            csd = (r.get("result") or {}).get("stdout") or ""
        except Exception as e:
            detail["ver_error"] = str(e)
    blob = (csd + " " + build).lower()
    detail["probe"] = {"csd": csd.strip(), "build": build.strip()}
    # XP (build 2600): only SP3 has SHA-2. Server 2003 (build 3790): SP2 + hotfix —
    # we can't reliably prove the hotfix from CSDVersion, so leave 2003 on SHA-1.
    if "2600" in blob and ("service pack 3" in blob or "sp3" in blob):
        detail["bumped"] = "xp-sp3 -> legacy_sha2"
        return "legacy_sha2", detail
    detail["bumped"] = None
    return base_profile, detail


def _wbc_cert_profile(self, instance_id: str, *, probe: bool = True) -> dict:
    """Resolve the cert profile for an instance's guest (research/30 §6): static map
    from the catalog os label, optionally refined by a runtime SP/build probe. Biases
    to SHA-1 (legacy_nosha2) whenever the SP is unknown. Returns a dict with the
    resolved profile + the (leaf_hash, cipher_profile, tls_min) tuple + probe detail."""
    from .wbc import CERT_PROFILES

    inst = self.registry.get_instance(instance_id)
    os_label = self._base_os(inst)
    static = _wbc_static_cert_profile(os_label)
    profile, detail = static, {"base": static, "probed": False}
    if probe and self._is_windows(inst):
        try:
            profile, detail = _wbc_runtime_refine_profile(self, instance_id, static)
            detail["probed"] = True
        except Exception as e:
            detail = {"base": static, "probed": False, "error": str(e)}
    leaf_hash, cipher_profile, tls_min = CERT_PROFILES[profile]
    return {
        "profile": profile,
        "os": os_label,
        "leaf_hash": leaf_hash,
        "cipher_profile": cipher_profile,
        "tls_min": tls_min,
        "detail": detail,
    }


# Wrap the (already firefox-wrapped) CA install so it (a) resolves + applies the
# per-OS cert profile to the project — so the proxy mints leaves the guest can
# validate — and (b) installs the SHA-1 root too (the SHA-256 one is installed by
# the inner path). Installing both roots is harmless (research/30 §6) and means the
# guest trusts whichever hash the proxy ends up minting.
_orig_wbc_install_guest_ca_pre_profile = ResearchController.wbc_install_guest_ca


def _wbc_install_guest_ca_with_profile(self, instance_id: str, *, by: str = "?") -> dict:
    inst = self.registry.get_instance(instance_id)
    pid = inst.project_id
    # 1) resolve + persist the project cert profile so the proxy mints matching leaves.
    prof: dict = {}
    try:
        prof = self._wbc_cert_profile(instance_id, probe=True)
        self.wbc.set_cert_profile(pid, prof["profile"])
    except Exception as e:
        prof = {"error": str(e)}
    # 2) the inner (firefox-wrapped) install: SHA-256 CA into LOCAL_MACHINE\ROOT + FF.
    res = _orig_wbc_install_guest_ca_pre_profile(self, instance_id, by=by)
    res["cert_profile"] = prof
    # 3) also install the SHA-1 root (harmless; the guest then trusts both hashes).
    #    For a pre-SHA-2 guest this is the ONLY root it can validate.
    if self._is_windows(inst):
        try:
            import base64 as _b64
            import ssl as _ssl

            sha1_pem = self.wbc.ca_cert_pem(pid, "sha1")
            if sha1_pem:
                der = _ssl.PEM_cert_to_DER_cert(sha1_pem.decode("ascii", "replace"))
                self.guest_call(
                    instance_id,
                    "write_file",
                    path=r"C:\rvmc\wbc-ca-sha1.crt",
                    content=_b64.b64encode(sha1_pem).decode(),
                    base64=True,
                )
                script = _WIN_CA_INSTALL_PY.replace("__DER_B64__", _b64.b64encode(der).decode())
                r = self.guest_call(instance_id, "python", code=script, timeout=40)
                res["root_store_sha1"] = r.get("result") or {}
        except Exception as e:
            res["root_store_sha1_error"] = str(e)
    return res


ResearchController._wbc_static_cert_profile = staticmethod(_wbc_static_cert_profile)  # type: ignore[attr-defined]
ResearchController._wbc_runtime_refine_profile = _wbc_runtime_refine_profile  # type: ignore[attr-defined]
ResearchController._wbc_cert_profile = _wbc_cert_profile  # type: ignore[attr-defined]
ResearchController.wbc_install_guest_ca = _wbc_install_guest_ca_with_profile  # type: ignore[method-assign]


# ============================================================================
# === BUG REPORTS (APPENDED BLOCK — "Report a problem", research/35 v1) =======
# A researcher clicks "Report a problem"; the SPA POSTs the context + the breadcrumb
# trail (route changes / key actions / API calls + responses-errors) + the chat
# transcript + client errors. The controller persists that, then ENRICHES it
# server-side: the rvmc journal filtered to this user/project/instance, the
# instance state, relevant container logs, and a VM screenshot. We REUSE the
# existing readers — `instance_logs` (rvmc / containers / agentbox sources) and
# `screenshot` — so this stays a thin orchestration layer, never re-implements
# log/screenshot capture, and never raises out of the enrichment (a failed
# source becomes a marker in the bundle, exactly like the log viewer's rule).
#
# Backend snapshot sources (all best-effort, each isolated):
#   rvmc        -> journalctl --user -u rvmc filtered to this VM/project (the
#                  controller's own spawn/agent/wbc/chat actions + tracebacks)
#   containers  -> code-server + wbc stack logs for the project (the chat 400s
#                  often surface here / in the rvmc journal)
#   agentbox    -> guest-side agent + app/crash logs (Dr. Watson etc.)
#   screenshot  -> a PNG of the VM screen at report time
# ============================================================================
def _bug_backend_snapshot(
    self, instance_id: str | None, project_id: str | None, user: str, lines: int = 200
) -> dict:
    """Build the server-side backend snapshot for a bug report. Reuses
    `instance_logs` (rvmc/containers/agentbox) + `instance_view`. Never raises:
    each source is wrapped so one failure can't sink the whole report."""
    snap: dict = {"captured_at": _bug_now(), "instance": instance_id, "project": project_id}

    # instance state (mirrors the SPA "context.instance" with the authoritative view)
    if instance_id:
        try:
            snap["instance_state"] = self.instance_view(self.registry.get_instance(instance_id))
        except Exception as e:
            snap["instance_state"] = {"error": str(e)}

    # log sources — only meaningful per-instance (they key off the domain/project)
    logs: dict = {}
    if instance_id:
        for source in ("rvmc", "containers", "agentbox"):
            try:
                logs[source] = self.instance_logs(instance_id, source=source, lines=lines)
            except Exception as e:
                logs[source] = {"source": source, "error": str(e)}
    snap["logs"] = logs
    return snap


def _bug_now() -> str:
    import time as _t

    return _t.strftime("%Y-%m-%dT%H:%M:%S")


def create_bug_report(
    self,
    *,
    context: dict,
    trail: list,
    chat: list,
    client_errors: list,
    title: str = "",
    note: str = "",
    by: str = "?",
) -> dict:
    """Persist a bug report from the SPA parts, then enrich it server-side with a
    backend snapshot (logs + instance state) and a VM screenshot. Returns the
    full stored bundle. Audited. The screenshot + log capture are best-effort —
    a report is always created even if the VM is off or a log source is down."""
    instance_id = (context or {}).get("instance") or None
    project_id = (context or {}).get("project") or None

    report = self.bugs.create(
        context=context or {},
        trail=trail or [],
        chat=chat or [],
        client_errors=client_errors or [],
        title=title,
        note=note,
    )
    rid = report["id"]

    # backend snapshot (logs + instance state) — reuse instance_logs/instance_view
    try:
        backend = self._bug_backend_snapshot(instance_id, project_id, by)
    except Exception as e:
        backend = {"error": str(e)}
    report = self.bugs.attach_backend(rid, backend)

    # VM screenshot at report time — reuse ctl.screenshot (best-effort)
    if instance_id:
        try:
            self.bugs.attach_screenshot(rid, self.screenshot(instance_id))
            report = self.bugs.get(rid)
        except Exception as e:
            backend["screenshot_error"] = str(e)
            report = self.bugs.attach_backend(rid, backend)

    self._audit(
        by,
        "bug_report_create",
        instance_id or project_id or "-",
        report=rid,
        project=project_id,
        instance=instance_id,
        title=report.get("title", ""),
    )
    return report


def list_bug_reports(self) -> list:
    """Lightweight index of all bug reports, newest first (admin list view)."""
    return self.bugs.list()


def get_bug_report(self, rid: str) -> dict:
    """The full stored bundle for one report (context + trail + chat + logs + …)."""
    return self.bugs.get(rid)


def bug_screenshot_path(self, rid: str):
    """Path to a report's captured VM screenshot, or None."""
    return self.bugs.screenshot_path(rid)


ResearchController._bug_backend_snapshot = _bug_backend_snapshot  # type: ignore[attr-defined]
ResearchController.create_bug_report = create_bug_report  # type: ignore[method-assign]
ResearchController.list_bug_reports = list_bug_reports  # type: ignore[method-assign]
ResearchController.get_bug_report = get_bug_report  # type: ignore[method-assign]
ResearchController.bug_screenshot_path = bug_screenshot_path  # type: ignore[method-assign]
# === end bug reports block ==================================================
