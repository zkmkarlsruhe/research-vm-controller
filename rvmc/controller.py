"""ResearchController — the app-level orchestrator.

Ties the backend-agnostic vmctl-core pieces (catalog, clone, registry, backend,
capture) + the noVNC proxy into the operations the CLI and web API both call.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from vmctl_core import promotion
from vmctl_core.agentwire import (
    AgentClient,
    AgentError,
    Hello,
    ProtocolError,
    Reply,
    TCPTransport,
    UnixTransport,
    _va1,
)
from vmctl_core.agentwire.client import Arguments
from vmctl_core.backends import (
    BackendError,
    BasiliskIIBackend,
    MacEmuSettings,
    ProcessBackend,
    ProcessSpec,
    Q800Backend,
    SheepShaverBackend,
    clone_process,
    clone_q800,
)
from vmctl_core.backends.libvirt_backend import LibvirtBackend
from vmctl_core.backends.registry import PROCESS, Q800, resolve_backend_kind
from vmctl_core.capture import NetworkMonitor
from vmctl_core.clone import clone_base, create_ppc_tap, ppc_tap_name
from vmctl_core.guestos import Capability, default_registry, gate_by_agent
from vmctl_core.guestos.modules.mac_os_x import MacOSXModule
from vmctl_core.instance import VMInstance
from vmctl_core.media import build_iso
from vmctl_core.paths import safe_segment
from vmctl_core.project import Project, Registry
from vmctl_core.tools import ToolsLibrary

import rvmc

from .catalog import Catalog, load_catalog, work_catalog_files
from .config import RvmcConfig
from .guest_bridge import GUEST_EXEC_MARGIN, exec_timeout
from .techniques.catalog import get_technique
from .vnc import WebsockifyManager

POWER_ACTIONS = ("start", "stop", "shutdown", "restart", "reset")
# Press-to-release hold for injected clicks: guests that poll the mouse per frame
# (Director projectors) miss a zero-length click; 0.3 s was reliable on OS 9.
_CLICK_HOLD_S = 0.3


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


def _uses_vioser(ctl, inst) -> bool:
    """The catalog decides the transport: agent_channel true = virtio-serial lanes, else TCP 9009.
    A socket file alone is no evidence: the removed tcp_helper left unix sockets at the same path.
    Without a catalog entry the socket file decides (Windows 98 never has a channel)."""
    sock_exists = ctl.agent_sock_path(inst.domain_name).exists()
    try:
        hw = ctl.catalog().get(inst.base_id).hw
        return bool(getattr(hw, "agent_channel", False)) and sock_exists
    except Exception:
        return sock_exists and not ctl._base_os(inst).startswith("windows-98")


class CapabilityUnsupported(RuntimeError):
    """A guest action was requested that the instance's guest OS does not support
    (research/32 capability gating). The API maps this to a clear 4xx."""


class ProjectDeleteError(RuntimeError):
    """A project teardown could not destroy one or more of its instances (e.g. a hung virsh), so
    the project was deliberately NOT removed from the registry — the domains stay tracked. The API
    maps this to a 503 so the operator retries rather than silently orphaning a live VM."""


# --- guest-side scripts for installing the MITM root CA (run via the agent) ----
# Add a DER cert to the Windows LOCAL MACHINE ROOT store via crypt32. Works on XP
# (no certutil.exe). We open the LOCAL_MACHINE store with CertOpenStore (NOT the
# per-user CertOpenSystemStore, which pops a modal "do you trust this CA?" dialog
# that hangs the windowless agent). CERT_STORE_ADD_REPLACE_EXISTING (3) is idempotent.
# Python 2.5 safe (win98 agent): no json, no `with`; the result is the marker line on stdout
# and the exit code, which _win_guest_py checks.
_WIN_CA_INSTALL_PY = r"""
import base64, ctypes, sys
from ctypes import wintypes
der = base64.b64decode("__DER_B64__")
crypt32 = ctypes.windll.crypt32
X509_ASN_ENCODING = 0x00000001
CERT_STORE_ADD_REPLACE_EXISTING = 3
# _W (10), not _A (9): pvPara below is a wide string, and _A read it as the
# one-byte name "R" -> the cert landed in a store called "R", never in ROOT.
CERT_STORE_PROV_SYSTEM_W = ctypes.c_char_p(10)
CERT_SYSTEM_STORE_LOCAL_MACHINE = 2 << 16
crypt32.CertOpenStore.restype = ctypes.c_void_p
crypt32.CertOpenStore.argtypes = [
    ctypes.c_char_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p]
crypt32.CertAddEncodedCertificateToStore.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD,
    wintypes.DWORD, ctypes.c_void_p]
# 64-bit Python: without argtypes the store handle overflows a C int -> ArgumentError
crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
h = crypt32.CertOpenStore(
    CERT_STORE_PROV_SYSTEM_W, 0, None, CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT")
if not h:
    print("RVMC_ERR CertOpenStore(LOCAL_MACHINE\\ROOT) failed")
    sys.exit(1)
ok = crypt32.CertAddEncodedCertificateToStore(
    h, X509_ASN_ENCODING, der, len(der),
    CERT_STORE_ADD_REPLACE_EXISTING, None)
crypt32.CertCloseStore(h, 0)
if not ok:
    print("RVMC_ERR CertAddEncodedCertificateToStore failed")
    sys.exit(1)
print("RVMC_OK")
"""

# WinINET TLS floor for IE: SecureProtocols needs TLS 1.0 (0x80) or IE6 on XP (SSL2/3 only by
# default) fails the handshake with the MITM proxy. Adds TLS 1.0-1.2 (0xA80) only when TLS 1.0
# is missing; XP ignores the 1.1/1.2 bits.
_WIN_SECURE_PROTOCOLS_PY = r"""
try:
    import winreg
except ImportError:
    import _winreg as winreg
k = winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                     r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
try:
    old = winreg.QueryValueEx(k, "SecureProtocols")[0]
except EnvironmentError:
    old = None
out = {"before": old, "after": old}
if old is None or not (old & 0x80):
    out["after"] = (old or 0) | 0xA80
    winreg.SetValueEx(k, "SecureProtocols", 0, winreg.REG_DWORD, out["after"])
winreg.CloseKey(k)
print("RVMC_OK before=%r after=%r" % (out["before"], out["after"]))
"""


# Linux Firefox: flip enterprise roots via a system-wide policies.json (modern FF).
_LINUX_FF_ENTERPRISE_SH = (
    "for d in /usr/lib/firefox /usr/lib/firefox-esr /opt/firefox "
    "/usr/lib64/firefox; do "
    'if [ -d "$d" ]; then mkdir -p "$d/distribution" 2>/dev/null; '
    'printf \'{"policies":{"Certificates":{"ImportEnterpriseRoots":true}}}\' '
    '> "$d/distribution/policies.json" 2>/dev/null; echo "$d"; fi; done; echo done'
)


def _agent_unreachable(e: Exception) -> bool:
    """A transport failure (agent not reachable), as opposed to a tool that ran and failed."""
    return isinstance(e, (OSError, _va1.FrameError)) or str(e).startswith("agent unreachable")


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
        # classic-Mac process backends (q800): host prerequisites from VMCTL_* env
        # (VMCTL_ROM_68K; the emulator itself is the base's pinned docker image) — never
        # the catalog.
        self.mac_settings = MacEmuSettings()
        if "VMCTL_DOCKER_BIN" not in os.environ:  # q800 emulator containers: same docker as rvmc
            self.mac_settings.docker_bin = self.config.docker_cmd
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
        self._gain_relays: dict = {}  # iid -> vnc_gain_relay.GainRelay (Tiger noVNC)
        self._gain_relays_lock = threading.Lock()
        self.iso_dir = Path(self.config.state_dir) / "isos"
        self.iso_dir.mkdir(parents=True, exist_ok=True)
        self.tools = ToolsLibrary(Path(self.config.state_dir) / "tools")
        self.agent_sock_dir = Path(self.config.state_dir) / "agent-sock"
        self.agent_sock_dir.mkdir(parents=True, exist_ok=True)
        self._agent_clients: dict[tuple[str, str], AgentClient] = {}
        self._agent_clients_lock = threading.Lock()
        self._agent_capture_locks: dict[str, threading.Lock] = {}
        self._agent_hellos: dict[str, dict[str, str]] = {}
        self._guest_ip_cache: dict[str, tuple[str, float]] = {}
        # instance id -> last agent ping result (filled by the heartbeat thread, start_heartbeat)
        from .agent_health import AgentHealth

        self.agent_health = AgentHealth()
        from .work_health import WorkHealth

        self.work_health = WorkHealth()
        self._heartbeat_stop = threading.Event()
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
            guest_ip=lambda inst: (
                None if self._is_process(inst) else self.backend(inst.domain_name).guest_ip()
            ),
        )
        from .owui import OwuiKeys, OwuiRegistrar

        self.owui = OwuiRegistrar(self.config)
        self.owui_keys = OwuiKeys(self.config)
        from .owui_chats import OwuiChats

        self.owui_chats = OwuiChats(self.config)
        from .wbc import WbcProxy

        self.wbc = WbcProxy(self.config, nets=self.libvirt_nets)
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
        # tokens of projects deleted before delete_project revoked them (unreachable via the
        # API: revoke needs the project). Best-effort; a failed write retries next start.
        with contextlib.suppress(Exception):
            live = {p.id for p in self.registry.list_projects()}
            for orphan in {str(r.get("pid")) for r in self.mcp_access_tokens._rows} - live:
                self.mcp_access_tokens.revoke_project(orphan)
        # wbc.json entries of projects deleted before delete_project forgot them. An empty
        # registry is never trusted as "no projects" (a failed load would wipe every config).
        with contextlib.suppress(Exception):
            live = {p.id for p in self.registry.list_projects()}
            pruned = self.wbc.prune(live) if live else []
            if pruned:
                self._audit("auto", "wbc_config_pruned", "wbc.json", projects=pruned)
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
        # transparent HTTP intercept (rvmc.transparent): every guest of a project that needs
        # its gateway has tcp :80 + DNS captured at the host firewall and relayed to the
        # project's wbc/router — no guest setting involved. Stack-wide listener started by
        # the API lifespan; per-project rules follow wbc.gateway_needed (_transparent_sync).
        from .transparent import TransparentIntercept

        self.transparent = TransparentIntercept.for_controller(self)
        # Front-door router gateway (P2). Instantiated + served by the app lifespan
        # (rvmc.api), which owns the plugin registries the router routes to; declared
        # here so the attribute exists on the controller.
        self.router_gateway: Any = None
        # instance id -> token of its live post-start wbc auto-config thread (a newer start or a
        # stop replaces/drops it, which ends the older thread)
        self._wbc_autoconfig_tokens: dict[str, object] = {}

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
        self._transparent_sync(project_id)
        # already-running instances get the project CA (and a stale-proxy clear) now, so an
        # enable on a live VM takes effect without a restart (best-effort per instance).
        if r.get("ok"):
            for v in self.list_instances(project_id):
                if v.get("state") == "running":
                    self._wbc_autoconfig_instance(v["id"])
        return r

    def wbc_disable(self, project_id: str) -> dict:
        # Archiving off — but keep the gateway running if a plugin still needs it.
        self.registry.get_project(project_id)
        r = self.wbc.disable_archiving(project_id)
        self._transparent_sync(project_id)  # a plugin project keeps its gateway + capture
        return r

    def _transparent_sync(self, pid: str) -> dict:
        """Project capture rules on iff the project needs its gateway AND the proxy runs.
        Rules without a running proxy DNAT the guest's :80 into a dead port (connection reset;
        2026-10-16 win7-pipeline-test, a PHP/Flash work frontend). Callers bring the gateway
        up first (ensure_gateway / enable); this only reflects the result. Best-effort."""
        try:
            if self.wbc.gateway_needed(pid) and self.wbc.proxy_running(pid):
                return self.transparent.apply_project(pid)
            return self.transparent.clear_project(pid)
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def wbc_status(self, project_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.status(project_id)

    # --- guest OS lookup ----------------------------------------------------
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
            agent = not self._is_process(inst) and bool(self.catalog().get(inst.base_id).agent)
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

    # Mac OS 9 guest-side log sources, read with VA1 file/script tools. These reuse the SAME
    # log-viewer framework / API endpoint as Windows/Linux — no new UI.
    _MAC9_LOG_SOURCES = ("agentbox", "breadcrumb", "diagnostics")

    def guest_log_sources(self, inst) -> list[str]:
        """Which log-viewer sources apply to this instance's guest OS. Host sources
        are always present; guest sources are capability-gated so Mac OS 9 shows no
        win:*/agentbox and an agentless Win10 shows host sources only."""
        caps = self.guest_caps(inst)
        sources = list(self._HOST_LOG_SOURCES)
        # Mac OS 9 guest sources use VA1 file/script tools — agentbox (lifecycle log),
        # breadcrumb (UP/DOWN crash record), diagnostics (live Gestalt/memory/procs).
        # AGENT/READ_LOGS are stripped by gate_by_agent on an agentless mac9 base, so
        # a stub golden shows host sources only.
        if self._is_mac9(inst):
            if caps.supports(Capability.AGENT):
                # System 7 (68k agent): its own log only; mac9 also has breadcrumb/diagnostics
                sources += ["agentbox"] if self._is_mac68k(inst) else list(self._MAC9_LOG_SOURCES)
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
        if self._is_mac68k(inst):
            return {
                "available": True,
                "language": "none",
                "interpreter": "rvmc-agent-68k (Retro68 C on MacTCP) — no shell, no interpreter",
                "note": (
                    "System 7 (68k). guest_run/launch_probe `command` = a classic colon path "
                    "('Macintosh HD:Folder:App' or 'CD Name:Projector'), opened like a Finder "
                    "double-click (run_app). guest_python is not available. Drive the GUI with "
                    "guest_click (absolute x,y) and guest_send_keys (^ = Command). Files via "
                    "guest_read_file/guest_write_file; list_windows is per process."
                ),
            }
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

    # Past this wait for the guest agent the post-start auto-config audits
    # ``wbc_autoconfig_waiting`` once and keeps waiting: a Win10 clone's first boot took > 600 s.
    _WBC_AUTOCONFIG_WINDOW: ClassVar[float] = 300.0
    # guest-side tries once the agent answers (an install that fails with the agent up)
    _WBC_AUTOCONFIG_TRIES: ClassVar[int] = 3

    def _wbc_autoconfig_instance(self, instance_id: str) -> None:
        """The guest side of the gateway for a guest whose agent is already up (wbc enable on a
        running VM): install the project CA. Boot paths use
        :meth:`_wbc_autoconfig_after_start`. Failures are logged + audited, never raised."""
        actions: tuple[str, ...] = ()
        try:
            actions = self._wbc_prepare(instance_id)
            self._wbc_guest_sync(instance_id, actions)
        except Exception as e:
            self._wbc_autoconfig_failed(instance_id, actions, e)

    def _wbc_prepare(self, instance_id: str) -> tuple[str, ...]:
        """Host side of the auto-config, no guest call: bring the gateway up if the project needs
        it (a backend-shim plugin OR archiving), sync the capture rules, and return what the guest
        needs: ``"ca"`` (the gateway MITMs https, the guest must trust its CA)."""
        inst = self.registry.get_instance(instance_id)
        if self._is_process(inst):
            return ()
        pid = inst.project_id
        actions: list[str] = []
        if self.wbc.gateway_needed(pid):
            self.wbc.ensure_gateway(pid)
            inst = self.registry.get_instance(instance_id)
            if self.wbc.get_config(pid).get("https", True) and self.has_cap(
                inst, Capability.INSTALL_CA
            ):
                actions.append("ca")
        self._transparent_sync(pid)
        return tuple(actions)

    def _wbc_guest_sync(self, instance_id: str, actions: tuple[str, ...]) -> None:
        if "ca" in actions:
            self.wbc_install_guest_ca(instance_id, by="auto")

    def _wbc_autoconfig_failed(
        self, instance_id: str, actions: tuple[str, ...], err: Exception
    ) -> None:
        import logging

        logging.getLogger(__name__).warning(
            "wbc auto-config (%s) failed for %s: %s",
            ",".join(actions) or "gateway",
            instance_id,
            err,
        )
        name = "wbc_ca_install_failed" if "ca" in actions else "wbc_gateway_failed"
        pid = None
        with contextlib.suppress(Exception):
            pid = self.registry.get_instance(instance_id).project_id
        self._audit("auto", name, instance_id, project=pid, error=str(err)[:300])

    def _wbc_autoconfig_after_start(self, instance_id: str) -> threading.Thread:
        """Post-start auto-config, off the start call: bring the gateway up, then wait for the
        guest agent with no time cap (backoff 2 s doubling to 30 s) and install the project CA
        (idempotent). A fixed 300 s window missed a Win10 clone's
        first boot (2026-10-16, ``wbc_ca_install_failed``, CA only after a restart). Past
        ``_WBC_AUTOCONFIG_WINDOW`` without agent: ``wbc_autoconfig_waiting`` is audited once.
        With the agent up, a failing sync is retried ``_WBC_AUTOCONFIG_TRIES`` times, then
        audited (``wbc_ca_install_failed``). A newer start, a stop
        of the same instance or its deletion ends this thread."""
        token = object()
        self._wbc_autoconfig_tokens[instance_id] = token

        def _run() -> None:
            actions: tuple[str, ...] = ()
            try:
                actions = self._wbc_prepare(instance_id)
            except Exception as e:
                self._wbc_autoconfig_failed(instance_id, (), e)
                return
            if not actions:
                return
            waiting_since = time.monotonic()
            warned = False
            tries = 0
            delay = 2.0
            while self._wbc_autoconfig_tokens.get(instance_id) is token:
                try:
                    # agent up? (guest_call: retries, unlike a bare ping)
                    self.guest_call(instance_id, "hello", _timeout=4)
                except Exception as e:
                    try:
                        pid = self.registry.get_instance(instance_id).project_id
                    except Exception:
                        return  # instance deleted meanwhile
                    if (
                        not warned
                        and time.monotonic() - waiting_since > self._WBC_AUTOCONFIG_WINDOW
                    ):
                        warned = True
                        self._audit(
                            "auto",
                            "wbc_autoconfig_waiting",
                            instance_id,
                            project=pid,
                            actions=list(actions),
                            error=str(e)[:300],
                        )
                else:
                    try:
                        self._wbc_guest_sync(instance_id, actions)
                        self._wbc_autoconfig_tokens.pop(instance_id, None)
                        return
                    except Exception as e:
                        # the agent went away between probe and sync (or the lease lookup
                        # flapped): keep waiting, only a guest-side failure counts as a try
                        if _agent_unreachable(e):
                            time.sleep(delay)
                            delay = min(delay * 2, 30.0)
                            continue
                        tries += 1
                        if tries >= self._WBC_AUTOCONFIG_TRIES:
                            self._wbc_autoconfig_failed(instance_id, actions, e)
                            self._wbc_autoconfig_tokens.pop(instance_id, None)
                            return
                time.sleep(delay)
                delay = min(delay * 2, 30.0)

        t = threading.Thread(target=_run, name=f"wbc-autoconfig-{instance_id}", daemon=True)
        t.start()
        return t

    def wbc_autoconfig_resume(self) -> list[str]:
        """rvmc start: a restart ends every pending post-start auto-config thread, so a guest
        that booted across a deploy never got the CA (2026-10-16). Restart the thread for each
        running instance whose last CA record is not a successful ``wbc_ca_install`` (none yet,
        or a failure: the retry on the next rvmc start). The trust store lives in the overlay,
        so an instance that once got the CA keeps it. Returns the instance ids resumed."""
        last: dict[str, str] = {}
        with contextlib.suppress(OSError), (Path(self.config.state_dir) / "audit.log").open() as f:
            for line in f:
                if "wbc_ca_install" not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if str(rec.get("action", "")).startswith("wbc_ca_install"):
                    last[str(rec.get("target"))] = rec["action"]
        resumed = []
        for inst in self.registry.list_instances():
            if self._is_process(inst):
                continue
            if last.get(inst.id) == "wbc_ca_install" or inst.id in self._wbc_autoconfig_tokens:
                continue
            try:
                running = (self.backend(inst.domain_name).state() or "").strip().lower()
            except Exception:
                continue
            if running == "running":
                self._wbc_autoconfig_after_start(inst.id)
                resumed.append(inst.id)
        return resumed

    def _after_start(self, inst, be) -> None:
        """Shared tail of every boot path (create, power start, restart)."""
        self._set_token(inst, be)
        if not isinstance(be, ProcessBackend):
            self._wbc_autoconfig_after_start(inst.id)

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
        # gateway, not archiving: a plugin-only project runs the same MITM proxy
        if not self.wbc.gateway_needed(pid):
            raise RuntimeError(
                "wbc gateway is not needed for this project (no plugin, archiving off)"
            )
        pem = self.wbc.ca_cert_pem(pid)
        if not pem:
            raise RuntimeError("MITM CA not generated yet (start the wbc stack first)")
        der = _ssl.PEM_cert_to_DER_cert(pem.decode("ascii", "replace"))
        out: dict = {"os": self._base_os(inst)}
        mod = self._guest_module(inst)
        if self._is_windows(inst):
            out.update(
                self._install_ca_windows(instance_id, pem, der, self.wbc.ca_cert_pem(pid, "sha1"))
            )
        elif isinstance(mod, MacOSXModule):
            # System keychain via `security add-trusted-cert`; Safari reads it, no browser store
            out["root_store"] = self._install_ca_mac(instance_id, pem)
            sha1 = self.wbc.ca_cert_pem(pid, "sha1")
            if sha1:
                out["root_store_sha1"] = self._install_ca_mac(instance_id, sha1)
            # a refused keychain write (10.6 agent without root) is a failure the post-start
            # retry and the audit must see, not a "wbc_ca_install" with ok: false inside
            failed = {k: out[k] for k in ("root_store", "root_store_sha1") if k in out}
            failed = {k: v for k, v in failed.items() if not (v or {}).get("ok")}
            if failed:
                raise RuntimeError(f"Mac OS X keychain trust failed: {failed}"[:300])
        else:
            out.update(self._install_ca_linux(instance_id, pem, self.wbc.ca_cert_pem(pid, "sha1")))
        self._audit(
            by,
            "wbc_ca_install",
            instance_id,
            project=pid,
            **{k: out.get(k) for k in ("root_store", "root_store_sha1", "firefox")},
        )
        return {"installed": True, **out}

    def _install_ca_windows(
        self, instance_id: str, pem: bytes, der: bytes, sha1_pem: bytes | None = None
    ) -> dict:
        import base64
        import ssl as _ssl

        res: dict = {}
        # 1) drop the cert files in the guest (PEM + DER) for reference/repair.
        self.guest_call(
            instance_id,
            "write_file",
            path=r"C:\rvmc\wbc-ca.crt",
            payload=pem,
            truncate=True,
        )
        self.guest_call(
            instance_id,
            "write_file",
            path=r"C:\rvmc\wbc-ca.der",
            payload=der,
            truncate=True,
        )
        # 2) add to the Windows ROOT store via crypt32 (works on XP — no certutil).
        script = _WIN_CA_INSTALL_PY.replace("__DER_B64__", base64.b64encode(der).decode())
        res["root_store"] = self._win_guest_py(instance_id, script, 40)
        # 2b) the SHA-1 root too: the project cert profile may mint SHA-1 leaves (2000, XP<SP3, 98)
        if sha1_pem:
            self.guest_call(
                instance_id,
                "write_file",
                path=r"C:\rvmc\wbc-ca-sha1.crt",
                payload=sha1_pem,
                truncate=True,
            )
            sha1_der = _ssl.PEM_cert_to_DER_cert(sha1_pem.decode("ascii", "replace"))
            script = _WIN_CA_INSTALL_PY.replace("__DER_B64__", base64.b64encode(sha1_der).decode())
            res["root_store_sha1"] = self._win_guest_py(instance_id, script, 40)
        # 3) WinINET: TLS 1.0 on (IE6 ships SSL2/3 only; the MITM proxy speaks TLS 1.0+).
        #    Firefox (enterprise roots + its own NSS import) follows in _wbc_apply_guest_firefox.
        res["secure_protocols"] = self._win_guest_py(instance_id, _WIN_SECURE_PROTOCOLS_PY, 20)
        return res

    def _win_guest_py(self, instance_id: str, code: str, timeout: int) -> dict:
        """Run a guest script that prints ``RVMC_OK`` on success; anything else (non-zero exit,
        timeout, a traceback such as win98's ``No module named json``) raises, so the CA
        install is audited as failed instead of ``wbc_ca_install`` (2026-10-16)."""
        r = (
            self.guest_call(instance_id, "run_script", lang="python", code=code, timeout=timeout).kv
            or {}
        )
        out = str(r.get("stdout") or "")
        if r.get("exit") != "0" or "RVMC_OK" not in out:
            err = (str(r.get("stderr") or "").strip().splitlines() or [out.strip()])[-1:]
            raise RuntimeError(f"guest script failed (exit {r.get('exit')}): {' '.join(err)}"[:300])
        return r

    def _install_ca_mac(self, instance_id: str, pem: bytes) -> dict:
        import hashlib

        path = "/tmp/rvmc_ca.pem"
        self.guest_call(instance_id, "write_file", path=path, payload=pem, truncate=True)
        inst = self.registry.get_instance(instance_id)
        if self._base_os(inst) == "mac-os-x-tiger":
            anchors = "/System/Library/Keychains/X509Anchors"
            bundle = "/usr/share/curl/curl-ca-bundle.crt"
            body = "".join(
                ln for ln in pem.decode("ascii").splitlines() if ln and not ln.startswith("-----")
            )
            marker = "# vmctl-ca " + hashlib.sha256(body.encode()).hexdigest()[:16]
            cmd = (
                f"if security find-certificate -a -p {anchors} | tr -d '\\n' "
                f"| grep -qF '{body}'; then echo present; "
                f"else certtool i {path} k={anchors}; fi && "
                f"if [ -f {bundle} ] && ! grep -qF '{marker}' {bundle}; then "
                f"{{ echo; echo '{marker}'; cat {path}; }} >> {bundle}; fi"
            )
            store = "X509Anchors"
        else:
            cmd = (
                'S=; [ "$(id -u)" = 0 ] || S="sudo -n"; '
                "$S /usr/bin/security add-trusted-cert -d -r trustRoot "
                f"-k /Library/Keychains/System.keychain {path}"
            )
            store = "System.keychain"
        result = self.guest_call(instance_id, "run_shell", cmd=cmd, timeout=60).kv
        return {"ok": result.get("exit") == "0", "store": store, **result}

    def _install_ca_linux(
        self, instance_id: str, pem: bytes, sha1_pem: bytes | None = None
    ) -> dict:

        # system trust store (Debian/Ubuntu): /usr/local/share/ca-certificates + update.
        # Both roots, like Windows/OS X: the project cert profile may mint SHA-1 leaves.
        for name, data in (("wbc-mitm-ca.crt", pem), ("wbc-mitm-ca-sha1.crt", sha1_pem)):
            if data:
                self.guest_call(
                    instance_id,
                    "write_file",
                    path=f"/usr/local/share/ca-certificates/{name}",
                    payload=data,
                    truncate=True,
                )
        r = self.guest_call(
            instance_id, "run_shell", cmd="update-ca-certificates 2>&1 || true", timeout=30
        )
        # Firefox enterprise roots (modern FF reads the system store on Linux too).
        ff = self.guest_call(instance_id, "run_shell", cmd=_LINUX_FF_ENTERPRISE_SH, timeout=30)
        return {"root_store": r.kv, "firefox": ff.kv}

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

    def wbc_add_warc(self, project_id: str, filename: str, fileobj, by: str) -> dict:
        self.registry.get_project(project_id)
        return self.wbc.add_warc(
            project_id, filename, fileobj, by=by, max_bytes=self._files_max_bytes()
        )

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
        pids = [p.id for p in self.list_projects()]
        r = self.wbc.enable_all(pids)
        self.transparent_sync_all(pids)
        return r

    def wbc_disable_all(self, purge: bool = False) -> list[dict]:
        pids = [p.id for p in self.list_projects()]
        r = self.wbc.disable_all(pids, purge=purge)
        self.transparent_sync_all(pids)
        return r

    def transparent_sync_all(self, pids: list[str] | None = None) -> dict[str, dict]:
        """:meth:`_transparent_sync` for every project (default: all) — the rvmc start path
        and the stack-wide wbc switches. Rules follow the RUNNING stack; this does not start
        stacks: a gateway comes up with the project's next VM start (ensure_gateway), and
        starting every project's stack plus its net here would boot work nobody asked for."""
        if pids is None:
            pids = [p.id for p in self.list_projects()]
        return {pid: self._transparent_sync(pid) for pid in pids}

    def agent_sock_path(self, domain_name: str) -> Path:
        return self.agent_sock_dir / f"{domain_name}.sock"

    def _unlink_agent_socks(self, domain_name: str, be) -> None:
        """Remove the domain's agent socket files (``<domain>.sock`` and the ``<domain>.N.sock``
        lanes) once the domain is not running. QEMU unlinks them only in
        their own lifetime, so a crash, host reboot or undefine left them behind (27 orphans on
        the box, 2026-10-31). A running domain keeps its files: QEMU would hold the fd while
        the path is gone and every connect would fail until the next restart."""
        with contextlib.suppress(Exception):
            if be.is_running():
                return
        pat = re.compile(re.escape(domain_name) + r"(\.\d+)?\.sock")
        for p in self.agent_sock_dir.glob(f"{domain_name}*.sock"):
            if pat.fullmatch(p.name):
                p.unlink(missing_ok=True)

    # --- helpers ----------------------------------------------------------
    _catalog_cache: tuple[tuple, Catalog] | None = None

    def catalog(self) -> Catalog:
        """The parsed catalog, re-read only when catalog.yaml or a work catalog changes
        (instance_view asks for it ~8 times per VM on every poll)."""
        path = self.config.catalog_path
        work_dir = self.config.work_catalog_dir
        stamp = tuple(
            (str(p), os.stat(p).st_mtime_ns) for p in (path, *work_catalog_files(work_dir))
        )
        c = self._catalog_cache
        if c is None or c[0] != stamp:
            c = self._catalog_cache = (stamp, load_catalog(path, work_dir))
        return c[1]

    def _libvirt_states(self) -> dict[str, str] | None:
        """domain name -> state from ONE ``virsh list --all`` (the per-instance ``domstate``
        is a process spawn per VM per poll). None when virsh is unavailable."""
        try:
            p = subprocess.run(
                ["virsh", "-c", self.config.libvirt_uri, "list", "--all"],
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "LC_ALL": "C", "LANG": "C"},
            )
        except Exception:
            return None
        if p.returncode != 0:
            return None
        states = {}
        for line in p.stdout.splitlines()[2:]:  # header + rule, then " Id  Name  State"
            parts = line.split(None, 2)
            if len(parts) == 3:
                states[parts[1]] = parts[2].strip()
        return states

    def q800_dir(self, domain_name: str) -> Path:
        """Per-instance dir of a q800 (process-backend) instance: definition, PRAM overlay,
        QMP/serial sockets, qemu.log. Its presence is what marks a domain as q800."""
        return Path(self.config.state_dir) / "q800" / domain_name

    def process_dir(self, domain_name: str) -> Path:
        return Path(self.config.state_dir) / "process" / domain_name

    def _is_process(self, inst) -> bool:
        return (self.process_dir(inst.domain_name) / "process.json").exists()

    def _undefine_backend(self, be) -> None:
        if isinstance(be, ProcessBackend):
            if be.is_running():
                raise BackendError("stop the process before removing its instance directory")
            shutil.rmtree(be.instance_dir)
        else:
            be.undefine()

    def backend(self, domain_name: str) -> Any:
        """LibvirtBackend, or a process backend selected by its persisted definition.
        Q800Backend handles m68k (libvirt refuses it, research/70c §7.1); ProcessBackend
        handles process.json. All satisfy VMBackend."""
        pdir = self.process_dir(domain_name)
        if (pdir / "process.json").exists():
            return ProcessBackend(domain_name, instance_dir=pdir)
        qdir = self.q800_dir(domain_name)
        if (qdir / "instance.json").exists():
            return Q800Backend(domain_name, instance_dir=qdir, settings=self.mac_settings)
        return LibvirtBackend(domain_name, uri=self.config.libvirt_uri)

    def _is_q800(self, inst) -> bool:
        return (self.q800_dir(inst.domain_name) / "instance.json").exists()

    def _is_mac68k(self, inst) -> bool:
        """68k classic Mac (System 7, rvmc-agent-68k): no interpreter, no shell."""
        try:
            arch = (self.catalog().get(inst.base_id).hw.arch or "").lower()
        except Exception:
            return False
        return arch in ("m68k", "68k")

    def _be(self, instance_id: str):
        inst = self.registry.get_instance(instance_id)
        return inst, self.backend(inst.domain_name)

    def _set_token(self, inst: VMInstance, be: Any) -> str | None:
        vnc = be.vnc_endpoint()
        if not vnc:
            return None
        gain = (
            1.0
            if isinstance(be, ProcessBackend)
            else getattr(self._guest_module(inst), "abs_pointer_gain", 1.0)
        )
        if gain != 1.0:
            # noVNC pointer events must land where the user clicks: route the screen
            # token through a relay that divides the guest's tablet gain out (Tiger).
            vnc = ("unix_socket", str(self._gain_relay(inst.id, tuple(vnc), gain).path))
        return self.vnc.set_token(inst.id, vnc[0], vnc[1])

    def _gain_relay(self, iid: str, upstream, gain: float):
        from .vnc_gain_relay import GainRelay
        from .vnc_input import RfbPointer

        def fb_size(ep):
            with RfbPointer(ep[0], ep[1]) as p:
                return p.width, p.height

        with self._gain_relays_lock:
            r = self._gain_relays.get(iid)
            if r is None or r.gain != gain:
                if r:
                    r.close()
                d = Path(self.config.state_dir) / "vnc-relay"
                d.mkdir(parents=True, exist_ok=True)
                # ponytail: relays live until rvmc restarts (one idle unix socket per
                # Tiger instance ever viewed); close on instance delete if that matters.
                r = self._gain_relays[iid] = GainRelay(d / f"{iid}.sock", upstream, gain, fb_size)
            r.upstream = upstream  # a restart can move the VNC port
            return r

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
        # API tokens first, fail-closed: a re-created pid must not inherit them.
        revoked_tokens = self.mcp_access_tokens.revoke_project(pid)
        self.registry.delete_project(pid)

        # Authentik: delete the proj-<pid>(-admin) groups. Best-effort, but a failure is
        # surfaced in the result so a leftover group is visible, not silent.
        authentik_res: dict
        try:
            from .authentik import client_from_config

            authentik_res = client_from_config(self.config).remove_project_access(pid)
        except Exception as e:
            authentik_res = {"ok": False, "reason": "exception", "detail": str(e)}
        # unconfigured (local mode) is not a cleanup failure
        authentik_failed = not authentik_res.get("ok") and (
            authentik_res.get("reason") != "authentik-not-configured"
        )
        if authentik_failed:
            log.warning("authentik remove_project_access(%s) during delete: %s", pid, authentik_res)

        # OWUI: drop the VMCTL_<PID> tool-server (restart so it disappears live).
        try:
            self.owui.unregister_project(pid, restart=True)
        except Exception as e:
            log.warning("owui unregister_project(%s) during delete: %s", pid, e)

        # wbc gateway stack: up whenever the project needs a gateway (plugin present OR
        # archiving on), so tear it down on that condition — not just archiving.
        # On purge we also drop its redis cache volume. Best-effort, but a failure is
        # surfaced in the result (leftover container/net/route), like Authentik below.
        # The compose file is the trace of a stack that was ever brought up: a project that
        # no longer needs a gateway (wbc off, global shim no longer counted) may still run one.
        wbc_res: dict = {"ok": True}
        try:
            if self.wbc.gateway_needed(pid) or self.wbc._compose_file(pid).exists():
                wbc_res = self.wbc.down(pid, purge=purge)
        except Exception as e:
            wbc_res = {"ok": False, "error": str(e)}
        if not wbc_res.get("ok"):
            log.warning("wbc.down(%s) during delete: %s", pid, wbc_res)
        self.transparent.clear_project(pid)  # tag-keyed; never raises
        try:
            self.wbc.forget(pid)
        except Exception as e:
            log.warning("wbc.forget(%s) during delete: %s", pid, e)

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
                        # Not plain rmtree: a promoted bundle on this drive is sealed read-only,
                        # and rmtree cannot unlink out of a 0555 directory — it would leave the
                        # bundle behind and report a warning instead of a purged drive.
                        promotion.remove_sealed_tree(path)
                        purged.append(label)
                except Exception as e:
                    log.warning("purge %s dir for %s failed: %s", label, pid, e)

        self._audit(
            by, "delete_project", pid, purge=purge, purged=purged, revoked_tokens=revoked_tokens
        )
        out = {
            "deleted": pid,
            "purged": purge,
            "purged_dirs": purged,
            "revoked_tokens": revoked_tokens,
        }
        if authentik_failed:
            out["authentik_cleanup_failed"] = authentik_res
        if not wbc_res.get("ok"):
            out["wbc_cleanup_failed"] = wbc_res
        return out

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
        result["transparent"] = self.transparent.clear_project(project_id)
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
            if dyn and dyn.exists():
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
    def _is_local_front_door(self, client_ip: str) -> bool:
        """True for the host's own callers: loopback, and any project gateway address (the
        transparent door relays a guest's request from the gateway it listens on). These are
        the only sources allowed to reach a project gateway without being on that project's
        net; each carries its own trust gate (the router's X-RVMC-Pid hint origin check)."""
        if client_ip in ("127.0.0.1", "::1", "localhost"):
            return True
        return self.libvirt_nets.gateway_to_pid().get(client_ip) is not None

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
                if src_pid != pid and not self._is_local_front_door(client_ip):
                    # A source that resolves to a DIFFERENT project fails closed — and so does
                    # one that resolves to NO project. The old check only rejected the first,
                    # which left the legacy shared bridge wide open: a virbr0 guest
                    # (192.168.122.x is on no project net, so src_pid is None) could dial a
                    # foreign project gateway on the router/transparent port — which the
                    # firewall explicitly accepts from virbr0 — and be served that project's
                    # plugin and archive responses. Only the host itself (the transparent relay
                    # dialing out from the gateway address, loopback) is exempt.
                    return None
                return pid
        return self._ip_resolver.resolve(client_ip)

    _process_clone_lock = threading.Lock()

    def _process_display(self) -> tuple[int, int]:
        # Stopped instances keep their endpoints so a later start cannot collide.
        specs = [
            ProcessSpec.model_validate_json(p.read_text())
            for p in (Path(self.config.state_dir) / "process").glob("*/process.json")
        ]
        displays = {spec.display.split(".")[0] for spec in specs}
        ports = {spec.vnc_port for spec in specs}
        for display in range(80, 1000):
            port = 5900 + display
            if f":{display}" in displays or port in ports:
                continue
            if (
                Path(f"/tmp/.X11-unix/X{display}").exists()
                or Path(f"/tmp/.X{display}-lock").exists()
            ):
                continue
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
            return display, port
        raise RuntimeError("no free process display/VNC port")

    # --- instance lifecycle ----------------------------------------------
    def start_instance(self, project_id: str, base_id: str) -> VMInstance:
        if project_id not in self.registry.projects:
            raise KeyError(f"project {project_id!r} does not exist")
        base = self.catalog().get(base_id)
        iid = self._fresh_iid()
        domain = f"rvmc-{project_id}-{iid}"
        kind = resolve_backend_kind(base)
        if kind == PROCESS:
            with self._process_clone_lock:
                display, port = self._process_display()
                pdir = self.process_dir(domain)
                spec_path = self.registry.xml_dir / f"{domain}.process.json"
                if pdir.exists() or spec_path.exists():
                    raise RuntimeError(f"process instance already exists: {domain}")
                try:
                    overlay, xml = clone_process(
                        base,
                        catalog_dir=self.config.catalog_path.parent,
                        domain_name=domain,
                        instance_dir=pdir,
                        display_num=display,
                        vnc_port=port,
                        spec_dir=self.registry.xml_dir,
                    )
                    be: Any = ProcessBackend(domain, instance_dir=pdir)
                except Exception:
                    shutil.rmtree(pdir, ignore_errors=True)
                    spec_path.unlink(missing_ok=True)
                    raise
        elif kind == Q800:
            # q800 process backend: thin disk overlay + per-instance PRAM overlay + a JSON
            # definition in place of the domain XML (stored at xml_path, so destroy/rollback
            # below clean it like any other clone).
            # SLiRP user-net inside the base's pinned emulator container (hw.emulator_image_id):
            # VNC/QMP/agent are unix sockets in the instance dir, no libvirt net.
            try:
                overlay, xml = clone_q800(
                    base,
                    catalog_dir=self.config.catalog_path.parent,
                    domain_name=domain,
                    overlays_dir=self.registry.overlays_dir,
                    spec_dir=self.registry.xml_dir,
                    instance_dir=self.q800_dir(domain),
                    qemu_img=self.mac_settings.qemu_img_bin,
                    settings=self.mac_settings,
                )
            except Exception:
                shutil.rmtree(self.q800_dir(domain), ignore_errors=True)
                with contextlib.suppress(FileNotFoundError):
                    (self.registry.overlays_dir / f"{domain}.qcow2").unlink()
                raise
            be = Q800Backend(domain, instance_dir=self.q800_dir(domain), settings=self.mac_settings)
        else:
            # Net-isolation (task #23): when on, the guest joins its project's OWN isolated
            # libvirt net (created here if absent) so it can never reach another project's
            # guests; otherwise it stays on the shared `network`. The net name is the only
            # per-project plumbing clone_base needs — the rest of the topology is derived.
            network = self.config.network
            if getattr(self.config, "per_project_net", False):
                network = self._project_network(project_id)
            overlay, xml = self._clone_libvirt(
                base,
                domain,
                network,
                ppc_bridge=self._ppc_bridge(project_id) if base.hw.arch == "ppc" else "",
            )
            be = self.backend(domain)
        # Roll back on a failed define/start: nothing is registered yet, so a defined
        # domain or the on-disk overlay/xml would otherwise be orphaned (invisible to
        # delete_project's registry-driven reaping).
        try:
            if not isinstance(be, ProcessBackend):
                be.define(str(xml))
            self._default_audio(iid, be, base)  # hw.sound: browser audio from the first boot
            be.start()
        except Exception:
            if isinstance(be, ProcessBackend):
                be.stop()
            with contextlib.suppress(Exception):
                self._undefine_backend(be)
            with contextlib.suppress(FileNotFoundError):
                Path(overlay).unlink()
            with contextlib.suppress(FileNotFoundError):
                Path(xml).unlink()
            self._unlink_aux_overlays(domain)
            self._unlink_agent_socks(domain, be)
            raise
        return self._register_started(project_id, base_id, iid, domain, overlay, xml, be)

    def _project_network(self, pid: str) -> str:
        """The project's isolated libvirt net (created if absent) WITH its vmctl.local record.
        webstore.ensure_dns only covers the nets active at rvmc start, so a net created later
        had no record and a gateway-less guest could not resolve vmctl.local."""
        pn = self.libvirt_nets.ensure(pid)
        if self.webstore.enabled:
            self.webstore._ensure_dns_on(self.config.libvirt_uri, pn.name, pn.gateway)
        return pn.name

    def _ppc_bridge(self, pid: str) -> str:
        """Host bridge a ppc/mac99 raw tap joins: the project's isolated bridge (rvmc-p<idx>0,
        same net its x86 guests use) under per-project nets, else the shared mac9 bridge.
        vmctl_core makes the tap a bridge-isolated port, so ppc clones in the SAME project
        don't see each other either (Bonjour computer-name conflict modal)."""
        if getattr(self.config, "per_project_net", False):
            return self.libvirt_nets.ensure(pid).bridge
        return str(getattr(self.config, "mac9_net_bridge", "virbr0"))

    def _replumb_ppc_tap(self, inst, be) -> None:
        """Before a power start: (re)create a STOPPED ppc domain's host tap on its project
        bridge, isolated. Idempotent no-op when already right; moves a pre-isolation tap off
        virbr0; recreates a tap lost to a host reboot. Never touches a running domain's tap."""
        if isinstance(be, (Q800Backend, ProcessBackend)) or be.is_running():
            return
        try:
            if self.catalog().get(inst.base_id).hw.arch != "ppc":
                return
        except Exception:
            return
        create_ppc_tap(ppc_tap_name(inst.domain_name), bridge=self._ppc_bridge(inst.project_id))

    def _clone_libvirt(self, base, domain: str, network: str, *, ppc_bridge: str = ""):
        return clone_base(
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
            ppc_bridge=ppc_bridge or "virbr0",
        )

    def _fresh_iid(self) -> str:
        """A 6-hex instance id no project holds yet. The id space is 16.7M, so a repeat is
        rare but real (~0.1% at 200 instances) and the registry would silently overwrite the
        older record, orphaning its running domain: draw again once, then fail loudly."""
        for _ in range(2):
            iid = uuid.uuid4().hex[:6]
            if not self._iid_in_use(iid):
                return iid
        raise RuntimeError(f"instance id {iid!r} already in use after a retry")

    def _iid_in_use(self, iid: str) -> bool:
        return any(iid in p.instances for p in self.registry.projects.values())

    def _register_started(self, project_id, base_id, iid, domain, overlay, xml, be) -> VMInstance:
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
            if self._iid_in_use(iid):  # a concurrent start drew the same id meanwhile
                raise RuntimeError(f"instance id {iid!r} already in use")
            self.registry.add_instance(inst)
            if isinstance(be, ProcessBackend):
                self._after_start(inst, be)
        except Exception:
            if isinstance(be, ProcessBackend):
                with contextlib.suppress(Exception):
                    if self.registry.get_instance(iid).domain_name == domain:
                        self.registry.remove_instance(iid)
                with contextlib.suppress(Exception):
                    self.vnc.clear_token(iid)
            with contextlib.suppress(Exception):
                be.stop()
            with contextlib.suppress(Exception):
                self._undefine_backend(be)
            with contextlib.suppress(FileNotFoundError):
                Path(overlay).unlink()
            with contextlib.suppress(FileNotFoundError):
                Path(xml).unlink()
            self._unlink_aux_overlays(domain)
            self._unlink_agent_socks(domain, be)
            raise
        # token + wbc auto-config once the agent answers (background), on the INITIAL boot too.
        if not isinstance(be, ProcessBackend):
            self._after_start(inst, be)
        return inst

    def _forget_agent_handshake(self, inst) -> None:
        """Close pooled streams so the next boot negotiates a fresh hello."""
        with self._agent_clients_lock:
            for key in list(self._agent_clients):
                if key[0] == inst.id:
                    self._agent_clients.pop(key).transport.close()
            self._agent_hellos.pop(inst.id, None)
        self._guest_ip_cache.pop(inst.domain_name, None)

    def _graceful_stop(self, inst, be) -> dict:
        """Stop the guest the way its OS wants (agent command, else ACPI), wait bounded, then hard
        power-off as fallback. Returns {path, seconds} for the audit."""
        t0 = time.monotonic()
        extra: dict = {}

        def done(path: str) -> dict:
            return {"path": path, "seconds": round(time.monotonic() - t0, 1), **extra}

        if not be.is_running():
            return done("already_off")
        if isinstance(be, ProcessBackend):
            be.stop()
            return done("process")
        halts = self._base_os(inst).startswith("windows-98")
        budget = 20.0 if halts else float(getattr(self.config, "graceful_stop_timeout", 90.0))
        path = "acpi"
        try:
            self.guest_call(inst.id, "shutdown", _timeout=self._probe_budget(inst))
            path = "agent"
        except (AgentError, OSError, RuntimeError, ValueError) as e:
            extra["agent_error"] = str(e)[:200]
        if path == "acpi":
            be.shutdown()
        while time.monotonic() - t0 < budget:
            if not be.is_running():
                return done(path)
            time.sleep(1)
        be.stop()
        return done(
            f"{path}_halt_poweroff"
            if halts and path.startswith("agent")
            else f"{path}_timeout_poweroff"
        )

    def _stop(self, inst, be, *, force: bool, by: str) -> dict:
        """power stop / restart / CLI stop: graceful unless force (the old instant destroy)."""
        if force:
            t0 = time.monotonic()
            be.stop()
            res = {"path": "force", "seconds": round(time.monotonic() - t0, 1)}
        else:
            res = self._graceful_stop(inst, be)
        self._forget_agent_handshake(inst)
        self.agent_health.forget(inst.id)
        self.work_health.forget(inst.id)
        self._audit(by, "power_stop", inst.id, **res)
        return res

    def power_action(
        self, instance_id: str, action: str, *, force: bool = False, by: str = "system"
    ) -> dict | None:
        """Returns the stop result {path, seconds} for stop/restart, else None."""
        if action not in POWER_ACTIONS:
            raise ValueError(f"unknown power action {action!r}")
        inst, be = self._be(instance_id)
        self._forget_agent_handshake(inst)  # a power cycle may swap the agent version
        self.work_health.forget(inst.id)
        self._guest_ip_cache.pop(inst.domain_name, None)  # a power cycle may bring a new lease
        res = None
        if action == "start":
            self._audio_prestart(inst, be)
            self._replumb_ppc_tap(inst, be)
            be.start()
            self._after_start(inst, be)
        elif action == "stop":
            res = self._stop(inst, be, force=force, by=by)
            self._stop_media(inst.id)  # periodic screenshots + recorder die with the VM
            self.vnc.clear_token(inst.id)
            self._wbc_autoconfig_tokens.pop(inst.id, None)  # ends pending wbc auto-config
        elif action == "shutdown":
            try:
                self.guest_call(inst.id, "shutdown", _timeout=self._probe_budget(inst))
            except (AgentError, OSError, RuntimeError, ValueError):
                be.shutdown()
            self._wbc_autoconfig_tokens.pop(inst.id, None)  # ends pending wbc auto-config
        elif action == "restart":
            # graceful stop + cold start (a warm reboot hangs 98 / Mac OS 9 under QEMU and
            # no-ops on guests that ignore ACPI); force = the old instant power-cycle.
            res = self._stop(inst, be, force=force, by=by)
            self._wbc_autoconfig_tokens.pop(inst.id, None)  # ends pending wbc auto-config
            self._audio_prestart(inst, be)
            self._replumb_ppc_tap(inst, be)
            be.start()
            self._after_start(inst, be)  # same post-start path as power start (wbc auto-config)
        elif action == "reset":
            be.reset()
        return res

    def send_key(self, instance_id: str, keys: list[str]) -> None:
        _, be = self._be(instance_id)
        be.send_key(keys)

    # --- in-guest agent (agentbox) ---------------------------------------
    def _agent_tcp_port(self) -> int:
        return int(getattr(self.config, "agent_tcp_port", 9009))

    GUEST_IP_TTL = 30.0

    def _guest_ip_cached(self, domain_name: str) -> str | None:
        """guest_ip() of a legacy-TCP domain, served from the cache for GUEST_IP_TTL seconds
        (every miss costs a virsh spawn); a None lease is never cached."""
        hit = self._guest_ip_cache.get(domain_name)
        if hit is not None and time.monotonic() - hit[1] < self.GUEST_IP_TTL:
            return hit[0]
        ip = self.backend(domain_name).guest_ip()
        if ip:
            self._guest_ip_cache[domain_name] = (ip, time.monotonic())
        return ip

    def _agent_endpoint(self, inst):
        """Use backend sockets, libvirt vioser, or the guest's TCP listener."""
        if self._is_process(inst):
            raise CapabilityUnsupported("process instances have no guest agent")
        be = self.backend(inst.domain_name)
        if isinstance(be, Q800Backend):
            endpoint = be.agent_endpoint()
            if endpoint is None:
                raise RuntimeError("agent unreachable: backend has no endpoint")
            host, port = endpoint
            return str(port) if host == "unix_socket" else (host, self._agent_tcp_port())
        if hasattr(be, "agent_sock_path"):
            return str(be.agent_sock_path)
        if _uses_vioser(self, inst):
            return str(self.agent_sock_path(inst.domain_name))
        ip = self._guest_ip_cached(inst.domain_name)
        if not ip:
            raise RuntimeError("agent unreachable: no vioser channel or guest IP")
        return (ip, self._agent_tcp_port())

    def _transport_name(self, inst) -> str:
        if self._is_process(inst):
            return "none"
        if self._is_q800(inst):
            return "q800"
        if isinstance(self.backend(inst.domain_name), (BasiliskIIBackend, SheepShaverBackend)):
            return "serial"
        return "vioser" if _uses_vioser(self, inst) else "tcp"

    # Deadline for a hello probe / the agent-side shutdown command: (os-label prefix,
    # seconds). First prefix match wins; the emulated PPC/68k tiers answer slowly.
    _PROBE_BUDGETS: ClassVar[tuple[tuple[str, float], ...]] = (
        ("mac", 30.0),
        ("system-", 30.0),
    )

    def _probe_budget(self, inst) -> float:
        os_ = self._base_os(inst)
        return next((t for pre, t in self._PROBE_BUDGETS if os_.startswith(pre)), 10.0)

    # Heartbeat ping deadline and the round trip above which a live agent counts as "slow":
    # (os-label prefix, timeout s, slow ms). First prefix match wins, else _PING_DEFAULT. The
    # emulated PPC/68k tiers answer a ping in seconds while the work hogs the guest CPU (Tiger
    # 2026-11-01: 4.8-17 s at nice 0), so 4 s marked live agents as unreachable.
    _PING_BUDGETS: ClassVar[tuple[tuple[str, float, float], ...]] = (
        ("mac", 15.0, 3000.0),
        ("system-", 15.0, 3000.0),
    )
    _PING_DEFAULT: ClassVar[tuple[float, float]] = (4.0, 1000.0)
    # guest_status's own fresh ping stays short, so GET /guest never waits a slow tier's deadline
    _STATUS_PING_TIMEOUT: ClassVar[float] = 4.0

    def _ping_budget(self, inst) -> tuple[float, float]:
        """``(ping timeout s, slow threshold ms)`` for the instance's guest OS."""
        os_ = self._base_os(inst)
        return next(
            ((t, slow) for pre, t, slow in self._PING_BUDGETS if os_.startswith(pre)),
            self._PING_DEFAULT,
        )

    def _agent_state(self, inst, hb: dict | None) -> str:
        """``ok`` / ``slow`` / ``unreachable`` from a heartbeat record. Unreachable: never
        answered, or ``agent_unreachable_misses`` misses in a row. Slow: answering, but with
        1..N-1 misses since the last answer or a round trip above the per-OS threshold."""
        if not hb or hb["last_ok"] is None:
            return "unreachable"
        if hb["misses"] >= max(1, int(getattr(self.config, "agent_unreachable_misses", 3))):
            return "unreachable"
        if hb["misses"] or (hb["rtt_ms"] or 0.0) > self._ping_budget(inst)[1]:
            return "slow"
        return "ok"

    def _agent_ping(self, inst, *, timeout: float | None = None) -> float:
        t0 = time.monotonic()
        self.guest_call(inst.id, "ping", _timeout=timeout or self._ping_budget(inst)[0])
        return (time.monotonic() - t0) * 1000

    def _heartbeat_pass(self) -> None:
        """Refresh agent heartbeats and configured process probes. The pings
        run concurrently: a silent slow-tier guest holds only its own worker for its per-OS
        deadline, so one pass takes the longest single ping, not the sum."""
        from concurrent.futures import ThreadPoolExecutor

        instances = self.registry.list_instances()
        states = (
            (self._libvirt_states() or {})
            if any(not self._is_process(i) for i in instances)
            else {}
        )
        running = []
        for inst in instances:
            if self._is_process(inst):
                self.agent_health.forget(inst.id)
                if self.backend(inst.domain_name).spec.probe is not None:
                    running.append(inst)
                continue
            be = self.backend(inst.domain_name)
            if isinstance(be, (Q800Backend, BasiliskIIBackend, SheepShaverBackend)):
                up = be.is_running()
            else:
                up = states.get(inst.domain_name) == "running"
            if up:
                running.append(inst)
            else:
                self._forget_agent_handshake(inst)
                self.agent_health.forget(inst.id)
        if running:
            with ThreadPoolExecutor(min(16, len(running)), thread_name_prefix="agent-hb") as ex:
                list(ex.map(self._heartbeat_one, running))

    def _heartbeat_one(self, inst) -> None:
        if self._is_process(inst):
            self.work_health.poll(inst.id, self.backend(inst.domain_name))
            return
        with contextlib.suppress(Exception):
            self._agent_ping(inst)

    def work_status(self, instance_id: str) -> dict:
        """Latest process probe detail; reads never advance the liveness baseline."""
        inst, be = self._be(instance_id)
        if not self._is_process(inst) or be.spec.probe is None:
            raise CapabilityUnsupported("this instance has no work probe")
        return self.work_health.view(inst.id, running=be.is_running())

    def start_heartbeat(self) -> threading.Thread | None:
        """Background heartbeat thread (config agent_heartbeat_interval; 0 = off)."""
        interval = float(getattr(self.config, "agent_heartbeat_interval", 10.0))
        if interval <= 0:
            return None

        def _run() -> None:
            import logging

            delay = interval
            while not self._heartbeat_stop.wait(delay):
                started = time.monotonic()
                try:
                    self._heartbeat_pass()
                except Exception:
                    logging.getLogger(__name__).exception("agent heartbeat pass failed")
                delay = max(0.0, interval - (time.monotonic() - started))

        t = threading.Thread(target=_run, name="agent-heartbeat", daemon=True)
        t.start()
        return t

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

    def _agent_client(
        self, inst, tool: str = "hello", *, endpoint: str | tuple[str, int] | None = None
    ) -> AgentClient:
        from .guest_bridge import resolve_lane_endpoint

        if endpoint is None:
            endpoint = self._agent_endpoint(inst)
            if not isinstance(endpoint, tuple):
                endpoint = str(resolve_lane_endpoint(endpoint, tool))
        if not isinstance(endpoint, tuple):
            endpoint = str(Path(endpoint).resolve())
        key = (inst.id, str(endpoint))
        with self._agent_clients_lock:
            client = self._agent_clients.get(key)
            if client is None:
                transport = (
                    TCPTransport(*endpoint, pool_size=4)
                    if isinstance(endpoint, tuple)
                    else UnixTransport(endpoint, policy="per_call", pool_size=1)
                )
                client = AgentClient(
                    transport,
                    retries=max(0, int(self.config.guest_call_max_attempts) - 1),
                    retry_delay=float(self.config.guest_call_retry_backoff),
                )
                self._agent_clients[key] = client
            return client

    def guest_call(
        self,
        instance_id: str,
        tool: str,
        args: Arguments | None = None,
        payload: bytes | None = None,
        *,
        _timeout: float = 30.0,
        **kwargs,
    ) -> Reply:
        """Call the VA1 catalog directly. AgentClient owns negotiation and safe retries."""
        inst = self.registry.get_instance(instance_id)
        if self._is_process(inst):
            raise CapabilityUnsupported("process instances have no guest agent")
        arguments = dict(args or {})
        arguments.update(kwargs)
        timeout_value = arguments.pop("timeout", _timeout)
        if not isinstance(timeout_value, (str, int, float)):
            raise ValueError("timeout must be numeric")
        timeout = float(timeout_value)
        with self._agent_session(instance_id, tool, timeout) as (client, hello):
            return (
                Reply(hello.kv, "-", None)
                if tool == "hello"
                else client.call(
                    tool, arguments, payload, "raw" if payload is not None else "-", timeout
                )
            )

    def _agent_capture_lock(self, instance_id: str) -> threading.Lock:
        # The guest retains only its most recent capture, across every transport.
        with self._agent_clients_lock:
            return self._agent_capture_locks.setdefault(instance_id, threading.Lock())

    @contextlib.contextmanager
    def _agent_session(
        self, instance_id: str, tool: str, timeout: float = 30.0
    ) -> Iterator[tuple[AgentClient, Hello]]:
        inst = self.registry.get_instance(instance_id)
        t0 = time.monotonic()
        lock = (
            self._agent_capture_lock(instance_id)
            if tool == "screenshot"
            else contextlib.nullcontext()
        )
        try:
            with lock:
                client = self._agent_client(inst, tool)
                hello = client.hello(timeout=timeout)
                self._agent_hellos[instance_id] = hello.kv
                yield client, hello
        except AgentError:
            self.agent_health.ok(
                instance_id,
                (time.monotonic() - t0) * 1000,
                self._agent_hellos.get(instance_id, {}).get("version"),
            )
            raise
        except (OSError, _va1.FrameError, ProtocolError, RuntimeError):
            self.agent_health.miss(instance_id)
            self._guest_ip_cache.pop(inst.domain_name, None)
            raise
        self.agent_health.ok(instance_id, (time.monotonic() - t0) * 1000, hello.kv["version"])

    def guest_conformance(self, instance_id: str, scratch: str | None = None):
        """Run VA1 checks, using a distinct port or TCP for cross-stream checks."""
        from vmctl_core.agentwire.conformance import run

        from .guest_bridge import resolve_lane_endpoint

        inst = self.require_cap(instance_id, Capability.AGENT)
        client = self._agent_client(inst)
        second = None
        if isinstance(client.transport, UnixTransport) and isinstance(
            self.backend(inst.domain_name), LibvirtBackend
        ):
            primary = Path(client.transport.path).resolve()
            lane = resolve_lane_endpoint(self.agent_sock_path(inst.domain_name), "screenshot")
            if lane.resolve() != primary:
                second = self._agent_client(inst, endpoint=str(lane))
            else:
                ip = self._guest_ip_cached(inst.domain_name)
                if ip:
                    second = self._agent_client(inst, endpoint=(ip, self._agent_tcp_port()))
        # Conformance takes screenshots too; it must not replace an in-flight capture.
        with self._agent_capture_lock(instance_id):
            return run(client, scratch, second=second)

    def resolve_domain_by_ip(self, ip: str) -> str | None:
        """Map a guest's SOURCE IP to its libvirt domain (the transparent intercept's identity).
        Each guest has a distinct IP on its isolated project net, so a guest can only present its
        OWN IP (the isolation is the boundary). Briefly cached (one guest_ip() virsh call per
        instance is too slow per request): the same ip -> instance table the guest web store
        resolves projects from."""
        return self._ip_resolver.domain_for(ip) if ip else None

    def _is_mac9(self, inst) -> bool:
        return self._base_os(inst).startswith(("mac-os-9", "macos9", "system-7", "system-8"))

    def guest_status(self, instance_id: str, *, probe: bool = False) -> dict:
        """Report heartbeat and hello metadata; probe requests a live ping."""
        inst = self.registry.get_instance(instance_id)
        be = self.backend(inst.domain_name)
        vm = be.state()
        if isinstance(be, ProcessBackend):
            return {
                "available": False,
                "reachable": False,
                "state": "unavailable",
                "transport": "none",
                "vm": vm,
                "link": {"kind": "none"},
                "heartbeat": None,
                "detail": "process instances have no guest agent",
            }
        hb = self.agent_health.view(instance_id)
        if hb is not None:
            hb["fresh"] = False
        state = self._agent_state(inst, hb)
        out: dict[str, Any] = {
            "reachable": state != "unreachable",
            "state": state,
            "transport": self._transport_name(inst),
            "vm": vm,
            "link": self._agent_link(inst, be),
            "heartbeat": hb,
        }
        out["wire"] = self._agent_hellos.get(instance_id)
        if probe:
            t0 = time.monotonic()
            try:
                self.guest_call(instance_id, "ping", _timeout=self._probe_budget(inst))
                out["info"] = self._agent_hellos[instance_id]
                out["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
                out["reachable"] = True
                fresh = self.agent_health.view(instance_id)
                if fresh is not None:
                    fresh["fresh"] = True
                out["heartbeat"] = fresh
                out["wire"] = self._agent_hellos[instance_id]
                out["state"] = self._agent_state(inst, fresh)
            except (AgentError, OSError, RuntimeError, ValueError) as e:
                out["reachable"] = False
                out["state"] = "unreachable"
                out["detail"] = str(e)
        return out

    def _agent_link(self, inst, be) -> dict:
        """The host end of the agent transport: the vioser channel state libvirt reports
        (connected/disconnected/absent), or a direct TCP/backend socket."""
        transport = self._transport_name(inst)
        if transport == "tcp":
            return {"kind": "tcp"}
        if transport != "vioser":
            return {"kind": transport}
        channel = "absent"
        with contextlib.suppress(Exception):
            root = ET.fromstring(be.dumpxml())
            for t in root.findall("./devices/channel/target"):
                if t.get("name") == "de.zkm.rvmc.agent.0":
                    channel = t.get("state") or "unknown"
        return {"kind": "vioser", "channel": channel}

    def guest_screenshot(self, instance_id: str) -> tuple[bytes, str]:
        self.require_cap(instance_id, Capability.AGENT)
        with self._agent_session(instance_id, "screenshot") as (client, _):
            fmt, _, _, data = client.screenshot(format="png")
        fmt = fmt.lower()
        if fmt == "bmp":
            from .guest_bridge import bmp_to_png

            return bmp_to_png(data), "image/png"
        return data, "image/" + ("jpeg" if fmt == "jpg" else fmt)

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
            instance_id,
            "run_script",
            lang="python",
            _timeout=_timeout,
            code=code,
            timeout=int(_timeout),
        ).kv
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

    def _require_libvirt_xml(self, instance_id: str) -> None:
        if self._is_process(self.registry.get_instance(instance_id)):
            raise CapabilityUnsupported("process instances have no domain XML; use process.json")
        if self._is_q800(self.registry.get_instance(instance_id)):
            raise CapabilityUnsupported(
                "q800 runs as a QEMU process (libvirt refuses m68k domains): there is no "
                "domain XML. Memory is editable via the hardware/settings API."
            )

    def get_xml(self, instance_id: str) -> str:
        self._require_libvirt_xml(instance_id)
        _, be = self._be(instance_id)
        return be.dumpxml()

    def set_xml(self, instance_id: str, xml: str, by: str = "?") -> None:
        self._require_libvirt_xml(instance_id)
        inst, be = self._be(instance_id)
        self._xml_backup(inst.domain_name).write_text(be.dumpxml())  # last-known-good
        be.define_xml(xml)
        self._audit(by, "set_xml", instance_id)

    def revert_xml(self, instance_id: str, by: str = "?") -> None:
        self._require_libvirt_xml(instance_id)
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

    def instance_view(self, inst: VMInstance, states: dict[str, str] | None = None) -> dict:
        """``states`` is the ``_libvirt_states()`` table a list call shares across its
        instances; without it the backend is asked directly."""
        be = self.backend(inst.domain_name)
        if states is not None and isinstance(be, LibvirtBackend):
            state = states.get(inst.domain_name, "undefined")
        else:
            state = be.state()
        vnc = be.vnc_endpoint() if state == "running" else None  # no display to ask otherwise
        caps = self.guest_caps(inst).as_list()
        hb = self.agent_health.view(inst.id) if state == "running" and "agent" in caps else None
        work = (
            self.work_health.view(inst.id, running=state == "running")
            if self._is_process(inst) and be.spec.probe is not None
            else None
        )
        return {
            "id": inst.id,
            "name": inst.name,
            "project": inst.project_id,
            "base": inst.base_id,
            "domain": inst.domain_name,
            "state": state,
            "vnc": f"{vnc[0]}:{vnc[1]}" if vnc else None,
            "capturing": self.monitor.is_capturing(inst.id),
            "created_at": inst.created_at,
            # research/32: per-guest-OS capability gating for the UI. `os` is the
            # catalog label; `capabilities` is the resolved set (module ∩ agent);
            # `log_sources` is the log-viewer's source list for this OS.
            "os": self._base_os(inst),
            "guest_os": self._guest_module(inst).display_name,
            "capabilities": caps,
            "log_sources": self.guest_log_sources(inst),
            "agent_runtime": self.guest_agent_runtime(inst),
            # heartbeat verdict from the store (no guest round trip): ok/slow/unreachable,
            # None while stopped, agentless or not yet polled
            "agent": None if hb is None else self._agent_state(inst, hb),
            "work": (
                {key: work[key] for key in ("alive", "reason", "counter", "missing", "checked_at")}
                if work is not None
                else None
            ),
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
        instances = self.registry.list_instances(project_id)
        states = self._libvirt_states() if any(not self._is_process(i) for i in instances) else {}
        return [self.instance_view(i, states) for i in instances]

    def stop_instance(self, instance_id: str, *, force: bool = False, by: str = "system") -> dict:
        inst, be = self._be(instance_id)
        res = self._stop(inst, be, force=force, by=by)
        self._stop_media(inst.id)  # periodic screenshots + recorder die with the VM
        self.vnc.clear_token(inst.id)
        self._wbc_autoconfig_tokens.pop(inst.id, None)  # ends pending wbc auto-config
        return res

    def _unlink_aux_overlays(self, domain_name: str) -> None:
        """Delete this domain's macOS aux overlays. vmctl_core.clone_base writes them as
        <domain>-aux<i>.qcow2 next to the main overlay and returns only the main path, so the
        registry never records them. Exact-name match: another domain whose name merely starts
        with this one (rvmc-p-ab vs rvmc-p-abc) keeps its files."""
        pat = re.compile(re.escape(domain_name) + r"-aux\d+\.qcow2")
        for p in Path(self.registry.overlays_dir).glob(f"{domain_name}-aux*.qcow2"):
            if pat.fullmatch(p.name):
                p.unlink(missing_ok=True)

    def destroy_instance(self, instance_id: str) -> None:
        inst, be = self._be(instance_id)
        self._forget_agent_handshake(inst)
        be.stop()  # hard on purpose: the overlay is deleted next, a clean shutdown saves nothing
        self._stop_media(inst.id)  # periodic screenshots + recorder die with the VM
        self._undefine_backend(be)
        Path(inst.overlay_path).unlink(missing_ok=True)
        Path(inst.xml_path).unlink(missing_ok=True)
        self._unlink_aux_overlays(inst.domain_name)
        self.vnc.clear_token(inst.id)
        self.monitor.stop(inst.id)
        self._wbc_autoconfig_tokens.pop(inst.id, None)  # ends pending wbc auto-config
        self._unlink_agent_socks(inst.domain_name, be)
        with contextlib.suppress(Exception):
            if not isinstance(be, ProcessBackend):
                self.audio_remove_sink(inst.id)  # per-VM null sink (no-op if never created)
        self.agent_health.forget(inst.id)
        self.registry.remove_instance(instance_id)
        self.work_health.forget(inst.id)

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
        _, be = self._be(instance_id)
        return be.screenshot()

    def pointer_input(
        self, instance_id: str, dx: int = 0, dy: int = 0, click: str | None = None
    ) -> dict:
        """RELATIVE pointer control via QMP input-send-event. Works regardless of the
        guest's broken absolute-cursor mapping (e.g. Mac OS 9 over VNC, where usb-mouse
        is relative and noVNC's absolute positions desync) — the on-screen pointer-pad
        / keyboard-nav drives this. Sends relative motion and/or a button click."""

        inst = self.registry.get_instance(instance_id)
        events: list[dict] = []
        if dx:
            events.append({"type": "rel", "data": {"axis": "x", "value": int(dx)}})
        if dy:
            events.append({"type": "rel", "data": {"axis": "y", "value": int(dy)}})
        btn = {"left": "left", "right": "right", "middle": "middle", "double": "left"}.get(
            click or ""
        )
        # Moves + press go in one batch, the release in a second one after a hold: a
        # press+release in the SAME batch reaches the guest as a zero-length click, which
        # Director (polls the mouse per frame) never sees.
        releases: list[dict] = []
        if btn:
            for i in range(2 if click == "double" else 1):
                events.append({"type": "btn", "data": {"button": btn, "down": True}})
                if i == 0 and click == "double":
                    events.append({"type": "btn", "data": {"button": btn, "down": False}})
            releases.append({"type": "btn", "data": {"button": btn, "down": False}})
        if not events:
            return {"ok": False, "error": "no-op"}
        res = self._send_input_events(inst, events)
        if releases and res["ok"]:
            time.sleep(_CLICK_HOLD_S)
            res = self._send_input_events(inst, releases)
        return res

    def _send_input_events(self, inst, events: list[dict]) -> dict:
        if self._is_process(inst):
            return {"ok": False, "error": "process instances accept input through VNC"}
        if self._is_q800(inst):
            try:
                self.backend(inst.domain_name).input_events(events)
                return {"ok": True, "error": None}
            except BackendError as e:
                return {"ok": False, "error": str(e)[:200]}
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

        inst, be = self._be(instance_id)
        ep = be.vnc_endpoint()
        if not ep:
            return {"ok": False, "error": "no VNC endpoint for this instance"}
        do_click = click in ("left", "click", "double")
        gain = (
            1.0
            if isinstance(be, ProcessBackend)
            else getattr(self._guest_module(inst), "abs_pointer_gain", 1.0)
        )
        try:
            res = pointer_action(
                ep[0],
                ep[1],
                int(x),
                int(y),
                click=do_click,
                double=(click == "double"),
                gain=gain,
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
    def _is_mac99(self, inst) -> bool:
        """ppc/mac99 domain (Mac OS 9 AND OS X Tiger): disks ride in raw qemu:commandline."""
        try:
            return (self.catalog().get(inst.base_id).hw.machine or "").lower() == "mac99"
        except Exception:
            return False

    def _no_snapshots_on_mac9(self, inst) -> None:
        if self._is_process(inst):
            return
        # Keyed on the machine, not the OS label: OS X Tiger is mac99 too and hit the raw 409.
        if (self._is_mac9(inst) or self._is_mac99(inst)) and not self._is_q800(inst):
            raise CapabilityUnsupported(
                "snapshots are not supported on this guest OS "
                f"({self._guest_module(inst).display_name}; base os {self._base_os(inst)!r}): a ppc/mac99 domain's disks ride in raw "
                "qemu:commandline -drive args with no managed <disk> for virsh to "
                "select, so snapshot-create-as is rejected by libvirt."
            )

    def snapshot_create(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        if isinstance(be, ProcessBackend):
            safe_segment(name, field="snapshot name")
        self._no_snapshots_on_mac9(inst)
        be.snapshot_create(name)

    def snapshot_list(self, instance_id: str) -> list[str]:
        _, be = self._be(instance_id)
        return be.snapshot_list()

    def snapshot_revert(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        if isinstance(be, ProcessBackend):
            safe_segment(name, field="snapshot name")
        self._no_snapshots_on_mac9(inst)
        self._audio_prestart(inst, be)  # a revert may (re)start QEMU
        be.snapshot_revert(name)

    def snapshot_delete(self, instance_id: str, name: str) -> None:
        inst, be = self._be(instance_id)
        if isinstance(be, ProcessBackend):
            safe_segment(name, field="snapshot name")
        self._no_snapshots_on_mac9(inst)
        be.snapshot_delete(name)

    # --- capture ----------------------------------------------------------
    def capture_start(self, instance_id: str) -> dict:
        inst, be = self._be(instance_id)
        if isinstance(be, ProcessBackend):
            raise CapabilityUnsupported("network capture is unavailable for process instances")
        tap = be.tap_interface()
        if not tap:
            raise RuntimeError("no tap device (is the VM running?)")
        # Legacy-TCP guests carry the agent's control traffic on the guest NIC (:9009),
        # so it lands on the tap. Keep it out of the conservator's pcap (the agent connection's
        # capture-exclusion intent, research/58). vioser guests have nothing to exclude.
        exclude = None
        if self._transport_name(inst) == "tcp":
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
            # The backend captures the framebuffer independently of guest responsiveness.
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
        proc_total: int | None = None
        try:
            procs = self.guest_call(instance_id, "list_processes").payload or []
            out["guest_alive"] = True
            names = [str(p.get("name") if isinstance(p, dict) else p) for p in procs]
            out["processes"] = names[:60]
            proc_total = len(names)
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
        # 5) persist this run for compare_runs (best-effort; None when it could not be written)
        out["run_id"] = None
        with contextlib.suppress(Exception):
            out["run_id"] = self._save_revival_run(instance_id, pid, out, proc_total)
        return out

    def _save_revival_run(
        self, instance_id: str, pid: str, result: dict, processes_total: int | None = None
    ) -> str | None:
        """Write a verify_running result to ``work/revival-runs/<run_id>.json`` with the current
        save-point id and the OCR text of the screen (``None`` when OCR is unavailable, fails or reads
        blank twice; ``ocr_status`` says which).
        The run files live under work/ and are versioned by save-points — they are provenance."""
        from . import debug, revival_runs

        drive = self.drive(pid)
        if not drive.exists:
            return None
        ocr: str | None = None
        ocr_status = "unavailable"  # no tesseract on the host: skip the screendump
        if debug.tesseract_path() is not None:
            for attempt in range(2):
                if attempt:  # a frame grabbed mid-repaint can OCR blank: re-grab once
                    time.sleep(1.0)
                ocr = None
                with contextlib.suppress(Exception):
                    ocr = debug.ocr_png(self.screenshot(instance_id), timeout=10)
                ocr_status = "failed" if ocr is None else ("ok" if ocr.strip() else "empty")
                if ocr_status != "empty":
                    break
            if ocr_status != "ok":  # blank OCR is a missing observation, not "no text on screen"
                ocr = None
        savepoint = ""
        if (drive.path / ".git").exists():  # head() outside a drive repo would read a parent repo
            with contextlib.suppress(Exception):
                savepoint = self.savepoints.head(pid)
        run_id = revival_runs.new_run_id()
        path = revival_runs.run_path(drive.work_dir, run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        snap = {
            **result,
            "run_id": run_id,
            "savepoint": savepoint,
            "ocr_text": ocr,
            "ocr_status": ocr_status,  # ok | empty | failed | unavailable
            "processes_total": processes_total,  # untruncated count; compare skips capped lists
        }
        path.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        return run_id

    def compare_runs(self, project_id: str, run_a: str, run_b: str) -> dict:
        """Diff two persisted verify_running runs of a project channel by channel (network,
        processes, liveness, screen_text). Extracts differences; the researcher JUDGES."""
        from . import revival_runs

        work = self.drive(project_id).work_dir
        a, b = revival_runs.load_run(work, run_a), revival_runs.load_run(work, run_b)
        return {
            "run_a": run_a,
            "run_b": run_b,
            "savepoints": {"a": a.get("savepoint", ""), "b": b.get("savepoint", "")},
            **revival_runs.compare(a, b),
        }

    # ── DEBUG FACULTIES (research/71): the SAME eyes / ears / eval for every guest OS ─────────────
    # Uniform tools with per-OS backends + honest availability; a host-side FLOOR (framebuffer + host
    # capture) guarantees eyes+ears on EVERY tier incl. agentless DOS. Extract signals; the agent JUDGES.

    def read_screen(self, instance_id: str) -> dict:
        """EYES: the current screen as TEXT. OCR the framebuffer plus every window box found in it
        (host-side, works on EVERY tier incl. agentless DOS and PPC/Mac OS 9) and, where a guest
        agent runs, merge the window-tree titles. The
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
                txt = debug.ocr_png(self.screenshot(instance_id), windows=True)
                if txt is not None:
                    out["text"], out["available"] = txt, True
                    out["via"].append("ocr")
        if self.has_cap(
            inst, Capability.AGENT
        ):  # window-tree text where a guest agent runs (Windows)
            with contextlib.suppress(Exception):
                wins = self.guest_call(instance_id, "list_windows").payload or []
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
                logs = self._mac9_instance_logs(inst, source or "agentbox", count)
                out["entries"] = [
                    {"msg": line} for log in logs for line in log["text"].splitlines()
                ]
                out["log"] = source or "agentbox"
                out["available"] = bool(out["entries"])
            elif self.has_cap(inst, Capability.READ_LOGS):  # Linux / text
                cmd = f"journalctl -n {count} --no-pager 2>/dev/null || dmesg | tail -n {count}"
                res = self.guest_call(instance_id, "run_shell", cmd=cmd, timeout=20).kv or {}
                text = str(res.get("stdout") or "")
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
        if self._is_mac68k(inst):
            return self._launch_probe_mac68k(instance_id, command, expect_process, timeout, out)
        if self._is_mac9(inst):
            out["why"] = (
                "Mac OS 9 launches via the Finder, not a shell — drive it, then read_screen / read_logs"
            )
            return out
        t0 = time.monotonic()
        timeout = exec_timeout(timeout)
        try:
            res = (
                self.guest_call(
                    instance_id,
                    "run_shell",
                    cmd=command,
                    timeout=timeout,
                    _timeout=timeout + GUEST_EXEC_MARGIN,
                ).kv
                or {}
            )
        except Exception as e:
            out["why"] = f"launch failed to dispatch: {e}"
            return out
        stderr = str(res.get("stderr") or "")
        stdout = str(res.get("stdout") or "")
        out.update(
            {
                "available": True,
                "exit_code": int(res["exit"]) if res.get("exit") else None,
                "stderr": stderr[:2000],
                "took_s": round(time.monotonic() - t0, 1),
            }
        )
        if expect_process:
            with contextlib.suppress(Exception):
                procs = self.guest_call(instance_id, "list_processes").payload or []
                names = [p.get("name") if isinstance(p, dict) else str(p) for p in procs]
                out["spawned"] = any(expect_process.lower() in str(n).lower() for n in names)
        out.update(debug.scan_failure_text(stderr + "\n" + stdout))
        return out

    def _launch_probe_mac68k(
        self, instance_id: str, command: str, expect_process: str, timeout: int, out: dict
    ) -> dict:
        """System 7: open the colon path via the Finder (run_app), then diff the process list
        until a new process appears (or ``expect_process`` shows up) within ``timeout``."""

        t0 = time.monotonic()
        budget = max(3, int(timeout))

        def left() -> float:  # every guest RPC stays inside the probe's deadline
            return max(1.0, budget - (time.monotonic() - t0))

        def names() -> list[str]:
            res = self.guest_call(instance_id, "list_processes", _timeout=left()).payload
            return [str(p.get("name")) for p in (res or []) if isinstance(p, dict)]

        try:
            before = set(names())
            if time.monotonic() - t0 >= budget:  # never launch after the deadline
                out["why"] = "deadline reached before launch (process list too slow)"
                return out
            self.guest_call(instance_id, "run_app", _timeout=left(), path=command)
        except Exception as e:
            out["why"] = f"launch failed: {e}"
            return out
        out["available"] = True
        new: list[str] = []
        seen = False  # judged on a POST-launch observation only (a crash must not count)
        while True:  # at least one post-launch observation, even with the budget spent
            time.sleep(1.0)
            with contextlib.suppress(Exception):
                now = names()
                new = [n for n in now if n not in before]
                seen = (
                    any(expect_process.lower() in n.lower() for n in now)
                    if expect_process
                    else bool(new)
                )
            if seen or time.monotonic() - t0 >= budget:
                break
        out.update({"new_processes": new, "took_s": round(time.monotonic() - t0, 1)})
        out["spawned"] = seen
        if not out["spawned"]:
            out["why"] = "no new process — check read_screen / the screenshot for an alert"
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
        launch = "none" if not agent else ("mac9-limited" if mac9 else "full")
        if agent and self._is_mac68k(inst):
            launch = "run_app"  # 68k agent: open the path + process diff, no exit code/stderr
        return {
            "read_screen": "full" if (ocr and agent and not mac9) else ("ocr" if ocr else "none"),
            "visual_liveness": "full",
            "hear_network": "none" if self._is_process(inst) else "full",
            "hear_audio": "none" if self._is_process(inst) else "full",
            "read_logs": (
                "event-log"
                if self.has_cap(inst, Capability.READ_EVENT_LOG)
                else "mac9"
                if mac9
                else "journal"
                if self.has_cap(inst, Capability.READ_LOGS)
                else "none"
            ),
            "launch_probe": launch,
            "check_running": "full",
        }

    def record_revival(
        self,
        instance_id: str,
        revived: bool,
        *,
        notes: str = "",
        snapshot: str = "",
        compared_with: str = "",
        by: str = "?",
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
        if (
            compared_with
        ):  # this record's run vs an earlier one; a failed compare is recorded, not fatal
            try:
                run_id = (verify or {}).get("run_id")
                if not run_id:
                    raise RuntimeError("this revival's verify run was not persisted")
                record["comparison"] = self.compare_runs(pid, compared_with, run_id)
            except Exception as e:
                record["comparison"] = {"run_a": compared_with, "error": str(e)}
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

    def get_upload(self, project_id: str, upload_id: str) -> dict:
        self.registry.get_project(project_id)
        return self.uploads.get(project_id, upload_id)

    def delete_upload(self, project_id: str, upload_id: str, by: str) -> dict:
        self.registry.get_project(project_id)
        rec = self.uploads.delete(project_id, upload_id)
        self._audit(by, "upload_delete", project_id, upload=upload_id, name=rec.get("name"))
        return rec

    # --- chunked host<->guest byte transfer (research/69 file portal) --------
    # Bound file transfers by both host policy and the negotiated VA1 max_frame.
    def _files_max_bytes(self) -> int:
        return int(self.config.files_max_mb) * 1024 * 1024

    def _files_chunk_bytes(self) -> int:
        return max(1, int(self.config.files_chunk_kb)) * 1024

    def _push_bytes_to_guest(self, instance_id: str, data: bytes, dest_path: str) -> dict:
        inst = self.registry.get_instance(instance_id)
        hello = self._agent_client(inst).hello()
        chunk = min(self._files_chunk_bytes(), hello.max_frame - 512)
        if "b64" in hello.caps:
            chunk = chunk // 4 * 3
        if chunk <= 0:
            raise ProtocolError("max_frame is too small for file transfer")
        offset = 0
        while True:
            piece = data[offset : offset + chunk]
            reply = self.guest_call(
                instance_id,
                "write_file",
                {
                    "path": dest_path,
                    "offset": offset,
                    "truncate": offset == 0,
                },
                piece,
            )
            if int(reply.kv["written"]) != len(piece) or int(reply.kv["size"]) != offset + len(
                piece
            ):
                raise ProtocolError("write_file returned a short write or incorrect size")
            offset += len(piece)
            if offset == len(data):
                return reply.kv

    def _pull_guest_bytes(self, instance_id: str, guest_path: str) -> bytes:
        inst = self.registry.get_instance(instance_id)
        hello = self._agent_client(inst).hello()
        chunk = min(self._files_chunk_bytes(), hello.max_frame - 512)
        if "b64" in hello.caps:
            chunk = chunk // 4 * 3
        if chunk <= 0:
            raise ProtocolError("max_frame is too small for file transfer")
        cap = self._files_max_bytes()
        data = bytearray()
        size = None
        while True:
            reply = self.guest_call(
                instance_id,
                "read_file",
                {
                    "path": guest_path,
                    "offset": len(data),
                    "length": chunk,
                },
            )
            piece = reply.payload
            current_size = int(reply.kv["size"])
            if current_size > cap:
                raise RuntimeError(f"guest file exceeds the max transfer size ({cap} bytes)")
            if size is None:
                size = current_size
            if (
                not isinstance(piece, bytes)
                or size != current_size
                or int(reply.kv["offset"]) != len(data)
                or len(piece) > chunk
                or len(data) + len(piece) > size
                or reply.kv["eof"] not in ("0", "1")
            ):
                raise ProtocolError("invalid read_file response")
            data.extend(piece)
            if reply.kv["eof"] == "1":
                if len(data) != size:
                    raise ProtocolError("read_file ended before size")
                return bytes(data)
            if not piece:
                raise ProtocolError("read_file made no progress")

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
            "result": res,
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

    def artwork_add_stream(self, project_id: str, fileobj, filename: str, by: str) -> dict:
        """Stream the artwork's ORIGINAL bundle to disk (never fully buffered) under the
        ``files_max_mb`` cap. Refuses a name collision (the original is immutable) and
        raises ValueError if the cap is hit (deleting the partial)."""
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

    def datalink_add_stream(self, project_id: str, fileobj, filename: str, by: str) -> dict:
        """Stream a file into the project's data-link folder (never fully buffered) under
        the ``files_max_mb`` cap. Raises ValueError if the cap is hit (deleting the
        partial)."""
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
            "result": res,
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
        if self._is_q800(inst):
            return self.q800_dir(inst.domain_name) / "qemu.log"
        if self._is_process(inst):
            return self.process_dir(inst.domain_name) / "process.log"
        return self._QEMU_LOG_DIR / f"{inst.domain_name}.log"

    def _tail_file(self, path: Path, lines: int) -> str:
        """Tail the last `lines` of a (possibly root-owned) text file. Reads via the
        configured sudo_cmd prefix when a direct read is denied, so the
        qemu log (root-owned under /var/log/libvirt) is reachable from the service
        user the same way docker/virsh already are."""
        import subprocess

        try:
            with path.open("r", errors="replace") as f:
                data = f.read()
            return "\n".join(data.splitlines()[-lines:])
        except FileNotFoundError:
            return f"(no qemu log at {path})"
        except PermissionError:
            pass
        # fall back to a privileged tail via the configured escalation (config.sudo_cmd)
        from .webstore import _sudo_prefix

        prefix = _sudo_prefix(self.config)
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
            # native VA1 tools. Note "agentbox" is mac9's lifecycle log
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
        from vmctl_core.guestos.modules.mac_os_7 import AGENT_LOG
        from vmctl_core.guestos.modules.mac_os_9 import _BREADCRUMB, _FACELESS_LOG

        if source == "diagnostics":
            from vmctl_core.guestos.modules.mac_os_9 import MacOS9Module

            try:
                result = self.guest_call(
                    inst.id, "run_script", lang="python", code=MacOS9Module._DIAG_PY, timeout=40
                ).kv
                text = result.get("stdout", "") + result.get("stderr", "")
            except Exception as e:
                text = f"(diagnostics unavailable: {e})"
            return [{"name": source, "text": text}]
        path = (
            AGENT_LOG
            if self._is_mac68k(inst)
            else (_BREADCRUMB if source == "breadcrumb" else _FACELESS_LOG)
        )
        try:
            raw = self._pull_guest_bytes(inst.id, path)
            charset = self._agent_client(inst).hello().charset
            text = "\n".join(raw.decode(charset, "replace").splitlines()[-lines:])
        except Exception as e:
            text = f"(mac9 {source} unavailable: {e})"
        return [{"name": source, "text": text}]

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
            r = self.guest_call(inst.id, "run_shell", _timeout=30, cmd=cmd, timeout=25)
            text = (r.kv.get("stdout") or "").strip()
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
        from vmctl_core.agentwire import AgentError

        per_file = max(20, min(int(lines), 2000))
        code = self._GUEST_AGENT_LOG_PY.replace("__TAIL__", str(per_file))
        try:
            res = self.guest_call(
                inst.id, "run_script", lang="python", _timeout=40, code=code, timeout=35
            ).kv
        except (AgentError, OSError, RuntimeError) as e:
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
        r = self.guest_call(
            instance_id, "run_script", lang="python", _timeout=60, code=code, timeout=55
        ).kv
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
    _HW_SOUND_MODELS = ("none", "ac97", "ich6", "ich9", "sb16", "es1370", "pcspk")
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

        if self._is_process(self.registry.get_instance(instance_id)):
            raise CapabilityUnsupported("process hardware is fixed in process.json")
        if self._is_q800(self.registry.get_instance(instance_id)):
            _, be = self._be(instance_id)
            return {  # fixed Quadra 800 board; only memory is a knob
                "memory_mb": int(be.get_settings()["memory_mb"]),
                "vcpus": 1,
                "display_model": "q800-nubus",
                "video_ram_kib": 0,
                "net_model": "dp83932",
                "sound_model": "easc",
                "boot": "hd",
                "usb_tablet": False,
                "autostart": False,
                "machine": "q800",
            }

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
        values are left untouched (q800: only memory_mb, applied on next start). Returns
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
        if isinstance(be, ProcessBackend):
            raise CapabilityUnsupported("process hardware is fixed in process.json")
        if self._is_q800(_inst):
            hw = self.get_hardware(instance_id)
            other = sorted(k for k, v in changes.items() if k != "memory_mb" and hw.get(k) != v)
            if other:
                raise CapabilityUnsupported(f"q800 hardware is fixed (only memory_mb): {other}")
            if "memory_mb" in changes:
                be.set_settings(memory_mb=int(changes["memory_mb"]))
            return {
                "applied": [],
                "deferred": ["memory_mb"] if "memory_mb" in changes else [],
                "shutdown_required": running and "memory_mb" in changes,
                "running": running,
                "note": "q800: memory takes effect on the next start",
                "hardware": self.get_hardware(instance_id),
            }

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
        if "memory_mb" in changes and not (64 <= int(changes["memory_mb"]) <= self._host_ram_mb()):
            raise ValueError(f"memory_mb must be 64..{self._host_ram_mb()} (host RAM)")
        if "vcpus" in changes and not (1 <= int(changes["vcpus"]) <= 64):
            raise ValueError("vcpus must be 1..64")
        if "video_ram_kib" in changes and not (1024 <= int(changes["video_ram_kib"]) <= 262144):
            raise ValueError("video_ram_kib must be 1024..262144")

    @staticmethod
    def _host_ram_mb() -> int:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // (1024 * 1024)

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
        self._require_libvirt_xml(instance_id)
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

    def _stop_media(self, instance_id: str) -> None:
        """Stop the periodic screenshot thread and the recorder of a VM that is going down."""
        self._media()["shots"].stop_periodic(instance_id)
        self.record_stop(instance_id, by="system")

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

        name = self._sink_name(instance_id)
        if not self.audio_daemon_ok():
            return {"ok": False, "sink": name, "reason": "audio daemon not running"}
        self._audio_ensure_default()
        if self._pactl_sink_exists(name):
            return {"ok": True, "sink": name, "created": False}
        try:
            self._pactl(
                "load-module",
                "module-null-sink",
                f"sink_name={name}",
                f"sink_properties=device.description=rvmc-{instance_id}",
            )
        except Exception as e:
            return {"ok": False, "sink": name, "reason": str(e)}
        return {"ok": True, "sink": name, "created": True}

    _DEFAULT_SINK = "rvmc-default"

    def _pactl(self, *args: str) -> None:
        import subprocess as _sp

        _sp.run(
            ["pactl", *args],
            capture_output=True,
            text=True,
            timeout=6,
            check=True,
            env=self._pactl_env(),
        )

    def _audio_ensure_default(self) -> None:
        """Keep the VM sinks out of the host defaults. Otherwise the first per-VM null sink
        becomes the default sink AND (via its monitor) the default source: every QEMU capture
        input (libvirt sets no in.name) then hears that VM as its microphone, and every
        untargeted host stream plays into that VM's browser audio. A silent rvmc-default
        sink takes both roles. Best-effort: a failure here must not block the VM's own sink."""
        import logging

        d = self._DEFAULT_SINK
        try:
            if not self._pactl_sink_exists(d):
                self._pactl(
                    "load-module",
                    "module-null-sink",
                    f"sink_name={d}",
                    "sink_properties=device.description=rvmc-default-silent",
                )
            self._pactl("set-default-sink", d)
            self._pactl("set-default-source", f"{d}.monitor")
        except Exception as e:
            logging.getLogger(__name__).warning("audio: could not set %s as host default: %s", d, e)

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
        if self._is_process(self.registry.get_instance(instance_id)):
            return None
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
        if self._is_process(self.registry.get_instance(instance_id)):
            return {
                "available": False,
                "source": None,
                "format": None,
                "streaming": False,
                "daemon": False,
                "sink": None,
                "sink_present": False,
                "hint": "audio capture is unavailable for process instances",
            }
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

    def _audio_capture_on(self, inst, be) -> bool:
        """Is the VM defined to play into its null sink (set_audio_capture enabled)?"""
        if isinstance(be, ProcessBackend):
            return False
        if isinstance(be, Q800Backend):
            return bool(be.spec().get("audio_sink"))
        import xml.etree.ElementTree as _ET

        sink = self._sink_name(inst.id)
        root = _ET.fromstring(be.dumpxml())
        return any(o.get("name") == sink for o in root.iterfind("./devices/audio/output"))

    def _audio_prestart(self, inst, be) -> None:
        """Recreate a capture VM's null sink before QEMU connects: pactl null sinks die
        with the PipeWire daemon (host reboot), and a stream whose target sink is missing
        lands on the default sink, where the streamer cannot hear it. Best-effort."""
        with contextlib.suppress(Exception):
            if self._audio_capture_on(inst, be):
                self.audio_ensure_sink(inst.id)

    @staticmethod
    def _strip_cmdline_audiodev(root) -> None:
        """Drop '-audiodev <spec>' pairs from <qemu:commandline>: the libvirt <audio>
        element is the one audiodev (a duplicate id is silently ignored by the screamer
        fork, QEMU 7.2: the first -audiodev wins)."""
        cl = root.find("{http://libvirt.org/schemas/domain/qemu/1.0}commandline")
        if cl is None:
            return
        args = list(cl)
        for i, a in enumerate(args):
            if a.get("value") == "-audiodev":
                cl.remove(a)
                if i + 1 < len(args):
                    cl.remove(args[i + 1])

    def _apply_audio(self, iid: str, be, base, *, enable: bool, sound_model: str | None):
        """Define ``be`` to play into (or stop playing into) the null sink rvmc-<iid>.
        Pure definition change (applies on next boot); no registry, no sink, no audit.
        Returns (family, sound_model, new_xml_or_None) — the caller defines the XML
        (set_xml for a registered instance, define_xml during creation).

          * x86 libvirt: <sound model> (explicit > catalog hw.sound > ac97) + <audio>.
          * ppc/mac99 (screamer fork): onboard screamer, no <sound> knob; any
            '-audiodev' in <qemu:commandline> is removed (QEMU 7.2 binds the screamer
            to the FIRST audiodev — libvirt's own — and ignores a duplicate id).
          * q800 (process backend): onboard ASC; the instance definition's audio_sink
            makes the launcher emit '-audiodev pipewire,id=snd0,out.name=rvmc-<iid>'
            (needs an emulator image with the pipewire driver, >= 11.1.1-zkm2).
        libvirt families use <audio type='pulseaudio'> into pipewire-pulse: the ppc
        screamer fork has no pipewire driver, and one backend for both keeps one path."""
        import os as _os
        import xml.etree.ElementTree as _ET

        if isinstance(be, ProcessBackend):
            raise CapabilityUnsupported("audio capture is unavailable for process instances")
        sink = self._sink_name(iid)
        if isinstance(be, Q800Backend):
            be.set_settings(audio_sink=sink if enable else "")
            return "q800", None, None
        root = _ET.fromstring(self._hw_persistent_xml(be))
        devices = root.find("devices")
        if devices is None:
            devices = _ET.SubElement(root, "devices")
        onboard = (base.hw.machine or "").lower() == "mac99"
        family = "ppc" if onboard else "x86"
        if onboard:
            sound_model = None
            self._strip_cmdline_audiodev(root)
        elif enable:
            hw_sound = base.hw.sound if base.hw.sound not in ("", "onboard") else ""
            sound_model = sound_model or hw_sound or "ac97"
            if sound_model not in self._HW_SOUND_MODELS or sound_model == "none":
                raise ValueError(
                    f"sound_model={sound_model!r} not one of {self._HW_SOUND_MODELS[1:]}"
                )
            snd = devices.find("sound")
            if snd is None:
                snd = _ET.SubElement(devices, "sound")
            snd.set("model", sound_model)
        for a in devices.findall("audio"):
            devices.remove(a)
        if enable:
            runtime_dir = _os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{_os.getuid()}")
            au = _ET.SubElement(
                devices,
                "audio",
                {"id": "1", "type": "pulseaudio", "serverName": f"unix:{runtime_dir}/pulse/native"},
            )
            _ET.SubElement(au, "output", {"name": sink, "streamName": sink})
        else:
            _ET.SubElement(devices, "audio", {"id": "1", "type": "none"})
        return family, (sound_model if enable else None), _ET.tostring(root, encoding="unicode")

    def _default_audio(self, iid: str, be, base) -> None:
        """New instance of a base with hw.sound: capture on from the first boot (called
        between define and start). Best-effort: a failure leaves the VM silent, never
        blocks the clone (e.g. a q800 image without the pipewire driver)."""
        if isinstance(be, ProcessBackend) or not base.hw.sound:
            return
        try:
            _family, _model, xml = self._apply_audio(iid, be, base, enable=True, sound_model=None)
            if xml is not None:
                be.define_xml(xml)
            self.audio_ensure_sink(iid)
        except Exception as e:
            import logging

            logging.getLogger(__name__).warning(
                "default audio for %s (%s) not applied: %s", iid, base.id, e
            )

    def set_audio_capture(
        self, instance_id: str, enable: bool = True, sound_model: str | None = None, by: str = "?"
    ) -> dict:
        """Make a VM's sound host-capturable so it can be streamed to the browser: its
        audio backend plays into the per-VM PipeWire null sink rvmc-<iid> (ensured here),
        the streamer captures its .monitor. Per-family details: _apply_audio. Applies on
        next boot/start. Requires the host audio daemon (deploy/audio-daemon-setup.sh).
        enable=False reverts to a silent audiodev and unloads the null sink."""
        inst, be = self._be(instance_id)
        base = self.catalog().get(inst.base_id)
        family, sound_model, xml = self._apply_audio(
            instance_id, be, base, enable=enable, sound_model=sound_model
        )
        if xml is not None:
            self.set_xml(instance_id, xml, by=by)
        sink_result = self.audio_ensure_sink(instance_id) if enable else None
        if not enable:
            self.audio_remove_sink(instance_id)
        self._audit(
            by,
            "set_audio_capture",
            instance_id,
            project=inst.project_id,
            enable=enable,
            family=family,
            sound_model=sound_model,
        )
        out = {
            "ok": True,
            "enable": enable,
            "family": family,
            "sound_model": sound_model,
            "note": "applies on next boot/restart",
            "audio_status": self.audio_status(instance_id),
        }
        if sink_result is not None:
            out["sink"] = sink_result
        return out


# ===========================================================================
# APPEND-ONLY: guest Firefox CA trust + hardening for archived content through the wbc proxy
# ---------------------------------------------------------------------------
# Problem: even with the MITM root CA in the OS store, Firefox keeps its OWN NSS
# store and refuses archived https because of HSTS — the cached
# SiteSecurityServiceState.txt PLUS the compiled-in preload list force https on
# many domains AND forbid cert overrides/downgrades. Conservation owns the VM and
# serves period content, so HSTS must be OFF in the guest browser. We also relax
# over-strict TLS / mixed-content so old period pages render. No proxy prefs: the
# host intercepts the guest's :80/:443 (rvmc.transparent).
#
# All of this rides an AutoConfig (mozilla.cfg lockPref) + per-profile user.js
# (Firefox 52 ESR predates policies.json). Run from the CA-install path. The flags
# live in rvmc/config.py (wbc_guest_disable_hsts / _relax_tls).
# ===========================================================================

# Shared by the Windows and Linux scripts: the pref set, user.js rewrite (replaces an
# earlier rvmc block, keeps foreign lines) and the HSTS wipe. __FLAGS_PY__ is filled
# by the controller. Python 2/3 (XP guest 3.4).
_FF_PREFS_PY = r"""
FLAGS = __FLAGS_PY__

# one source of truth for lockPref() in the AutoConfig and user_pref() in user.js
def _prefs():
    p = [("security.enterprise_roots.enabled", True)]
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
MARK = "// rvmc wbc"

def _rewrite_user_js(pp):
    # drop an earlier rvmc block (marker lines + the prefs we own), keep foreign lines, append ours
    fp = os.path.join(pp, "user.js")
    keep = []
    if os.path.isfile(fp):
        owned = tuple('user_pref("%s"' % k for k, _ in PREFS)
        for ln in open(fp).read().splitlines(True):
            s = ln.strip()
            if s.startswith(MARK) or s.startswith(owned):
                continue
            keep.append(ln)
    while keep and not keep[-1].strip():
        keep.pop()
    if keep and not keep[-1].endswith("\n"):
        keep[-1] += "\n"
    block = MARK + " hardening (CA trust + HSTS off + TLS)\n"
    block += "".join(_fmt("user_pref", k, v) for k, v in PREFS)
    open(fp, "w").write("".join(keep) + block)

def _wipe_hsts(pp):
    for name in ("SiteSecurityServiceState.txt", "SecurityPreloadState.txt"):
        fp = os.path.join(pp, name)
        try:
            if os.path.isfile(fp):
                open(fp, "w").close()   # truncate: cached pins must not override prefs
                out["hsts_cleared"].append(fp)
        except Exception as e:
            out["errors"].append("hsts %s: %s" % (fp, e))
"""

# Windows guest: rewrite the AutoConfig (mozilla.cfg) in full with the enterprise-roots
# line, the NSS CA import (__CA_B64__) and the HSTS/TLS prefs; rewrite every profile's
# user.js; wipe the cached HSTS store. Prints JSON.
_WIN_FF_HARDEN_PY = (
    "import os, glob, json\n"
    'out = {"autoconfig": [], "user_js": [], "hsts_cleared": [], "errors": []}\n'
    + _FF_PREFS_PY
    + r"""
# 1) install-dir AutoConfig (mozilla.cfg) — rewritten in full from our pref set.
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
            "// rvmc wbc: AutoConfig (CA trust + HSTS off)\n"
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
        if CA_B64:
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
            _rewrite_user_js(pp)
            out["user_js"].append(prof)
        except Exception as e:
            out["errors"].append("user_js %s: %s" % (prof, e))
        if FLAGS.get("hsts"):
            _wipe_hsts(pp)
print(json.dumps(out))
"""
)

# Linux guest: same intent via per-profile user.js + HSTS wipe (FF reads the system
# store for the CA through policies.json ImportEnterpriseRoots already).
_LINUX_FF_HARDEN_SH = (
    "(command -v python3 >/dev/null && python3 - || python -) <<'PYEOF'\n"
    "import os, json, glob\n"
    'out = {"user_js": [], "hsts_cleared": [], "errors": []}\n'
    + _FF_PREFS_PY
    + r"""
for base in [os.path.expanduser("~/.mozilla/firefox"), "/root/.mozilla/firefox"]:
    for pp in glob.glob(os.path.join(base, "*.*")):
        if not os.path.isdir(pp):
            continue
        try:
            _rewrite_user_js(pp)
            out["user_js"].append(pp)
        except Exception as e:
            out["errors"].append(str(e))
        if FLAGS.get("hsts"):
            _wipe_hsts(pp)
print(json.dumps(out))
PYEOF
"""
)


def _wbc_apply_guest_firefox(self, instance_id: str, *, by: str = "?") -> dict:
    """Make the guest's Firefox trust the project CA and load archived content: enterprise
    roots + (Windows) a direct NSS import of the CA, HSTS off (preload + wipe cached state),
    over-strict TLS/mixed-content relaxed for period pages. AutoConfig + user.js, both
    rewritten in full, so a rerun is idempotent. Gated by wbc_guest_disable_hsts /
    _relax_tls; the CA trust always applies."""
    inst = self.registry.get_instance(instance_id)
    pid = inst.project_id
    cfg = self.config
    flags = {
        "hsts": bool(getattr(cfg, "wbc_guest_disable_hsts", True)),
        "tls": bool(getattr(cfg, "wbc_guest_relax_tls", True)),
    }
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
        return tpl.replace("__CA_B64__", ca_b64).replace("__FLAGS_PY__", repr(flags))

    out: dict = {"os": self._base_os(inst), "flags": flags}
    if self._is_windows(inst):
        r = self.guest_call(
            instance_id, "run_script", lang="python", code=_fill(_WIN_FF_HARDEN_PY), timeout=45
        )
        out["result"] = r.kv or {}
    else:
        r = self.guest_call(instance_id, "run_shell", cmd=_fill(_LINUX_FF_HARDEN_SH), timeout=45)
        out["result"] = r.kv
    self._audit(by, "wbc_firefox_harden", instance_id, project=pid, flags=flags)
    return {"firefox_hardened": True, **out}


# Fold the Firefox step into the CA install (best-effort — never fail the CA install on it).
# Mac OS X has no Firefox: Safari reads the System keychain the CA went into.
_orig_wbc_install_guest_ca = ResearchController.wbc_install_guest_ca


def _wbc_install_guest_ca_with_firefox(self, instance_id: str, *, by: str = "?") -> dict:
    res = _orig_wbc_install_guest_ca(self, instance_id, by=by)
    if isinstance(self._guest_module(self.registry.get_instance(instance_id)), MacOSXModule):
        return res
    try:
        res["firefox_harden"] = self._wbc_apply_guest_firefox(instance_id, by=by)
    except Exception as e:
        res["firefox_harden_error"] = str(e)
    return res


# Dynamic method-patching (APPEND-ONLY design); mypy can't model class-attr rebinding,
# so each install carries a targeted ignore.
ResearchController._wbc_apply_guest_firefox = _wbc_apply_guest_firefox  # type: ignore[attr-defined]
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
            "win.reg_read",
            key=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            value="CSDVersion",
        )
        csd = (r.kv or {}).get("data") or ""
    except Exception as e:
        detail["csd_error"] = str(e)
    try:
        r = self.guest_call(
            instance_id,
            "win.reg_read",
            key=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            value="CurrentBuildNumber",
        )
        build = (r.kv or {}).get("data") or ""
    except Exception as e:
        detail["build_error"] = str(e)
    if not csd:
        # fall back to `ver` (e.g. "Microsoft Windows XP [Version 5.1.2600]") — note
        # `ver` alone does NOT carry the SP string, so this mostly confirms the build.
        try:
            r = self.guest_call(instance_id, "run_shell", cmd="ver", timeout=15)
            csd = (r.kv or {}).get("stdout") or ""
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
# validate. The inner Windows path (_install_ca_windows) installs both roots, before the
# audit and with exit codes checked. Installing both is harmless (research/30 §6) and means
# the guest trusts whichever hash the proxy ends up minting.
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
    # 2) the inner (firefox-wrapped) install: both roots into LOCAL_MACHINE\ROOT + FF.
    res = _orig_wbc_install_guest_ca_pre_profile(self, instance_id, by=by)
    res["cert_profile"] = prof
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
