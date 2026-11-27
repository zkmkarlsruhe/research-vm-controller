"""Per-project wayback-cache-proxy (wbc) — an *enableable* feature (research/24 §5.2).

A legacy artwork's browser reaches dead/Wayback-only URLs by pointing its HTTP(S)
proxy at a per-project caching proxy that serves archived web content. We reuse
the self-hosted ``wayback-cache-proxy``:
a small forward-proxy container backed by redis, plus a per-project **pywb** sidecar
that serves the project's own WARC files. Same lifecycle as the code-server spawner —
render a compose fragment, ``docker compose -p project_<pid> up``, write a Traefik
**file-provider** route (path-based, ``…/project_<pid>/wbc/``).

How the conservator's four knobs map onto the proxy (grounded in the wbc repo):

1. **WARC files** — the proxy does NOT read WARCs directly; it reads them through a
   **pywb** instance listed in its ``backends.chain`` (README "pywb integration").
   So per project we keep a WARC dir (``state/wbc/<pid>/warcs``) mounted into a pywb
   sidecar (``webrecorder/pywb`` collection ``web``). Uploading/removing a WARC
   re-indexes pywb (``wb-manager``) on next ``up``.
2. **Year / date + speed** — ``wayback.target_date`` (the snapshot date to prefer,
   YYYYMMDD) and ``throttle.default_speed`` (period-accurate modem throttling:
   14.4k|28.8k|56k|isdn|dsl|none) in the proxy's ``config.yaml``. "Speed" is
   bandwidth throttling, not concurrency — the proxy simulates dial-up latency.
3. **WARC order** — the proxy resolves sources by **chain order** (README: "chain
   order decides priority"). We render the chain as: pywb (local WARCs) → cache
   (redis curated/hot) → wayback (live, optional). pywb picks the snapshot nearest
   ``target_date`` *within* its collection automatically (CDX); cross-source order
   is the chain. WARCs all live in one pywb collection, so their relative order is
   resolved by date-near-target, with the upload list kept for the conservator's
   reference.
4. **Pre-spider** — the proxy ships a prefetch crawler (README "Prefetch crawler"):
   seeds live in redis (``crawl:seeds``), the crawl pulls from the live Wayback
   backend into the **curated** redis tier, and the result can be exported to a
   ``.warc.gz`` (admin WARC export). We drive it through the proxy's built-in
   ``/_admin/`` form endpoints over the stack network.

OFF by default. Enabling persists per-project config in ``state/wbc.json``.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import secrets
import shlex
import socket
import subprocess
import threading
import urllib.parse
import urllib.request
from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

import yaml

from .spawner import traefik_dir

log = logging.getLogger(__name__)

WBC_IMAGE_UNSET = (
    "wayback cache proxy disabled: set RVMC_WBC_IMAGE "
    "(build it from github.com/zkmkarlsruhe/wayback-cache-proxy)"
)

# Valid throttle speeds the proxy understands (proxy throttle.SPEED_TIERS).
SPEEDS = ("none", "14.4k", "28.8k", "56k", "isdn", "dsl")

# Per-guest-OS cert profile (research/30) -> the proxy's https knobs the project
# renders: (leaf_hash, cipher_profile, tls_min). The proxy keeps BOTH a SHA-1 and a
# SHA-256 root; leaf_hash picks which the on-the-fly leaves use (and thus which CA
# the guest must trust). LEGACY_NOSHA2 (SHA-1) is the universal default — it
# validates on every Windows via the installed-root exemption, while SHA-256 to a
# pre-SP3 XP fails at the CryptoAPI hash layer. The controller resolves the profile
# per project from the catalog os label + a runtime SP probe.
CERT_PROFILES = {
    # name           -> (leaf_hash, cipher_profile, tls_min)
    "legacy_nosha2": ("sha1", "legacy", "TLSv1"),  # Win2000, XP RTM/SP1/SP2, 2003 RTM
    "legacy_sha2": ("sha256", "legacy", "TLSv1"),  # XP SP3, patched 2003, Vista, 7
    "modern": ("sha256", "modern", "TLSv1_2"),  # Win8/8.1/10/11
}

# wbc proxy + its redis cache + a pywb sidecar (serves the project's WARCs), per
# project, on the shared stack network so the project's VMs can use
# wbc-project_<pid>:8888 as their HTTP(S) proxy. The proxy also serves its
# landing/admin UI on the same port (Traefik-routed below). The proxy reads its
# config from the rendered config.yaml (TARGET_DATE/speed/access/backend chain).
# GATEWAY vs ARCHIVING (decoupled): the guest reaches the network through ONE proxy — the wbc
# gateway. It runs whenever a project needs it: a backend-shim PLUGIN present (plugin-first chain) OR
# ARCHIVING enabled. The gateway is the proxy + redis (the proxy hard-requires redis at startup). The
# heavy pywb sidecar (WARC replay) is added ONLY when archiving is on — a plugin-only artwork does not
# spin it. So "enable archiving" is no longer what makes the plugin reachable.
_COMPOSE_PROXY = """\
name: project_{pid}
services:
  wbc:
    image: {image}
    container_name: wbc-project_{pid}
    # Run as the controller user: the proxy writes ca.crt/ca.key into /certs (a dir under the
    # project's drive) and as root those files block delete_project(purge=True). It binds only
    # {port} (>1024) and writes nothing else, so it needs no root.
    user: "{uid}:{gid}"
    environment:
      PROXY_HOST: "0.0.0.0"
      PROXY_PORT: "{port}"
      REDIS_URL: "redis://wbc-redis-project_{pid}:6379/0"
      PYTHONUNBUFFERED: "1"
    command: ["python","-m","wayback_proxy","--config","/app/config.yaml"]
    depends_on: [{depends}]
    networks: [proj]
    # Reach the host controller (rvmc :8000) for plugin-backed hosts — the chain's `local`
    # backends point at host.docker.internal:8000/_plugin/<pid> (the plugin-first routing).
    extra_hosts:
      - "host.docker.internal:host-gateway"
    # Publish the proxy on the virbr0 gateway so the libvirt guest (which is NOT on
    # the docker network) can reach it at {gateway}:{host_port}. Bound to the gateway
    # IP only — not 0.0.0.0 — so it isn't exposed on the host's LAN interface.
    ports:
      - "{gateway}:{host_port}:{port}"
    # Persisted MITM root CA (ca.crt/ca.key) — generated by the proxy on first start
    # if absent, then stable across restarts. ca.crt is what the guest trusts.
    volumes:
      - {cfg_host}:/app/config.yaml:ro
      - {ca_host}:/certs
    restart: unless-stopped
  wbc-redis:
    image: {redis_image}
    container_name: wbc-redis-project_{pid}
    command: ["redis-server","--appendonly","yes"]
    volumes:
      - wbc_{pid}_redis:/data
    networks: [proj]
    restart: unless-stopped
"""

# Archiving-only: the pywb WARC-replay sidecar. Appended when archiving is enabled.
_SVC_PYWB = """\
  wbc-pywb:
    image: {pywb_image}
    container_name: wbc-pywb-project_{pid}
    working_dir: /webarchive
    # the image entrypoint is /docker-entrypoint.sh (runs uwsgi) and mangles a plain
    # command list — override it so we can init the "web" collection, index any WARCs,
    # then exec the replay/proxy server (wayback uses -p for the port, not --port).
    entrypoint: ["/bin/sh","-c"]
    command: ["wb-manager init web 2>/dev/null; wb-manager add web /webarchive/collections/web/archive/*.warc.gz 2>/dev/null; exec wayback --proxy web -p {pywb_port} -b 0.0.0.0"]
    volumes:
      - {warc_host}:/webarchive/collections/web/archive
    networks: [proj]
    restart: unless-stopped
"""

# Per-project network isolation (cross-project containment fix): the wbc gateway + its redis (+ the
# pywb sidecar when archiving) live ONLY on the project-private `proj_<pid>` net, NOT the shared stack
# net — so project A cannot reach project B's wbc/redis. SAME compose project name (`project_<pid>`)
# as rvmc.spawner, so this `proj` network is shared with the project's code-server and created once.
_COMPOSE_TAIL = """\
volumes:
  wbc_{pid}_redis:
networks:
  proj:
    name: {net}
"""

# The proxy's config.yaml, rendered from per-project state. The backend chain is
# the WARC-resolution order (question 3): pywb (local WARCs) -> cache -> wayback.
_CONFIG = """\
# rendered by rvmc.wbc for project {pid} — do not edit by hand
proxy:
  host: "0.0.0.0"
  port: {port}
wayback:
  target_date: "{target_date}"
  date_tolerance_days: 365
# HTTPS MITM: terminate TLS at the proxy with a trusted root CA so https requests
# resolve through the same archive chain as http. ca.crt (under /certs, persisted to
# state/wbc/<pid>/ca) is installed into the guest's trust stores by the controller.
https:
  enabled: {https_enabled}
  ca_cert_path: "/certs/ca.crt"
  ca_key_path: "/certs/ca.key"
  # Per-guest-OS cert profile (research/30). Win2000 / XP pre-SP3 have no SHA-2 in
  # CryptoAPI, so they need SHA-1 leaves chaining to a SHA-1 root. The proxy keeps
  # BOTH a SHA-1 (ca-sha1.crt) and SHA-256 (ca.crt) root under /certs; leaf_hash
  # picks which the minted leaves use. SHA-1 is the universal default (validates on
  # every Windows via the installed-root exemption). Resolved per project by the
  # controller from the catalog os label + a runtime SP probe.
  leaf_hash: "{leaf_hash}"
  cipher_profile: "{cipher_profile}"
  tls_min: "{tls_min}"
  # The project default above; the transparent TLS door (dialing from the project gateway)
  # names each guest's own profile per CONNECT (X-WBC-Cert-Profile). Only it is trusted.
  profile_hint_trusted: ["127.0.0.0/8", "::1", "{gateway}"]
cache:
  redis_url: "redis://wbc-redis-project_{pid}:6379/0"
transform:
  # Opt-in (default off): follow archive-internal redirects (incl. host normalization
  # www->www1, :80) server-side and serve the final content — for PERIOD CLIENTS that
  # cannot follow redirects (a 2001 Director projector, IE4). Browsers leave this off.
  follow_redirects: {follow_redirects}
throttle:
  default_speed: "{speed}"
  allow_user_override: {speed_override}
header_bar:
  enabled: {header_bar}
  position: "top"
  custom_text: "project {pid}"
  show_speed_selector: {speed_override}
access:
  mode: "{access_mode}"
admin:
  enabled: true
  password: "{admin_password}"
crawler:
  concurrency: 3
  max_urls: 10000
backends:
  chain:
{chain}
"""


def _norm_speed(v: str | None) -> str:
    v = (v or "").strip().lower()
    return v if v in SPEEDS else "56k"


@dataclass
class Warc:
    """A WARC attached to a project (question 1). ``order`` is the conservator's
    intended preference rank (0 = highest); pywb resolves nearest-to-target within
    the collection, this is the human-facing ordering for the UI / future per-WARC
    collections."""

    id: str
    name: str  # sanitized display filename (the on-disk file is <id>.warc.gz)
    size: int
    captured_date: str  # YYYYMMDD derived from the WARC, or "" if unknown
    order: int
    uploaded_at: str
    by: str
    source: str = "upload"  # upload | spider


# --- WARC-on-disk helpers (reuses the uploads.py sanitize convention) ---------
import contextlib  # noqa: E402

from .uploads import sanitize_filename  # noqa: E402


def _derive_captured_date(path: Path) -> str:
    """Best-effort: read the first WARC-Date from a (possibly gz) .warc and return
    YYYYMMDD. Cheap — only sniffs the first chunk. Returns "" if not found."""
    import gzip
    import re

    try:
        raw = path.read_bytes()[:65536]
        if raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw[: 1 << 20]) if len(raw) > 2 else raw
            except (OSError, EOFError):
                # gzip.decompress raises EOFError (NOT OSError) when the 64 KB sniff
                # truncates a multi-member stream — which is every real .warc.gz. Catch
                # it so the streaming fallback below actually runs and yields a date.
                import io

                buf = io.BytesIO(path.read_bytes())
                with gzip.GzipFile(fileobj=buf) as gz:
                    raw = gz.read(65536)
        m = re.search(rb"WARC-Date:\s*(\d{4})-(\d{2})-(\d{2})", raw)
        if m:
            return (m.group(1) + m.group(2) + m.group(3)).decode()
    except Exception:
        pass
    return ""


def _reject_ssrf_seed(url: str) -> None:
    """Reject a spider seed that would make the wbc container fetch an INTERNAL
    target (SSRF). The pre-spider is meant to reach PUBLIC archival URLs only, so
    block loopback / RFC1918 / link-local / reserved addresses and internal
    docker-compose / mDNS hostnames before the seed is handed to the crawler.

    Raises ValueError (surfaced as 400 by the API) on any non-public target."""
    host = (urllib.parse.urlsplit(url).hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("url has no host")
    # Non-public name shapes: bare localhost + docker-compose service DNS / mDNS
    # suffixes. Compose sidecars resolve on the project net (e.g. wbc-pywb,
    # wbc-redis-project_<pid>), which must never be a spider seed.
    if host == "localhost" or host.endswith(
        (".localhost", ".local", ".internal", ".lan", ".docker")
    ):
        raise ValueError("url host is not a public address")
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as e:
        raise ValueError(f"url host does not resolve: {host}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError("url host resolves to a non-public address")


class WbcProxy:
    """Per-project wayback-cache-proxy lifecycle (mirror of spawner.Spawner)."""

    def __init__(self, config, nets=None) -> None:
        self.cfg = config
        self.work = Path(config.spawner_work_dir or (Path(config.state_dir) / "projects"))
        d = getattr(config, "traefik_dynamic_dir", None)
        self.dyn: Path | None = Path(d) if d else None  # writes go through traefik_dir()
        self.network = config.stack_network
        self.image = config.wbc_image
        self.redis_image = config.wbc_redis_image
        self.pywb_image = config.wbc_pywb_image
        self.port = int(config.wbc_port)
        self.pywb_port = int(config.wbc_pywb_port)
        # guest reachability: publish each project's proxy on the virbr0 gateway at a
        # deterministic per-project host port (see config.py for the rationale).
        self.guest_gateway = str(getattr(config, "wbc_guest_gateway", "192.168.122.1"))
        # Per-project gateway hook (net-isolation): when the controller runs per-project
        # isolated nets it sets this to project_id -> that project's gateway (10.177.<idx>.1),
        # so each project's proxy publishes + is reached on ITS OWN gateway. Unset => the
        # single shared virbr0 gateway above (legacy shared-net behaviour).
        self.gateway_for: Callable[[str], str] | None = None
        # Per-project nets on: the gateway is DERIVED here (project-net gateway) even without the
        # controller hook, and up() creates the net before publishing on it. A standalone
        # WbcProxy therefore never publishes on virbr0 for an isolated project. The controller
        # passes its own manager so both share one in-memory pid->index registry.
        self.nets = None
        if getattr(config, "per_project_net", False):
            from .libvirt_net import LibvirtNetManager

            self.nets = nets if nets is not None else LibvirtNetManager(config)
        self.host_port_base = int(getattr(config, "wbc_host_port_base", 28800))
        self.host_port_span = int(getattr(config, "wbc_host_port_span", 1000))
        self.docker = shlex.split(config.docker_cmd)
        self.state_dir = Path(config.state_dir)
        self.state_file = self.state_dir / "wbc.json"
        # Guards the load-modify-save of the shared per-project (wbc.json) and global
        # (wbc-global.json) state files: without it two concurrent writers each load the
        # whole map, edit their own entry, and write back — the last writer silently drops
        # the other's change. Reentrant so a locked op can call another locked helper.
        self._state_lock = threading.RLock()
        # stack-wide auto-enable + inherited defaults (admin-managed at runtime).
        self.global_file = self.state_dir / "wbc-global.json"
        # per-project working files live in the artwork drive (research/68):
        # <drive>/work/archive/{warcs/, ca/, config.yaml}
        self.drives_root = config.drives_root_path

    # --- per-project network isolation -----------------------------------
    # The project net name + Traefik attach/detach live in rvmc.spawner (single source
    # of truth); wbc reuses them so its containers join the SAME proj_<pid> net as the
    # project's code-server and Traefik stays attached for routing.
    def _spawner(self):
        from .spawner import Spawner

        return Spawner(self.cfg)

    # --- per-project config persistence ----------------------------------
    def _load_state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except Exception:
            return {}

    def _save_state(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2))
        tmp.replace(self.state_file)

    # --- stack-wide auto-enable + inherited defaults ----------------------
    # Persisted in state/wbc-global.json. The static RvmcConfig values are the
    # boot/seed; once an admin writes here, this file wins. "auto_enable" means
    # every project gets its OWN wbc instance enabled by default (per-project
    # WARCs/config preserved) — NOT a single shared proxy.
    def _load_global(self) -> dict:
        try:
            return json.loads(self.global_file.read_text())
        except Exception:
            return {}

    def get_global(self) -> dict:
        """The stack-wide auto-enable flag + the defaults new auto-enabled projects
        inherit, merged over the static config seed so a bare/missing file still
        returns a complete object."""
        seed = {
            "auto_enable": bool(getattr(self.cfg, "wbc_auto_enable", False)),
            "target_date": self.cfg.wbc_target_date,
            "speed": _norm_speed(self.cfg.wbc_speed),
            "speed_user_override": bool(self.cfg.wbc_speed_user_override),
            "access_mode": self.cfg.wbc_access_mode,
            "live_fallback": True,
            # stack-wide default for HTTPS MITM (terminate TLS with our trusted CA).
            "https": bool(getattr(self.cfg, "wbc_https", True)),
        }
        g = {**seed, **self._load_global()}
        g["auto_enable"] = bool(g.get("auto_enable"))
        g.pop("auto_proxy", None)  # guest-proxy era knob, gone with the host intercept
        g["https"] = bool(g.get("https", True))
        g["speed"] = _norm_speed(g.get("speed"))
        if g.get("access_mode") not in ("open", "allowlist"):
            g["access_mode"] = "open"
        return g

    def set_global(
        self,
        *,
        auto_enable: bool | None = None,
        target_date: str | None = None,
        speed: str | None = None,
        speed_user_override: bool | None = None,
        access_mode: str | None = None,
        live_fallback: bool | None = None,
        https: bool | None = None,
    ) -> dict:
        """Update the stack-wide auto-enable flag + inherited defaults (admin)."""
        # Hold the lock across the WHOLE load-modify-write, not just the write: otherwise two
        # concurrent set_global callers each read the map, edit a different field, and the
        # second write clobbers the first's change (the lost-update this fix closes).
        with self._state_lock:
            g = self.get_global()
            if auto_enable is not None:
                g["auto_enable"] = bool(auto_enable)
            if https is not None:
                g["https"] = bool(https)
            if target_date is not None:
                td = "".join(ch for ch in target_date if ch.isdigit())[:8]
                if len(td) != 8:
                    raise ValueError("target_date must be YYYYMMDD")
                g["target_date"] = td
            if speed is not None:
                g["speed"] = _norm_speed(speed)
            if speed_user_override is not None:
                g["speed_user_override"] = bool(speed_user_override)
            if access_mode is not None:
                if access_mode not in ("open", "allowlist"):
                    raise ValueError("access_mode must be 'open' or 'allowlist'")
                g["access_mode"] = access_mode
            if live_fallback is not None:
                g["live_fallback"] = bool(live_fallback)
            self.global_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.global_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(g, indent=2))
            tmp.replace(self.global_file)
        return g

    def auto_enable_on(self) -> bool:
        return bool(self.get_global().get("auto_enable"))

    def _defaults(self) -> dict:
        # New projects inherit the stack-wide defaults (which seed from RvmcConfig),
        # so flipping the admin defaults changes what fresh projects start with.
        g = self.get_global()
        return {
            "enabled": False,
            "target_date": g["target_date"],
            "speed": _norm_speed(g["speed"]),
            "speed_user_override": bool(g["speed_user_override"]),
            "access_mode": g["access_mode"],
            "live_fallback": bool(g.get("live_fallback", True)),
            # Opt-in: follow archive redirects server-side for period clients that can't
            # (Director projector / IE4). Default off; browsers get the proper 302.
            "follow_redirects": bool(g.get("follow_redirects", False)),
            # The injected top bar adds markup (and an <a>) to every page. Works that parse
            # the page themselves (a Director work that counts links) need the bytes as archived: off.
            "header_bar": bool(g.get("header_bar", True)),
            # HTTPS MITM: terminate TLS at the proxy (needs the guest to trust our CA).
            # On when set; the controller installs the CA into the guest when it starts.
            # Inherits the stack-wide default.
            "https": bool(g.get("https", True)),
            # Per-guest-OS cert profile (research/30): which leaf hash / cipher floor
            # the proxy mints for THIS project's guests. Default conservative (SHA-1,
            # universal) — the controller bumps it per the guests' detected OS+SP.
            "cert_profile": "legacy_nosha2",
            "warcs": [],  # list[Warc-as-dict], display order == priority
        }

    def get_config(self, pid: str) -> dict:
        """Per-project wbc config (question 2/3 state), merged over defaults so a
        bare/old state file still returns a complete, UI-ready object."""
        cfg = {**self._defaults(), **self._load_state().get(pid, {})}
        cfg.pop("auto_proxy", None)  # guest-proxy era knob, gone with the host intercept
        cfg["warcs"] = sorted(cfg.get("warcs", []), key=lambda w: w.get("order", 0))
        return cfg

    def _put_config(self, pid: str, cfg: dict) -> None:
        # Re-load under the lock and overwrite only THIS pid's entry, so a concurrent write
        # to a different project (which loaded the map before we saved) is not clobbered.
        with self._state_lock:
            state = self._load_state()
            state[pid] = cfg
            self._save_state(state)

    def forget(self, pid: str) -> None:
        """Drop the project's entry from wbc.json (project delete). WARCs/CA in the drive stay."""
        with self._state_lock:
            state = self._load_state()
            if state.pop(pid, None) is not None:
                self._save_state(state)

    def prune(self, keep: set[str]) -> list[str]:
        """Drop wbc.json entries whose project is not in ``keep``; returns the dropped pids."""
        with self._state_lock:
            state = self._load_state()
            gone = sorted(set(state) - keep)
            if gone:
                self._save_state({k: v for k, v in state.items() if k in keep})
            return gone

    def is_enabled(self, pid: str) -> bool:
        return bool(self.get_config(pid).get("enabled"))

    def set_config(
        self,
        pid: str,
        *,
        target_date: str | None = None,
        speed: str | None = None,
        speed_user_override: bool | None = None,
        access_mode: str | None = None,
        live_fallback: bool | None = None,
        follow_redirects: bool | None = None,
        header_bar: bool | None = None,
        https: bool | None = None,
    ) -> dict:
        """Update the knobs (question 2/3). If the stack is up, re-render config.yaml
        and signal the proxy to live-reload (no restart). Returns the new config."""
        cfg = self.get_config(pid)
        if https is not None:
            cfg["https"] = bool(https)
        if target_date is not None:
            td = "".join(ch for ch in target_date if ch.isdigit())[:8]
            if len(td) != 8:
                raise ValueError("target_date must be YYYYMMDD")
            cfg["target_date"] = td
        if speed is not None:
            cfg["speed"] = _norm_speed(speed)
        if speed_user_override is not None:
            cfg["speed_user_override"] = bool(speed_user_override)
        if access_mode is not None:
            if access_mode not in ("open", "allowlist"):
                raise ValueError("access_mode must be 'open' or 'allowlist'")
            cfg["access_mode"] = access_mode
        if live_fallback is not None:
            cfg["live_fallback"] = bool(live_fallback)
        if follow_redirects is not None:
            cfg["follow_redirects"] = bool(follow_redirects)
        if header_bar is not None:
            cfg["header_bar"] = bool(header_bar)
        self._put_config(pid, cfg)
        # Re-render unconditionally: a PLUGIN-ONLY artwork (gateway for its own backend, archiving
        # off) still runs the proxy, so gating on `enabled` left its config.yaml frozen at the
        # values it was first rendered with — a speed change silently did nothing. Rendering is a
        # file write and the reload degrades to a no-op when nothing is listening, so this is safe
        # for a stopped stack too (the proxy reads config.yaml on next start regardless).
        self._render_config(pid, cfg)
        self._reload_proxy(pid)
        return cfg

    # --- per-project root: the drive's work/archive/ (research/68) --------
    def archive_dir(self, pid: str) -> Path:
        from vmctl_core.drive import ArtworkDrive

        d = ArtworkDrive(self.drives_root / pid).archive_dir
        d.mkdir(parents=True, exist_ok=True)
        return d

    # --- WARC store (question 1) -----------------------------------------
    def _warc_dir(self, pid: str) -> Path:
        d = self.archive_dir(pid) / "warcs"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # --- HTTPS MITM CA (per project, persisted) --------------------------
    def _ca_dir(self, pid: str) -> Path:
        """Where the proxy's persisted root CA lives (mounted into the container at
        /certs). The proxy generates ca.crt/ca.key here on first start if absent."""
        d = self.archive_dir(pid) / "ca"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def ca_cert_path(self, pid: str, hash_alg: str = "sha256") -> Path:
        """Path to the project's MITM root CA cert for a given signature hash.

        The proxy maintains BOTH a SHA-1 and a SHA-256 root under /certs (research/30):
        ``ca.crt`` (SHA-256, the historical name) and ``ca-sha1.crt`` (SHA-1). The
        controller installs whichever the guest's cert profile dictates.
        """
        name = "ca-sha1.crt" if (hash_alg or "").lower() == "sha1" else "ca.crt"
        return self._ca_dir(pid) / name

    def ca_cert_pem(self, pid: str, hash_alg: str = "sha256") -> bytes | None:
        """The MITM root CA cert (PEM) the guest must trust for ``hash_alg``, or None
        if it hasn't been generated yet (the proxy creates both on first start)."""
        p = self.ca_cert_path(pid, hash_alg)
        return p.read_bytes() if p.exists() else None

    def set_cert_profile(self, pid: str, profile: str) -> dict:
        """Set the project's per-guest-OS cert profile (research/30) and, if the
        stack is up, re-render config.yaml + live-reload so the proxy mints leaves
        with the matching hash. Returns the new config. The controller calls this
        once it has resolved the profile from the guests' OS+SP."""
        if profile not in CERT_PROFILES:
            raise ValueError(
                f"unknown cert_profile {profile!r}; expected one of {sorted(CERT_PROFILES)}"
            )
        cfg = self.get_config(pid)
        if cfg.get("cert_profile") == profile:
            return cfg
        cfg["cert_profile"] = profile
        self._put_config(pid, cfg)
        # Re-render unconditionally: a PLUGIN-ONLY artwork (gateway for its own backend, archiving
        # off) still runs the proxy, so gating on `enabled` left its config.yaml frozen at the
        # values it was first rendered with — a speed change silently did nothing. Rendering is a
        # file write and the reload degrades to a no-op when nothing is listening, so this is safe
        # for a stopped stack too (the proxy reads config.yaml on next start regardless).
        self._render_config(pid, cfg)
        self._reload_proxy(pid)
        return cfg

    def list_warcs(self, pid: str) -> list[dict]:
        return self.get_config(pid)["warcs"]

    def add_warc(
        self,
        pid: str,
        filename: str,
        fileobj,
        by: str,
        *,
        source: str = "upload",
        max_bytes: int = 0,
    ) -> dict:
        """Stream the WARC to disk (never fully buffered); ``max_bytes`` > 0 caps it and
        deletes the partial file when exceeded."""
        import uuid

        if not (filename or "").lower().endswith((".warc", ".warc.gz", ".arc", ".arc.gz")):
            raise ValueError("expected a .warc / .warc.gz file")
        wid = uuid.uuid4().hex[:12]
        path = self._warc_dir(pid) / f"{wid}.warc.gz"
        size = 0
        try:
            with path.open("wb") as out:
                while chunk := fileobj.read(1024 * 1024):
                    size += len(chunk)
                    if max_bytes and size > max_bytes:
                        raise ValueError(f"warc exceeds the max size ({max_bytes} bytes)")
                    out.write(chunk)
        except Exception:
            path.unlink(missing_ok=True)
            raise
        cfg = self.get_config(pid)
        rec = Warc(
            id=wid,
            name=sanitize_filename(filename),
            size=size,
            captured_date=_derive_captured_date(path),
            order=len(cfg["warcs"]),
            uploaded_at=datetime.now().isoformat(timespec="seconds"),
            by=by,
            source=source,
        )
        cfg["warcs"].append(asdict(rec))
        self._put_config(pid, cfg)
        # the WARC dir is mounted into pywb; re-index on next up. If running, kick
        # pywb to pick it up immediately (best-effort).
        if cfg.get("enabled"):
            self._reindex_pywb(pid)
        return asdict(rec)

    def remove_warc(self, pid: str, wid: str) -> dict:
        cfg = self.get_config(pid)
        rec = next((w for w in cfg["warcs"] if w["id"] == wid), None)
        if rec is None:
            raise KeyError(f"warc {wid!r} not found in project {pid!r}")
        (self._warc_dir(pid) / f"{wid}.warc.gz").unlink(missing_ok=True)
        cfg["warcs"] = [w for w in cfg["warcs"] if w["id"] != wid]
        # compact the order ranks
        for i, w in enumerate(sorted(cfg["warcs"], key=lambda w: w["order"])):
            w["order"] = i
        self._put_config(pid, cfg)
        if cfg.get("enabled"):
            self._reindex_pywb(pid)
        return rec

    def reorder_warcs(self, pid: str, order: list[str]) -> list[dict]:
        """Set WARC priority (question 3). ``order`` is the list of WARC ids,
        highest-priority first. Unknown ids ignored; missing ones keep their tail."""
        cfg = self.get_config(pid)
        by_id = {w["id"]: w for w in cfg["warcs"]}
        ranked: list[dict] = []
        for i, wid in enumerate(order):
            w = by_id.pop(wid, None)
            if w is not None:
                w["order"] = i
                ranked.append(w)
        # append any not mentioned, preserving their previous relative order
        for w in sorted(by_id.values(), key=lambda w: w["order"]):
            w["order"] = len(ranked)
            ranked.append(w)
        cfg["warcs"] = ranked
        self._put_config(pid, cfg)
        return ranked

    # --- rendering --------------------------------------------------------
    def _compose_file(self, pid: str) -> Path:
        return self.work / f"project_{pid}" / "wbc.compose.yml"

    def _config_file(self, pid: str) -> Path:
        return self.archive_dir(pid) / "config.yaml"

    def _admin_password_file(self, pid: str) -> Path:
        return self.archive_dir(pid) / "admin-password"

    def _admin_password(self, pid: str) -> str:
        """Per-project secret for the proxy's own ``/_admin/`` surface, minted once.

        The proxy publishes ``/_admin/cache/delete``, ``/crawl/recrawl`` and friends on the SAME
        port the guest is pointed at, and an empty password means "no auth required" upstream —
        so any guest could wipe or re-crawl its project's curated archive, which is conservation
        work, not a cache. Docker publishes that port by DNAT, so the host INPUT policy never
        sees it and cannot be the containment either.

        Persisted beside the CA so a restart keeps driving the same proxy; 0600, since anyone
        who can read it can clear the archive.
        """
        f = self._admin_password_file(pid)
        if f.is_file():
            return f.read_text().strip()
        secret = secrets.token_urlsafe(24)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(secret)
        with suppress(OSError):
            f.chmod(0o600)
        return secret

    def _route_file(self, pid: str) -> Path:
        return traefik_dir(self.cfg) / f"project_{pid}_wbc.yml"

    def _unconfigured(self) -> str:
        """Why no proxy can be brought up on this host ("" = configured)."""
        if not self.image:
            return WBC_IMAGE_UNSET
        try:
            traefik_dir(self.cfg)
        except RuntimeError as e:
            return f"wayback cache proxy disabled: {e}"
        return ""

    def _plugin_backends(self, pid: str, *, own_only: bool = False) -> list[tuple[str, str]]:
        """(hostname, base_url) for every backend-shim plugin available to this project — its OWN
        workspace (spawner.plugins_dir(pid)) plus the global registry dir (config.plugins_dir). Read
        straight from manifest.yaml so it works whether or not the plugin is loaded. These become the
        FIRST backends in the guest-proxy chain: a request to the plugin's backend_host is served by
        the plugin (via rvmc's internal /_plugin/<pid> route, reachable over host.docker.internal);
        anything it does not answer falls through to pywb/cache/wayback."""
        base = str(
            getattr(self.cfg, "wbc_plugin_base_url", "http://host.docker.internal:8000/_plugin")
        )
        dirs: list[Path] = []
        with contextlib.suppress(Exception):
            dirs.append(self._spawner().plugins_dir(pid))
        gd = None if own_only else getattr(self.cfg, "plugins_dir", None)
        if gd:
            dirs.append(Path(gd))
        seen: set[str] = set()
        out: list[tuple[str, str]] = []
        for d in dirs:
            if not d or not Path(d).is_dir():
                continue
            for child in sorted(Path(d).iterdir()):
                mf = child / "manifest.yaml"
                if not mf.is_file():
                    continue
                try:
                    m = yaml.safe_load(mf.read_text(encoding="utf-8")) or {}
                except Exception:
                    continue
                host = str(m.get("backend_host") or "").strip()
                if host and host not in seen:
                    seen.add(host)
                    out.append((host, f"{base.rstrip('/')}/{pid}"))
        return out

    def _render_chain(self, cfg: dict) -> str:
        """The backend chain: PLUGIN backends FIRST (a legacy artwork's own modern-sources backend),
        then the WARC-resolution order (question 3) — pywb -> cache -> wayback. So the guest's calls to
        a shim's backend_host are served by the plugin, and everything else falls through to the
        archive/live web."""
        lines: list[str] = []
        for host, base_url in self._plugin_backends(str(cfg.get("_pid", ""))):
            lines.append("    - type: local")
            lines.append(f'      base_url: "{base_url}"')
            lines.append("      hostnames:")
            lines.append(f'        - "{host}"')
        # The ARCHIVE backends (pywb -> cache -> wayback) are added ONLY when archiving is enabled.
        # A plugin-only artwork (gateway for its own backend, no archived web) gets a chain of just
        # its plugin backend(s) — decoupling "enable archiving" from "make the plugin reachable".
        if cfg.get("enabled"):
            if cfg["warcs"]:
                # one pywb collection holds all the project's WARCs; pywb resolves the
                # snapshot nearest target_date within it.
                lines.append("    - type: pywb")
                lines.append(
                    f'      base_url: "http://wbc-pywb-project_{cfg["_pid"]}:{self.pywb_port}"'
                )
                lines.append('      collection: "web"')
            lines.append("    - type: cache")
            if cfg.get("live_fallback", True):
                lines.append("    - type: wayback")
        return "\n".join(lines)

    def _render_config(self, pid: str, cfg: dict) -> Path:
        cfg = {**cfg, "_pid": pid}
        path = self._config_file(pid)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Per-guest-OS cert profile (research/30): map the project's cert_profile to
        # the proxy's leaf_hash/cipher_profile/tls_min. Default conservative (SHA-1)
        # so a pre-SP3 guest can always validate; the controller bumps it when the
        # runtime SP probe proves SHA-2 support. SHA-1 still validates everywhere.
        leaf_hash, cipher_profile, tls_min = CERT_PROFILES.get(
            cfg.get("cert_profile", "legacy_nosha2"), CERT_PROFILES["legacy_nosha2"]
        )
        path.write_text(
            _CONFIG.format(
                pid=pid,
                port=self.port,
                target_date=cfg["target_date"],
                speed=cfg["speed"],
                speed_override="true" if cfg["speed_user_override"] else "false",
                follow_redirects="true" if cfg.get("follow_redirects") else "false",
                header_bar="true" if cfg.get("header_bar", True) else "false",
                access_mode=cfg["access_mode"],
                https_enabled="true" if cfg.get("https", True) else "false",
                leaf_hash=leaf_hash,
                cipher_profile=cipher_profile,
                tls_min=tls_min,
                gateway=self.guest_gateway_for(pid),
                chain=self._render_chain(cfg),
                admin_password=self._admin_password(pid),
            )
        )
        return path

    # --- docker / proxy plumbing -----------------------------------------
    def _compose(self, pid: str, *args: str, timeout: float = 300) -> subprocess.CompletedProcess:
        from .spawner import run_compose

        cf = self._compose_file(pid)
        return run_compose(
            [*self.docker, "compose", "-f", str(cf), "-p", f"project_{pid}", *args],
            cf.parent,
            timeout=timeout,
        )

    def proxy_addr(self, pid: str) -> str:
        """The proxy's address ON THE STACK NETWORK (compose DNS) — used by the
        controller itself (admin POST / redis) which runs on the docker network. NOT
        usable from the guest; use guest_proxy_addr() for that."""
        return f"wbc-project_{pid}:{self.port}"

    # --- guest reachability (the address the guest VM can actually use) ----
    def host_port(self, pid: str) -> int:
        """Deterministic per-project host port the proxy is published on. Derived from
        the numeric part of the pid so it's stable across restarts; non-numeric pids
        hash into the span. Collisions across projects are avoided by the span being
        large relative to the project count (docker rejects a true clash at `up`)."""
        digits = "".join(ch for ch in str(pid) if ch.isdigit())
        if digits:
            n = int(digits)
        else:
            # NB: NOT Python's hash() — it's salted per process (PYTHONHASHSEED), so the
            # port would change on every rvmc restart and stop matching the published one.
            import hashlib

            n = int(hashlib.md5(str(pid).encode()).hexdigest()[:8], 16)
        return self.host_port_base + (n % self.host_port_span)

    def guest_gateway_for(self, pid: str) -> str:
        """The gateway IP the guest reaches this project's proxy on. The project's OWN
        isolated-net gateway when per-project nets are on (set by the controller), else
        the single shared virbr0 gateway."""
        if self.gateway_for is not None:
            return self.gateway_for(pid)
        if self.nets is not None:
            return str(self.nets.project_net(pid).gateway)
        return self.guest_gateway

    def guest_proxy_addr(self, pid: str) -> str:
        """The HTTP(S) proxy address the GUEST browser should be pointed at:
        <project gateway>:<published host port>. Reachable from the guest's libvirt net
        (the guest is NOT on the docker network, so the compose DNS name won't work)."""
        return f"{self.guest_gateway_for(pid)}:{self.host_port(pid)}"

    def _admin_post(self, pid: str, path: str, form: dict | None = None) -> bool:
        """POST to the proxy's built-in /_admin/ over the stack network (used to
        drive the crawler — questions 4). Best-effort; never raises. The controller
        reaches the proxy container by its compose DNS name on the stack network."""
        url = f"http://{self.proxy_addr(pid)}{path}"
        data = urllib.parse.urlencode(form or {}).encode()
        try:
            req = urllib.request.Request(url, data=data, method="POST")
            token = base64.b64encode(f"admin:{self._admin_password(pid)}".encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
            with urllib.request.urlopen(req, timeout=10):
                return True
        except Exception:
            return False

    def _reindex_pywb(self, pid: str) -> None:
        """Re-add WARCs to the pywb collection without a full restart (best-effort)."""
        with contextlib.suppress(Exception):
            self._compose(
                pid,
                "exec",
                "-T",
                "wbc-pywb",
                "sh",
                "-c",
                "wb-manager add web /webarchive/collections/web/archive/*.warc.gz",
            )

    def _reload_proxy(self, pid: str) -> None:
        """Signal the proxy to live-reload its config (README "Live Config Reload":
        PUBLISH wayback:config_reload reload). Done via redis if available, else a
        no-op — the rendered config.yaml is read on next restart regardless."""
        # `wbc-redis-project_<pid>` is a DOCKER-NETWORK name: it resolves inside the compose
        # network and nowhere else, so connecting to it from the controller (which runs on the
        # host, not in that network) always failed and the reload was a silent no-op — a config
        # change looked applied and changed nothing on the wire until the container restarted.
        # Publish through the container instead, which works from the host by construction.
        with contextlib.suppress(Exception):
            subprocess.run(
                [
                    *self.docker,
                    "exec",
                    f"wbc-redis-project_{pid}",
                    "redis-cli",
                    "publish",
                    "wayback:config_reload",
                    "reload",
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )

    # --- crawler / pre-spider (question 4) --------------------------------
    def spider(self, pid: str, url: str, depth: int = 1, *, recrawl: bool = False) -> dict:
        """Kick off a prefetch crawl of ``url`` into the project's curated cache.
        Adds the seed and starts the crawler via the proxy's built-in admin. The
        captured pages can later be exported to a WARC (export_warc)."""
        if not self.is_enabled(pid):
            raise RuntimeError("enable the wayback proxy first")
        url = (url or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        _reject_ssrf_seed(url)
        ok_seed = self._admin_post(
            pid, "/_admin/crawl/add", {"url": url, "depth": str(max(0, int(depth)))}
        )
        ok_start = self._admin_post(pid, "/_admin/crawl/" + ("recrawl" if recrawl else "start"))
        return {
            "ok": ok_seed and ok_start,
            "seeded": ok_seed,
            "started": ok_start,
            "url": url,
            "depth": depth,
        }

    def spider_status(self, pid: str) -> dict:
        """Crawl progress (question 4). Read from the proxy's redis if reachable;
        otherwise a graceful 'unknown' so the UI degrades instead of erroring."""
        out: dict = {"state": "unknown", "progress": {}, "seeds": [], "log": []}
        try:
            import redis  # optional

            r = redis.Redis(host=f"wbc-redis-project_{pid}", port=6379, socket_timeout=3)
            raw = r.hgetall("crawl:status") or {}
            st = raw.get(b"state", b"idle")
            out["state"] = st.decode() if isinstance(st, bytes) else st
            prog = raw.get(b"progress", b"{}")
            out["progress"] = json.loads(prog.decode() if isinstance(prog, bytes) else prog)
            seeds = r.hgetall("crawl:seeds") or {}
            out["seeds"] = [
                {
                    "url": (k.decode() if isinstance(k, bytes) else k),
                    "depth": int(v.decode() if isinstance(v, bytes) else v),
                }
                for k, v in seeds.items()
            ]
            out["log"] = [
                (ln.decode() if isinstance(ln, bytes) else ln)
                for ln in (r.lrange("crawl:log", 0, 49) or [])
            ]
        except Exception as e:  # redis missing/unreachable — non-fatal
            out["detail"] = str(e)
        return out

    # --- lifecycle --------------------------------------------------------
    def _has_plugin_backends(self, pid: str) -> bool:
        """The project has at least one backend-shim plugin of its OWN (in its workspace). Global
        registry shims do not count: they are visible to every project, so counting them made every
        project "need" a gateway and auto_proxy baked the proxy into guests of wbc-off projects
        (golden rebake 2026-10-15). They still join the chain once the gateway runs."""
        return bool(self._plugin_backends(pid, own_only=True))

    def gateway_needed(self, pid: str) -> bool:
        """The guest gateway (wbc proxy) must run for this project — either a backend-shim PLUGIN is
        present (plugin-first routing) OR archiving is enabled. Decouples the gateway from archiving:
        a plugin-only artwork gets the gateway without turning on the archive stack."""
        return self.is_enabled(pid) or self._has_plugin_backends(pid)

    def _render_compose(self, pid: str, cfg: dict, cfg_path: Path) -> str:
        """Assemble the compose: proxy + redis always (the proxy hard-requires redis); the pywb WARC
        sidecar ONLY when archiving is enabled. So a plugin-only gateway does not spin pywb."""
        archiving = bool(cfg.get("enabled"))
        depends = "wbc-redis, wbc-pywb" if archiving else "wbc-redis"
        parts = [
            _COMPOSE_PROXY.format(
                pid=pid,
                image=self.image,
                redis_image=self.redis_image,
                uid=os.getuid(),
                gid=os.getgid(),
                port=self.port,
                depends=depends,
                cfg_host=cfg_path.resolve(),
                ca_host=self._ca_dir(pid).resolve(),
                gateway=self.guest_gateway_for(pid),
                host_port=self.host_port(pid),
            )
        ]
        if archiving:
            parts.append(
                _SVC_PYWB.format(
                    pid=pid,
                    pywb_image=self.pywb_image,
                    pywb_port=self.pywb_port,
                    warc_host=self._warc_dir(pid).resolve(),
                )
            )
        parts.append(_COMPOSE_TAIL.format(pid=pid, net=self._spawner().project_net(pid)))
        return "".join(parts)

    # --- in-flight marker: an up/down an rvmc restart cut short --------------
    def _inflight_file(self, pid: str) -> Path:
        return self._compose_file(pid).parent / "wbc.inflight"

    @contextmanager
    def _in_flight(self, pid: str, *, purge: bool = False):
        """Mark the project's gateway as converging for the duration of an up/down. The marker
        outlives the call only when rvmc dies inside it; ``resume_inflight`` finishes those.
        It carries a down's purge intent, so a resumed down still drops the redis volume."""
        f = self._inflight_file(pid)
        mark = {"at": datetime.now().isoformat(timespec="seconds"), "purge": purge}
        with suppress(FileNotFoundError):  # no project dir: nothing was ever up
            f.write_text(json.dumps(mark))
        try:
            yield
        finally:
            f.unlink(missing_ok=True)

    def resume_inflight(self) -> list[dict]:
        """rvmc start: converge every project whose up/down a restart cut (marker left) to its
        persisted intent: up if the gateway is needed (archiving on or a plugin), else down.
        The compose call of the old rvmc runs on in its own scope; the project lock makes this
        converge wait for it. Per-project best-effort."""
        out: list[dict] = []
        for f in sorted(self.work.glob("project_*/wbc.inflight")):
            pid = f.parent.name.removeprefix("project_")
            action = "up" if self.gateway_needed(pid) else "down"
            try:
                mark = json.loads(f.read_text())
            except (OSError, ValueError):  # pre-JSON marker (bare timestamp): no purge recorded
                mark = {}
            purge = isinstance(mark, dict) and mark.get("purge") is True
            try:
                r = self.up(pid) if action == "up" else self.down(pid, purge=purge)
                rec = {"pid": pid, "converge": action, "ok": bool(r.get("ok"))}
                if action == "down" and purge:
                    rec["purged"] = True
                if not rec["ok"]:
                    rec["error"] = r.get("error") or r.get("log") or "converge failed"
            except Exception as e:
                rec = {"pid": pid, "converge": action, "ok": False, "error": str(e)}
            out.append(rec)
        return out

    def up(self, pid: str) -> dict:
        """:meth:`_up` under the in-flight marker."""
        if err := self._unconfigured():
            return {"ok": False, "gateway": False, "error": err}
        self._compose_file(pid).parent.mkdir(parents=True, exist_ok=True)
        with self._in_flight(pid):
            return self._up(pid)

    def _up(self, pid: str) -> dict:
        """Converge the gateway to the CURRENT config: render config.yaml (chain = plugins first, +
        the archive backends iff archiving) + compose (proxy+redis, +pywb iff archiving), bring it up,
        write the route. Does NOT change the archiving flag — use enable_archiving/disable_archiving
        for that, or ensure_gateway to bring the gateway up for a plugin. Idempotent."""
        cfg = self.get_config(pid)
        # The proxy is published on the project gateway: that IP exists only once the project's
        # libvirt net is up. Before a project's first VM start it is not, and `compose up` fails
        # to bind (2026-10-16: wbc enable on a fresh project). Create/start the net first; a
        # legacy shared-net project resolves to virbr0 and needs nothing.
        if self.nets is not None and self.guest_gateway_for(pid) != self.guest_gateway:
            try:
                self.nets.ensure(pid)
            except Exception as e:
                return {"ok": False, "gateway": False, "error": f"project net: {e}"}
        cfg_path = self._render_config(pid, cfg)
        cf = self._compose_file(pid)
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(self._render_compose(pid, cfg, cfg_path))
        # A proxy container that is not running (a restart loop after a failed bind, detached
        # from its net) is not repaired by a plain `up -d`, which sees an unchanged config and
        # leaves it as is: recreate it.
        recreate = [] if self.proxy_running(pid) else ["--force-recreate"]
        # NB: NO --remove-orphans. wbc shares the compose project name (project_<pid>) with the
        # code-server, which the spawner brings up from a DIFFERENT compose file (service `code`).
        # --remove-orphans reaps every container in the project not in THIS file → it would delete
        # the running code-server. The spawner's own up() omits it for the same reason.
        r = self._compose(pid, "up", "-d", *recreate)
        # Per-project isolation: wbc shares the project's private net (proj_<pid>) with
        # its code-server. Ensure Traefik is attached so /project_<pid>/wbc/ still routes
        # (no-op if the spawner already attached it for the code-server).
        self._spawner()._attach_traefik(pid)
        self._route_file(pid).parent.mkdir(parents=True, exist_ok=True)
        self._route_file(pid).write_text(_ROUTE.format(pid=pid, port=self.port))
        return {
            "ok": r.returncode == 0,
            "enabled": bool(cfg.get("enabled")),
            "gateway": True,
            "path": f"/project_{pid}/wbc/",
            "proxy": self.guest_proxy_addr(pid),  # the address the GUEST uses
            "stack_proxy": self.proxy_addr(pid),  # compose-DNS (controller-side)
            "log": (r.stderr or r.stdout).strip()[-400:],
        }

    def enable_archiving(self, pid: str) -> dict:
        """Turn ON archived-web serving (pywb/cache/wayback) and converge the gateway."""
        if err := self._unconfigured():
            raise RuntimeError(err)
        cfg = self.get_config(pid)
        cfg["enabled"] = True
        self._put_config(pid, cfg)
        return self.up(pid)

    def disable_archiving(self, pid: str, *, purge: bool = False) -> dict:
        """Turn OFF archiving. Keep the gateway running if a plugin still needs it (re-converge to a
        plugin-only chain, dropping pywb); otherwise tear the gateway down."""
        cfg = self.get_config(pid)
        cfg["enabled"] = False
        self._put_config(pid, cfg)
        if self._has_plugin_backends(pid):
            return {**self.up(pid), "enabled": False}
        return self.down(pid, purge=purge)

    def ensure_gateway(self, pid: str) -> dict:
        """Bring the gateway up iff the project needs it (a plugin OR archiving). No-op flag change —
        used on VM start so a plugin-only artwork's backend is reachable without enabling archiving."""
        if not self.gateway_needed(pid):
            return {"ok": True, "gateway": False}
        return self.up(pid)

    def down(self, pid: str, *, purge: bool = False) -> dict:
        """:meth:`_down` under the in-flight marker."""
        with self._in_flight(pid, purge=purge):
            return self._down(pid, purge=purge)

    def _down(self, pid: str, *, purge: bool = False) -> dict:
        """Disable: stop+remove the stack (and the redis cache volume on purge),
        delete the route, clear the enabled flag. WARC files on disk are kept.

        ``compose down`` can exit non-zero while containers survive (2026-10-15: a Mac OS 9 project's redis
        kept running after an ``ok``) or hang: 2026-10-16 the daemon wedged on the force-kill of
        pywb (it ignores SIGTERM as PID 1) and ``down`` ran into the 300 s timeout, leaving the
        exited container, the net and the route. So: a short stop timeout and a bounded
        ``down``, then ``docker rm -f`` whatever wbc container is left, then verify with
        ``docker ps``; any wbc container left = ``ok: False`` and the route/net stay so a retry
        can finish."""
        try:
            r = self._compose(pid, "down", "-t", "5", *(["-v"] if purge else []), timeout=60)
            log = (r.stderr or r.stdout).strip()[-400:]
        except subprocess.TimeoutExpired:
            log = "compose down timed out after 60 s"
        left = [n for n in self._containers_left(pid) if not n.startswith("<")]
        if left:
            subprocess.run(
                [*self.docker, "rm", "-f", *left], capture_output=True, text=True, timeout=60
            )
        left = self._containers_left(pid)
        if left:
            return {
                "ok": False,
                "error": f"containers left after compose down + rm -f: {', '.join(left)}",
                "log": log,
            }
        if purge:  # compose down -v did not get that far if it hung; -f: absent is fine
            subprocess.run(
                [*self.docker, "volume", "rm", "-f", f"project_{pid}_wbc_{pid}_redis"],
                capture_output=True,
                text=True,
                timeout=60,
            )
        # Detach Traefik + GC the net only if the code-server fragment isn't still on the
        # shared project net (the spawner's helper checks remaining members first).
        self._spawner()._teardown_net(pid)
        if self.dyn and (route := self._route_file(pid)).exists():
            route.unlink()
        cfg = self.get_config(pid)
        cfg["enabled"] = False
        self._put_config(pid, cfg)
        return {"ok": True, "enabled": False, "purged": purge}

    def proxy_running(self, pid: str) -> bool:
        """The proxy container runs, is not in a restart loop, and is attached to a network.
        False when it is absent or docker cannot be asked."""
        try:
            r = subprocess.run(
                [
                    *self.docker,
                    "inspect",
                    "-f",
                    "{{.State.Status}} {{.State.Restarting}} {{len .NetworkSettings.Networks}}",
                    f"wbc-project_{pid}",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception:
            return False
        if r.returncode != 0:
            return False
        status, restarting, nets = [*r.stdout.split(), "", "", "0"][:3]
        return status == "running" and restarting == "false" and nets.isdigit() and int(nets) > 0

    def proxy_image(self, pid: str) -> str | None:
        """The image reference the proxy container was created from (``.Config.Image``, the
        compose ``image:`` string incl. ``@sha256:`` digest). None when docker cannot say."""
        try:
            r = subprocess.run(
                [*self.docker, "inspect", "-f", "{{.Config.Image}}", f"wbc-project_{pid}"],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception:
            return None
        if r.returncode != 0:
            return None
        return r.stdout.strip() or None

    def reconcile_images(self, pids: list[str]) -> list[dict]:
        """Recreate every RUNNING proxy whose image is not the configured ``wbc_image`` pin, so a
        pin bump (Renovate + autodeploy) reaches stacks that run across the rvmc restart. The pin
        carries the digest, so a same-tag rebuild differs too. ``up`` re-renders the compose and
        ``up -d`` recreates only changed services (redis/pywb stay). Stopped stacks are left
        alone. Per-project best-effort: one failure does not stop the rest. Skipped (one log line)
        when no image is configured."""
        if not self.image:
            log.warning("wbc image reconcile skipped: %s", WBC_IMAGE_UNSET)
            return []
        out: list[dict] = []
        for pid in pids:
            try:
                if not self.proxy_running(pid):
                    continue
                old = self.proxy_image(pid)
                if old == self.image:
                    continue
                r = self.up(pid)
                now = self.proxy_image(pid)
                ok = bool(r.get("ok")) and now == self.image and self.proxy_running(pid)
                rec = {"pid": pid, "ok": ok, "old": old, "new": self.image}
                if not ok:
                    rec["error"] = r.get("error") or r.get("log") or f"image after up: {now}"
                out.append(rec)
            except Exception as e:
                out.append(
                    {"pid": pid, "ok": False, "old": None, "new": self.image, "error": str(e)}
                )
        return out

    def _containers_left(self, pid: str) -> list[str]:
        """Names of this project's wbc containers in ANY state (the code-server shares the
        compose project name, so match the wbc container names, not the compose label)."""
        r = subprocess.run(
            [
                *self.docker,
                "ps",
                "-a",
                "--filter",
                f"name=^wbc-(redis-|pywb-)?project_{pid}$",
                "--format",
                "{{.Names}}",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if r.returncode != 0:
            return [f"<docker ps failed: {(r.stderr or '').strip()[-200:]}>"]
        return r.stdout.split()

    def enable_all(self, pids: list[str]) -> list[dict]:
        """Backfill: enable the wbc for every given project (each its own instance).
        Best-effort per project — one failure (e.g. image not built) doesn't abort
        the rest. Returns a per-project result list."""
        out: list[dict] = []
        for pid in pids:
            try:
                r = self.enable_archiving(pid)
                out.append(
                    {"pid": pid, "ok": bool(r.get("ok")), **{k: r[k] for k in ("log",) if k in r}}
                )
            except Exception as e:
                out.append({"pid": pid, "ok": False, "error": str(e)})
        return out

    def disable_all(self, pids: list[str], *, purge: bool = False) -> list[dict]:
        """Disable the wbc for every given project. Best-effort per project."""
        out: list[dict] = []
        for pid in pids:
            try:
                r = self.down(pid, purge=purge)
                out.append({"pid": pid, "ok": bool(r.get("ok"))})
            except Exception as e:
                out.append({"pid": pid, "ok": False, "error": str(e)})
        return out

    def status(self, pid: str) -> dict:
        cfg = self.get_config(pid)
        r = self._compose(pid, "ps", "--format", "{{.Service}}={{.State}}")
        out = (r.stdout or "").strip()
        return {
            "enabled": cfg["enabled"],
            "running": "running" in out,
            "route": bool(self.dyn and self._route_file(pid).exists()),
            "path": f"/project_{pid}/wbc/",
            # the guest-reachable proxy address (was wbc-project_<pid>:8888, which the
            # guest can't resolve/reach — fixed here).
            "proxy": self.guest_proxy_addr(pid),
            "stack_proxy": self.proxy_addr(pid),
            "https": bool(cfg.get("https", True)),
            "ca_present": self.ca_cert_path(pid).exists(),
            "target_date": cfg["target_date"],
            "speed": cfg["speed"],
            "access_mode": cfg["access_mode"],
            "warc_count": len(cfg["warcs"]),
            "detail": out,
        }


# Traefik file-provider route: path-based, strips the prefix. Trailing slash so
# /project_1/ doesn't catch /project_10/ (research/24 §3 / R3).
# security/47 (C3/M3): gate the wbc route with the SAME uniform chain as code-server
# (spawner._ROUTE): strip-ak (drop any forged X-authentik-* identity headers) ->
# authentik@file (a REAL Authentik session; 302->login when unauth, and re-injects the
# verified identity) -> p-<pid>-wbc-authz (the controller's per-project membership check)
# -> p-<pid>-wbc-strip (strip the path prefix before the backend). strip-ak MUST run
# before the forwardAuth so client-supplied auth headers are removed before the outpost
# re-injects them — otherwise /authz trusts forged headers and real users get no identity.
_ROUTE = """\
http:
  routers:
    p-{pid}-wbc:
      rule: "PathPrefix(`/project_{pid}/wbc/`)"
      entrypoints: [web]
      service: p-{pid}-wbc
      middlewares: [strip-ak@file, authentik@file, inject-proxy@file, p-{pid}-wbc-authz, p-{pid}-wbc-strip]
  middlewares:
    p-{pid}-wbc-strip:
      stripPrefix:
        prefixes: ["/project_{pid}/wbc"]
    p-{pid}-wbc-authz:
      forwardAuth:
        address: "http://host.docker.internal:8000/api/v1/projects/{pid}/authz"
        trustForwardHeader: true
  services:
    p-{pid}-wbc:
      loadBalancer:
        servers:
          - url: "http://wbc-project_{pid}:{port}"
"""
