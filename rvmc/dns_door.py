"""DNS door: make a project's baked HOSTNAMES resolve to the virbr0 gateway.

The transparent intercept (``rvmc.transparent``) catches a guest's raw-socket tcp :80 at
the host firewall by DNAT — but ONLY once the packet is *addressed to a real IP*. A period
artwork that resolves ``www.example.com`` itself and connects to whatever it got is caught;
one whose baked target is a DEAD or CONSTRUCTED hostname never gets an IP at all — its own
DNS lookup NXDOMAINs and it never opens the socket. The per-artwork workaround has been to
patch the baked IP by hand; the systemic fix is this door.

autopsy already records which hostnames a work reaches in the analysis→revival contract
(``analysis/network-config.json``, :mod:`vmctl_core.network_config`): ``Dns.seed_hosts`` and
every ``Endpoint.host``. This door reads that contract per project and writes one libvirt
dnsmasq ``<dns><host>`` record per hostname pointing at the gateway (192.168.122.1), using the
SAME ``virsh net-update ... dns-host`` primitive the guest web store uses (``--live --config``,
which reloads the running dnsmasq via libvirt). The guest's baked hostname then resolves to the
gateway → its :80 connect lands on the transparent listener → the router / wbc ladder.

Applied on wbc/router enable (proxy-apply), cleaned up on disable. Idempotent, best-effort —
a virsh hiccup must never break proxy-apply. Dependency-injected (``load_network_config`` /
``run``) so tests drive it against a fake contract with no virsh.

Known limits (flagged, not fixed here):
  * ``Dns.wildcard`` — catch-all for *unresolved constructed* names — has no libvirt dns-host
    equivalent (that needs a dnsmasq ``address=/#/<gw>`` directive, i.e. editing the network's
    dnsmasq config, which libvirt regenerates). We seed the explicit hosts and surface
    ``wildcard`` in the result so the caller/MR can decide; the wildcard itself is future work.
  * cross-project host collision — two projects baking the SAME hostname both point it at the
    one gateway (identical record); a ``clear`` of one transiently drops it, but the other's
    apply is idempotent and re-adds it. Acceptable for best-effort greenfield.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import subprocess
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Callable

from vmctl_core.network_config import NetworkConfig

logger = logging.getLogger(__name__)

# Every record we write points a baked hostname at the gateway; teardown is keyed by the
# per-project hostname set (tracked in-memory + re-derivable from the contract), so this tag
# is documentation only — libvirt dns-host XML carries no comment field.
_TAG = "rvmc-dns-door"


def hostnames_from_config(cfg: NetworkConfig) -> list[str]:
    """The baked hostnames a work reaches, from the autopsy contract: ``Dns.seed_hosts`` +
    every ``Endpoint.host`` (or the host parsed out of ``Endpoint.url``). IP literals and the
    loopback/gateway are dropped — only real DNS names that would otherwise NXDOMAIN qualify."""
    hosts: set[str] = set()
    for h in cfg.dns.seed_hosts:
        if h and h.strip():
            hosts.add(h.strip())
    for ep in cfg.endpoints:
        if ep.host and ep.host.strip():
            hosts.add(ep.host.strip())
        elif ep.url and ep.url.strip():
            raw = ep.url.strip()
            parsed = urllib.parse.urlsplit(raw if "://" in raw else "http://" + raw)
            if parsed.hostname:
                hosts.add(parsed.hostname)
    return sorted(h for h in hosts if _is_dns_name(h))


def _is_dns_name(host: str) -> bool:
    """True for a resolvable DNS name we should seed. False for an IP literal (already
    routable — the transparent DNAT catches IP:80), loopback/localhost, and bare
    single-label names (no dot — noise, not a baked FQDN a work would NXDOMAIN on)."""
    if host.lower() in ("localhost", "localhost.localdomain"):
        return False
    if "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False  # an IP literal — no DNS record needed
    except ValueError:
        return True


class ProjectDnsDoor:
    """Per-project libvirt dnsmasq record writer for baked hostnames. One instance for the
    whole stack; per-project state is only the applied hostname set (for leak-free teardown).

    Dependency-injected: ``load_network_config(pid)`` returns the project's parsed contract
    (or ``None``) and ``run`` is the subprocess runner (swapped in tests)."""

    def __init__(
        self,
        config,
        *,
        load_network_config: Callable[[str], NetworkConfig | None],
        net_gateway_for: Callable[[str], tuple[str, str] | None] | None = None,
        run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        self.cfg = config
        self.uri = str(getattr(config, "libvirt_uri", "qemu:///system"))
        self.net = str(getattr(config, "network", "default"))
        self.gateway = str(getattr(config, "wbc_guest_gateway", "192.168.122.1"))
        self._load = load_network_config
        # net-isolation: each project's baked hostnames must land in ITS OWN net's dnsmasq
        # pointing at ITS OWN gateway (else two projects baking the same hostname collide on
        # the one shared net). Resolves (net_name, gateway) per pid; defaults to the shared
        # net/gateway above when unset (legacy shared-virbr0).
        self._net_gateway_for = net_gateway_for
        self._run = run
        self._applied: dict[str, tuple[str, ...]] = {}
        self._lock = threading.Lock()

    def _resolve(self, project_id: str) -> tuple[str, str]:
        """(net_name, gateway) for this project — its own isolated net when per-project nets
        are on, else the single shared net."""
        if self._net_gateway_for is not None:
            with contextlib.suppress(Exception):
                ng = self._net_gateway_for(project_id)
                if ng is not None:
                    return ng
        return self.net, self.gateway

    @classmethod
    def for_controller(cls, ctl) -> ProjectDnsDoor:
        """Wire against the live controller: the contract comes from the project's artwork
        drive (``ctl.drive(pid).load_network_config()``); the net + gateway are the project's
        own isolated net when per-project isolation is on."""

        def _net_gateway_for(pid: str) -> tuple[str, str] | None:
            if getattr(ctl.config, "per_project_net", False):
                pn = ctl.libvirt_nets.for_pid(pid)
                if pn is not None:
                    return pn.name, pn.gateway
            return None

        return cls(
            ctl.config,
            load_network_config=lambda pid: ctl.drive(pid).load_network_config(),
            net_gateway_for=_net_gateway_for,
        )

    # --- per-project apply / clear (called on proxy-apply / -clear) --------
    def apply(self, project_id: str) -> dict:
        """Seed the project's baked hostnames as gateway-pointing dns-host records. Idempotent;
        best-effort. No contract or no seedable hosts → a clean no-op result."""
        try:
            cfg = self._load(project_id)
        except Exception as e:  # a drive/contract read must never break proxy-apply
            return {"ok": False, "error": f"load: {e}"}
        if cfg is None:
            return {"ok": True, "skipped": "no network-config", "hosts": []}
        net, gateway = self._resolve(project_id)
        hosts = hostnames_from_config(cfg)
        result: dict = {
            "ok": True,
            "net": net,
            "hosts": hosts,
            "wildcard": cfg.dns.wildcard,
            "records": {},
        }
        if not hosts:
            return result
        existing = self._existing_hosts(net)
        if existing is None:
            return {"ok": False, "error": "net-dumpxml failed", "hosts": hosts}
        for h in hosts:
            result["records"][h] = self._ensure_host(h, existing.get(h), net, gateway)
        with self._lock:
            self._applied[project_id] = tuple(hosts)
        return result

    def clear(self, project_id: str) -> dict:
        """Remove the records this project seeded (tracked set, else re-derived from the
        contract). Best-effort; a shared hostname another project needs is re-added by that
        project's idempotent apply."""
        with self._lock:
            hosts: tuple[str, ...] | None = self._applied.pop(project_id, None)
        if hosts is None:
            try:
                cfg = self._load(project_id)
            except Exception:
                cfg = None
            hosts = tuple(hostnames_from_config(cfg)) if cfg is not None else ()
        net, gateway = self._resolve(project_id)
        removed: dict = {}
        for h in hosts:
            removed[h] = self._delete_host(h, net, gateway)
        return {"ok": True, "removed": removed}

    # --- libvirt net-update helpers (mirror rvmc.webstore.ensure_dns) -------
    def _host_xml(self, hostname: str, gateway: str) -> str:
        return f"<host ip='{gateway}'><hostname>{hostname}</hostname></host>"

    def _existing_hosts(self, net: str) -> dict[str, str] | None:
        """hostname → ip for every current ``<dns><host>`` on the network, or None on dump
        failure. Lets ``apply`` decide add-last vs modify vs exists in one virsh round-trip."""
        try:
            p = self._run(
                ["virsh", "-c", self.uri, "net-dumpxml", net],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception as e:
            logger.debug("dns door: net-dumpxml raised: %s", e)
            return None
        if p.returncode != 0:
            return None
        try:
            root = ET.fromstring(p.stdout)
        except ET.ParseError:
            return None
        out: dict[str, str] = {}
        for h in root.findall("./dns/host"):
            ip = h.get("ip") or ""
            for el in h.findall("hostname"):
                name = (el.text or "").strip()
                if name:
                    out[name] = ip
        return out

    def _ensure_host(self, hostname: str, current_ip: str | None, net: str, gateway: str) -> dict:
        if current_ip == gateway:
            return {"ok": True, "action": "exists"}
        op = "modify" if current_ip is not None else "add-last"
        ok, detail = self._net_update(op, self._host_xml(hostname, gateway), net)
        return {"ok": ok, "action": op, "detail": detail}

    def _delete_host(self, hostname: str, net: str, gateway: str) -> dict:
        ok, detail = self._net_update("delete", self._host_xml(hostname, gateway), net)
        return {"ok": ok, "action": "delete", "detail": detail}

    def _net_update(self, op: str, host_xml: str, net: str) -> tuple[bool, str]:
        """``virsh net-update <net> <op> dns-host <xml>`` with ``--live --config`` (reloads
        the running dnsmasq); falls back to ``--config`` only for an inactive network."""
        base = ["virsh", "-c", self.uri, "net-update", net, op, "dns-host", host_xml]
        try:
            p = self._run([*base, "--live", "--config"], capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                return True, ""
            p2 = self._run([*base, "--config"], capture_output=True, text=True, timeout=15)
            return p2.returncode == 0, ((p2.stderr or p.stderr) or "").strip()[-300:]
        except Exception as e:  # best-effort — surface the reason, never raise
            return False, str(e)
