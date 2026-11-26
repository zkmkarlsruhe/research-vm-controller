"""Transparent HTTP intercept for period net clients that IGNORE the guest proxy.

Many revived artworks reach the network through a **raw-socket** HTTP client —
Macromedia Director net Xtras (``getNetText`` via INetURL/NetFile/NetLingo),
Flash ``URLLoader``, Java applets, hand-rolled Winsock. They do their OWN DNS and
open a direct TCP connection to the resolved live IP:80 with an origin-form
request (``GET /path HTTP/1.0`` + ``Host:``). They do **not** consult the WinINET/
system proxy at all — so the per-guest proxy the controller applies
(``wbc_apply_guest_proxy``) is invisible to them and they hit the dead live web
(→ a Director ``netError`` like 4165/4146). Internet Explorer honours the proxy and
works; the artwork never does. This is a class trait, not a one-off quirk — it is
exactly the "apps with no proxy setting; Flash/Director players, hardcoded sockets"
fork that research/05-network-monitor-emulation.md calls out as needing a
TRANSPARENT redirect rather than a proxy setting.

The fix (validated by hand on a Director net-art revival, now first-class):

* iptables **nat PREROUTING DNAT** rules per PROJECT, keyed to the project bridge
  (``-i rvmc-p<idx>0``), that redirect every guest's outbound tcp :80 (whatever live IP it
  resolved) to this listener on the project gateway. They are on exactly while the project
  needs its gateway (``wbc.gateway_needed``) and need no guest agent or guest setting;
* this **stack-wide listener** reads the origin-form request, reconstructs the
  absolute-URI from the ``Host:`` header, and relays it to the requesting guest's
  project wbc **forward proxy** (``guest_proxy_addr(pid)``) — which keeps ALL of
  the wayback/cache/follow_redirects/MITM logic unchanged. Per-guest scoping is
  the same source-IP→project mapping the guest web store uses (fail-closed);
  **when ``router_primary`` is set** the relay instead targets the front-door
  ROUTER (``router_gateway``) so raw-socket :80 clients flow through the same
  L0-plugin → L1-proxy ladder as WinINET-proxy clients. The router keys on source
  IP, but this relay is host-originated (the gateway IP, not the guest), so it
  passes the pid it already knows as a trusted ``X-RVMC-Pid`` header — honoured by
  the router only from this local origin, never from a real guest (see
  ``inject_pid_hint`` + ``router_gateway._Handler._resolve_pid``);
* a stack-wide INPUT **ACCEPT** for the listener port. This is the non-obvious
  part: the host INPUT chain policy is DROP, and a DNAT to the gateway IP lands on
  a host-local socket → INPUT (a docker-published port would ride FORWARD to the
  container and escape it, but the transparent DNAT target does not). Without the
  ACCEPT the redirected SYN is dropped → no SYN-ACK → the client times out
  (``netError 4146``).

Load-bearing relay detail: forward the request, then stream **proxy→client ONLY**.
HTTP/1.0 clients half-close their write side right after the request; a naive
bidirectional relay would propagate that EOF and tear down the proxy socket
mid-response (the proxy logs ``socket.send() raised exception``) → truncated body →
error. See test_transparent.py.

Name resolution (the catch-all DNS door): a raw-socket client resolves the host itself and
never opens a socket when the lookup fails (Director ``netError 4146``). An isolated project
net has no upstream DNS. While capture is on for a project, udp :53 to its gateway (the
guests' DNS server) is REDIRECTed to a tiny responder on the same port number as the TCP
listener that answers EVERY A query (the project is the one whose subnet the query came from)
with a **synthetic pool IP** for that name (:class:`SyntheticPool`, 198.18.0.0/15, one stable
IP per name, stack-wide, persisted). Exceptions stay on the project gateway: the web store's
``vmctl.local``, the host's own name and the gateway IP literal. :80 to a pool IP is caught by
the off-subnet rule (``Host:`` names the site); :443 to a pool IP is DNATed to the TLS door.
Names the autopsy contract seeds (formerly a dns_door record -> gateway) need no special case:
they get a pool IP like any other name and land on the same two doors. Scoped per project like
the :80 DNAT, removed with it.

HTTPS (the TLS door, :28701): the pool IP is why the hostname survives without SNI (XP/2000
Schannel never sends it). The door reads ``SO_ORIGINAL_DST`` -> pool name, reads the whole
ClientHello and parses SNI (SNI wins on a mismatch), then opens ``CONNECT <name>:443`` to the
project's wbc (also when router_primary: the router answers CONNECT with 501), waits for the
``200``, replays the ClientHello and splices both directions. wbc MITMs the tunnel with a leaf
from the project CA. No name -> close + audit (fail closed).

The web store shares that gateway:80. Once capture (correctly) wins the :80 race, a request
whose ``Host:`` is the store's hostname (``vmctl.local``) is handed to the store unchanged
instead of to wbc, so the project's files stay reachable inside a captured guest.

Stdlib only; threaded (socketserver) to match rvmc.webstore.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import re
import shlex
import socket
import socketserver
import struct
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .webstore import _sudo_prefix

logger = logging.getLogger(__name__)

# One stable comment on every rule we add, so cleanup never depends on remembering
# addresses: the stack-wide INPUT rule carries the base tag, each project's capture rules
# carry "<base>:p:<pid>" (rvmc.webstore orders its :80 REDIRECT below the "<base>:" prefix).
_TAG = "rvmc-wbc-transparent"

_HEAD_MAX = 65536  # cap the header read; period requests are tiny
_CHUNK = 65536

# RFC 2544 benchmarking space: never a real host, so a pool IP is unambiguous on the wire
SYNTHETIC_NET = ipaddress.ip_network("198.18.0.0/15")
_SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h; not exported by the socket module
_NAME_RE = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")


def _clean_name(name: str) -> str | None:
    """A lowercased hostname without the trailing dot, or None when it is not a plain DNS name
    (it ends up in a CONNECT line, so no spaces/CR/LF ever pass)."""
    n = name.lower().rstrip(".")
    return n if len(n) <= 253 and _NAME_RE.fullmatch(n) else None


class SyntheticPool:
    """Stable hostname <-> synthetic IP map in :data:`SYNTHETIC_NET`, persisted as JSON.

    Stack-wide: which project a connection belongs to comes from the ingress bridge / source
    subnet, not the IP. Persisted (atomic replace) so a guest's cached lookup still maps after an
    rvmc restart. Addresses are handed out by a counter and never reused."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._by_name: dict[str, str] = {}
        with contextlib.suppress(OSError, ValueError, AttributeError):
            names = json.loads(self.path.read_text()).get("names", {})
            self._by_name = {
                str(k): str(v) for k, v in names.items() if ipaddress.ip_address(v) in SYNTHETIC_NET
            }
        self._by_ip = {v: k for k, v in self._by_name.items()}
        base = int(SYNTHETIC_NET.network_address)
        self._next = max((int(ipaddress.ip_address(v)) - base for v in self._by_ip), default=0) + 1

    def ip_for(self, name: str) -> str | None:
        """The pool IP for ``name`` (allocated + persisted on first use); None for a name that
        is not a plain hostname or when the pool is exhausted."""
        n = _clean_name(name)
        if n is None:
            return None
        with self._lock:
            ip = self._by_name.get(n)
            if ip is not None:
                return ip
            if self._next >= SYNTHETIC_NET.num_addresses - 1:  # keep the broadcast address
                logger.warning("synthetic DNS pool exhausted; %s unanswered", n)
                return None
            ip = str(SYNTHETIC_NET[self._next])
            self._next += 1
            self._by_name[n] = ip
            self._by_ip[ip] = n
            self._save()
            return ip

    def name_for(self, ip: str) -> str | None:
        with self._lock:
            return self._by_ip.get(ip)

    def _save(self) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps({"names": self._by_name}, indent=1, sort_keys=True))
            os.replace(tmp, self.path)
        except OSError as e:  # the map still works in memory; it only would not survive a restart
            logger.warning("synthetic DNS pool not persisted (%s): %s", self.path, e)


class TransparentIntercept:
    """Stack-wide transparent HTTP intercept + per-project iptables management.

    Dependency-injected (``resolve_project`` / ``upstream_for`` / ``nets``) so tests drive it
    against stubs; :meth:`for_controller` wires the real controller. One listener for the
    whole stack; the only per-project state is the tagged rule set (leak-free teardown)."""

    def __init__(
        self,
        config,
        *,
        resolve_project: Callable[..., str | None],
        upstream_for: Callable[[str], tuple[str, int]],
        nets=None,
        audit: Callable[..., None] | None = None,
        cert_profile_for: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self.cfg = config
        self.resolve_project = resolve_project
        self.upstream_for = upstream_for
        # (guest ip, pid) -> the guest's wbc cert profile, sent to wbc as X-WBC-Cert-Profile so
        # one project can mix XP (SHA-1 leaves) and Win10 (SHA-256) guests. None -> no header,
        # wbc uses the project default.
        self.cert_profile_for = cert_profile_for
        # the project-net manager (``for_pid`` / ``resolve_pid``): rule derivation + DNS scope
        self.nets = nets
        self.enabled = bool(getattr(config, "wbc_transparent_enable", True))
        self.bind_ip = str(getattr(config, "wbc_guest_gateway", "192.168.122.1"))
        # net-isolation: with per-project nets the listener binds 0.0.0.0 (serving every
        # project gateway), the project DNAT targets the guest's OWN project gateway,
        # and the handler resolves + relays by the destination gateway it was sent to.
        self.per_project = bool(getattr(config, "per_project_net", False))
        self.serve_ip = "0.0.0.0" if self.per_project else self.bind_ip
        self.port = int(getattr(config, "wbc_transparent_port", 28700))
        # dports the DNAT catches (str list for iptables multiport); :80 by default
        self.ports = [str(p) for p in getattr(config, "wbc_transparent_ports", ["80"])]
        self.connect_timeout = float(getattr(config, "wbc_transparent_connect_timeout", 20.0))
        self.tls_port = int(getattr(config, "wbc_transparent_tls_port", 28701))
        self.tls_idle_timeout = float(getattr(config, "wbc_transparent_tls_idle_timeout", 300.0))
        self.pool = SyntheticPool(
            Path(getattr(config, "state_dir", ".rvmc")) / "synthetic_dns.json"
        )
        self.audit = audit
        # Route to the front-door router (L0-plugin → L1-proxy ladder) instead of wbc when the
        # stack is router-primary. The router is a single stack-wide listener on the gateway, so
        # the relay passes the pid it knows via a trusted X-RVMC-Pid header (see _Handler.handle).
        self.router_primary = bool(getattr(config, "router_primary", False)) and bool(
            getattr(config, "router_gateway_enable", True)
        )
        self.router_port = int(getattr(config, "router_gateway_port", 28080))
        # Requests for the web store's hostname go to the store, not wbc (module docstring).
        # Per-project nets only: there the store resolves the project by destination gateway,
        # which the relay preserves; on the shared net it scopes by source IP, which a relay
        # from the gateway would lose.
        self.webstore_host = str(getattr(config, "webstore_hostname", "vmctl.local")).lower()
        self.webstore_port = int(getattr(config, "webstore_port", 18080))
        # names the DNS door keeps on the gateway instead of the pool (see _dns_ip)
        self.gateway_names = {self.webstore_host, socket.gethostname().lower()}
        self._server: _Server | None = None
        self._tls: _Server | None = None
        self._tls_thread: threading.Thread | None = None
        self._thread: threading.Thread | None = None
        self._dns: _DnsServer | None = None
        self._dns_thread: threading.Thread | None = None
        self._projects: set[str] = set()  # pids whose capture rules this process applied
        self._lock = threading.Lock()
        self.last_setup: dict = {}

    @classmethod
    def for_controller(cls, ctl) -> TransparentIntercept:
        """Wire against the live controller: the dual project resolver (destination gateway
        strong, source-IP fallback), upstream = the requesting project's guest-reachable wbc
        forward proxy on ITS OWN gateway."""
        return cls(
            ctl.config,
            resolve_project=ctl.resolve_pid,
            upstream_for=lambda pid: (ctl.wbc.guest_gateway_for(pid), ctl.wbc.host_port(pid)),
            nets=ctl.libvirt_nets,
            audit=lambda action, target, **kw: ctl._audit("transparent", action, target, **kw),
            cert_profile_for=lambda ip, pid: _guest_cert_profile(ctl, ip, pid),
        )

    # --- lifecycle ---------------------------------------------------------
    def serve(self) -> dict:
        """Bind + serve on a daemon thread and install the stack-wide INPUT ACCEPT.
        Safe to call twice."""
        if not self.enabled:
            self.last_setup = {"ok": False, "enabled": False}
            return self.last_setup
        if self._server is None:
            try:
                srv = _Server((self.serve_ip, self.port), _Handler)
            except OSError as e:
                self.last_setup = {"ok": False, "error": f"bind {self.bind_ip}:{self.port}: {e}"}
                logger.warning("transparent intercept not serving: %s", self.last_setup)
                return self.last_setup
            srv.intercept = self
            self.port = srv.server_address[1]  # resolve port 0 in tests
            self._server = srv
            self._thread = threading.Thread(
                target=srv.serve_forever, name="rvmc-transparent", daemon=True
            )
            self._thread.start()
        tls = "running"
        if self._tls is None:
            try:
                tsrv = _Server((self.serve_ip, self.tls_port), _TlsHandler)
                tsrv.intercept = self
                self.tls_port = tsrv.server_address[1]
                self._tls = tsrv
                self._tls_thread = threading.Thread(
                    target=tsrv.serve_forever, name="rvmc-transparent-tls", daemon=True
                )
                self._tls_thread.start()
            except OSError as e:  # :80 + DNS still work; :443 to the pool then gets RST
                tls = f"bind {self.bind_ip}:{self.tls_port}: {e}"
                logger.warning("transparent TLS door not serving: %s", tls)
        dns = "running"
        if self._dns is None:
            try:
                dsrv = _DnsServer((self.serve_ip, self.port), _DnsHandler)
                dsrv.intercept = self
                self._dns = dsrv
                self._dns_thread = threading.Thread(
                    target=dsrv.serve_forever, name="rvmc-transparent-dns", daemon=True
                )
                self._dns_thread.start()
            except OSError as e:  # the :80 door still works for names the guest can resolve
                dns = f"bind udp {self.bind_ip}:{self.port}: {e}"
                logger.warning("transparent catch-all DNS not serving: %s", dns)
        inp = self._ensure_input_accept()
        self.last_setup = {
            "ok": True,
            "enabled": True,
            "bind": f"{self.bind_ip}:{self.port}",
            "dns": dns,
            "tls": tls,
            "input_accept": inp,
        }
        logger.info(
            "transparent intercept on %s:%s (input_accept: %s)",
            self.bind_ip,
            self.port,
            inp.get("action") or inp.get("error"),
        )
        return self.last_setup

    def start(self) -> dict:
        return self.serve()

    def stop(self) -> None:
        for attr in ("_server", "_dns", "_tls"):
            srv = getattr(self, attr)
            setattr(self, attr, None)
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for attr in ("_thread", "_dns_thread", "_tls_thread"):
            th = getattr(self, attr)
            if th is not None:
                th.join(timeout=5)
                setattr(self, attr, None)
        # drop the INPUT ACCEPT (best-effort). The per-project capture rules stay: they belong
        # to the project, not this process, and the next start re-checks them idempotently.
        self._delete_by_comment("filter", "INPUT", _TAG)

    def status(self) -> dict:
        with self._lock:
            projects = sorted(self._projects)
        return {
            "enabled": self.enabled,
            "running": self._server is not None,
            "bind": f"{self.bind_ip}:{self.port}",
            "tls_port": self.tls_port,
            "ports": self.ports,
            "route": "router" if self.router_primary else "wbc",
            "projects": projects,
            "setup": self.last_setup,
        }

    # --- per-project redirect (on while the project needs its gateway) ------
    def _project_specs(self, pid: str, pn) -> list[list[str]]:
        """The nat PREROUTING rule specs (everything after the chain) for one project net.

        * tcp :80 to anything OFF the project subnet (whatever live IP a raw-socket client
          resolved) -> the listener on the project gateway;
        * tcp :80 to the gateway itself: ``vmctl.local`` (and the host's name) resolve to it;
          the listener hands ``vmctl.local`` on to the store;
        * udp :53 to the gateway (the guests' DNS server) -> the DNS door. No subnet
          exclusion: the gateway IS the guests' resolver;
        * tcp :443 to the synthetic pool -> the TLS door (every other name resolves there)."""
        tag = ["-m", "comment", "--comment", f"{_TAG}:p:{pid}"]
        dnat = ["-j", "DNAT", "--to-destination", f"{pn.gateway}:{self.port}"]
        tcp = ["-p", "tcp", "-m", "multiport", "--dports", ",".join(self.ports)]
        return [
            ["-i", pn.bridge, *tcp, "!", "-d", pn.subnet, *tag, *dnat],
            ["-i", pn.bridge, "-d", f"{pn.gateway}/32", *tcp, *tag, *dnat],
            [
                "-i",
                pn.bridge,
                "-d",
                f"{pn.gateway}/32",
                "-p",
                "udp",
                "-m",
                "udp",
                "--dport",
                "53",
                *tag,
                "-j",
                "REDIRECT",
                "--to-ports",
                str(self.port),
            ],
            [
                "-i",
                pn.bridge,
                "-d",
                str(SYNTHETIC_NET),
                "-p",
                "tcp",
                "-m",
                "tcp",
                "--dport",
                "443",
                *tag,
                "-j",
                "DNAT",
                "--to-destination",
                f"{pn.gateway}:{self.tls_port}",
            ],
        ]

    def apply_project(self, pid: str) -> dict:
        """Capture every guest of ``pid``'s isolated net: tcp :80 + DNS. Idempotent (``-C``);
        a partial or stale set (moved bridge, changed port) is dropped and rebuilt. Needs the
        project's per-project net; the shared virbr0 has no project scope and stays uncaptured."""
        if not self.enabled:
            return {"ok": False, "enabled": False}
        pn = self.nets.for_pid(pid) if self.per_project and self.nets is not None else None
        if pn is None:
            return {"ok": False, "skipped": "no per-project net"}
        specs = self._project_specs(pid, pn)
        base = [*_sudo_prefix(self.cfg), "iptables", "-t", "nat"]
        try:
            with self._lock:
                have = [
                    subprocess.run(
                        [*base, "-C", "PREROUTING", *spec],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    ).returncode
                    == 0
                    for spec in specs
                ]
                if all(have):
                    self._projects.add(pid)
                    return {"ok": True, "action": "exists"}
                self._delete_by_comment("nat", "PREROUTING", f"{_TAG}:p:{pid}")
                # INSERT AT THE TOP: docker's `--dst-type LOCAL -j DOCKER` sits at position 1 and
                # the target is a LOCAL gateway IP, so an appended rule would never fire.
                for spec in reversed(specs):
                    run = subprocess.run(
                        [*base, "-I", "PREROUTING", "1", *spec],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if run.returncode != 0:
                        return {
                            "ok": False,
                            "action": "failed",
                            "detail": (run.stderr or "").strip()[-300:],
                        }
                self._projects.add(pid)
                return {"ok": True, "action": "inserted"}
        except Exception as e:  # best-effort; surface the reason
            return {"ok": False, "error": str(e)}

    def clear_project(self, pid: str) -> dict:
        """Drop every capture rule of ``pid`` (tag-keyed, so it works after a restart or a
        net teardown)."""
        with self._lock:
            self._projects.discard(pid)
            return self._delete_by_comment("nat", "PREROUTING", f"{_TAG}:p:{pid}")

    def drop_instance_rules(self) -> dict:
        """Remove the per-instance DNATs (``<tag>:<iid>``) an older rvmc left behind; they
        would keep shadowing the project rules. Project rules (``<tag>:p:``) stay."""
        return self._delete_by_comment(
            "nat",
            "PREROUTING",
            f"{_TAG}:",
            match=lambda c: c.startswith(f"{_TAG}:") and not c.startswith(f"{_TAG}:p:"),
        )

    def _ensure_input_accept(self) -> dict:
        """One stack-wide INPUT ACCEPT for the listener port. The DNAT target is a gateway
        IP → a host-local socket → the INPUT chain (policy DROP on this box); without this
        the redirected SYN is silently dropped. With per-project nets the accepted surface
        is scoped by INTERFACE instead of one gateway. With per-project nets the intercepted
        traffic can arrive on EITHER a per-project bridge (``rvmc-p+``) OR the shared libvirt
        NAT bridge (``virbr0``, where the mac9 / shared-net guests sit) — so accept on both,
        mirroring router_gateway, or the :80 DNAT from a virbr0 guest lands on INPUT-DROP.
        The same port is accepted for udp too: the catch-all DNS listens there; the TLS door's
        port for tcp."""
        if self.per_project:
            matchsets = [["-i", "rvmc-p+"], ["-i", "virbr0"]]
        else:
            matchsets = [["-d", self.bind_ip]]
        prefix = _sudo_prefix(self.cfg)
        results: list[str] = []
        doors = [("tcp", self.port), ("udp", self.port), ("tcp", self.tls_port)]
        for (proto, port), match in ((d, m) for d in doors for m in matchsets):
            rule = [
                "INPUT",
                "-p",
                proto,
                *match,
                "--dport",
                str(port),
                "-m",
                "comment",
                "--comment",
                _TAG,
                "-j",
                "ACCEPT",
            ]
            try:
                chk = subprocess.run(
                    [*prefix, "iptables", "-C", *rule], capture_output=True, text=True, timeout=10
                )
                if chk.returncode == 0:
                    results.append("exists")
                    continue
                add = subprocess.run(
                    [*prefix, "iptables", "-I", *rule], capture_output=True, text=True, timeout=10
                )
                results.append(
                    "added"
                    if add.returncode == 0
                    else f"failed:{(add.stderr or '').strip()[-120:]}"
                )
            except Exception as e:  # best-effort
                results.append(f"error:{e}")
        ok = all(r in ("exists", "added") for r in results)
        return {"ok": ok, "action": ",".join(results)}

    def _delete_by_comment(
        self,
        table: str,
        chain: str,
        comment: str,
        *,
        match: Callable[[str], bool] | None = None,
    ) -> dict:
        """Delete every rule in <table>/<chain> whose --comment equals ``comment`` (or
        satisfies ``match``), by rebuilding each as a -D from `iptables -S`. Loops until none
        remain (a rule can appear more than once after retries). Never raises."""
        match = match or (lambda c: c == comment)
        prefix = _sudo_prefix(self.cfg)
        removed = 0
        try:
            for _ in range(50):  # bounded; there is never a real 50-deep dup
                p = subprocess.run(
                    [*prefix, "iptables", "-t", table, "-S", chain],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if p.returncode != 0:
                    return {"ok": False, "error": (p.stderr or "").strip()[-300:]}
                target = None
                for line in p.stdout.splitlines():
                    if line.startswith("-A ") and match(_comment_of(line)):
                        target = line
                        break
                if target is None:
                    break
                spec = shlex.split(target)[1:]  # drop "-A"; unquote a quoted --comment
                d = subprocess.run(
                    [*prefix, "iptables", "-t", table, "-D", *spec],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if d.returncode != 0:
                    return {
                        "ok": False,
                        "removed": removed,
                        "error": (d.stderr or "").strip()[-300:],
                    }
                removed += 1
            return {"ok": True, "removed": removed}
        except Exception as e:  # best-effort
            return {"ok": False, "removed": removed, "error": str(e)}

    # --- name doors ----------------------------------------------------------
    def dns_ip(self, name: str, gw: str) -> str | None:
        """The A record the DNS door gives ``name`` for a guest whose gateway is ``gw``."""
        n = name.lower().rstrip(".")
        if n in self.gateway_names or n == gw:
            return gw
        # a name the pool refuses (odd characters, pool exhausted) keeps the old gateway answer:
        # :80 still works by Host:, only :443 has no name for it
        return self.pool.ip_for(n) or gw

    def refuse(self, peer: str, reason: str, **extra) -> None:
        """A TLS-door connection closed without relaying (fail closed): log + audit."""
        logger.warning("transparent tls: %s refused: %s %s", peer, reason, extra)
        if self.audit is not None:
            with contextlib.suppress(Exception):
                self.audit("transparent_tls_refused", peer, reason=reason, **extra)


# --- the relay server + handler ------------------------------------------------
def _guest_cert_profile(ctl, ip: str, pid: str) -> str | None:
    """The wbc cert profile of the guest at ``ip`` (source IP -> domain -> instance), from the
    controller's per-OS map (catalog os label, no live SP probe: a TLS handshake cannot wait for
    guest-agent round trips, and the probe only ever bumps SHA-1 to SHA-256 for XP SP3, where
    SHA-1 also validates). None when the IP is no instance of ``pid`` (fail to the default)."""
    domain = ctl.resolve_domain_by_ip(ip)
    inst = next((i for i in ctl.registry.list_instances() if i.domain_name == domain), None)
    if domain is None or inst is None or inst.project_id != pid:
        return None
    return ctl._wbc_cert_profile(inst.id, probe=False)["profile"]


def _comment_of(line: str) -> str:
    """The ``--comment`` value of one ``iptables -S`` line ("" if none); quoted or bare."""
    _, sep, rest = line.partition("--comment ")
    if not sep:
        return ""
    if rest.startswith('"'):
        return rest[1:].split('"', 1)[0]
    return rest.split(" ", 1)[0]


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    intercept: TransparentIntercept  # set after construction


class _DnsServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True
    intercept: TransparentIntercept  # set after construction


def dns_answer(query: bytes, ip: str | Callable[[str], str | None]) -> bytes | None:
    """The reply to a standard one-question DNS query: every A (or ANY) name → ``ip`` (or
    ``ip(name)`` when callable), any other type → an empty NOERROR (so a resolver falls back to
    A, not to NXDOMAIN). None for anything that is not a parseable standard query, or when the
    callable has no address for the name (no reply sent)."""
    if len(query) < 12:
        return None
    qid, flags, qdcount = struct.unpack(">HHH", query[:6])
    if flags & 0x8000 or (flags >> 11) & 0xF or qdcount != 1:
        return None  # a response, a non-QUERY opcode, or not exactly one question
    i = 12
    while i < len(query) and query[i]:
        if query[i] & 0xC0:
            return None  # no compression pointers in a question
        i += 1 + query[i]
    end = i + 5  # the root label + qtype + qclass
    if end > len(query):
        return None
    qtype, qclass = struct.unpack(">HH", query[i + 1 : end])
    answer = qtype in (1, 255) and qclass == 1
    if answer and callable(ip):
        labels, j = [], 12
        while query[j]:
            labels.append(query[j + 1 : j + 1 + query[j]].decode("latin-1"))
            j += 1 + query[j]
        resolved = ip(".".join(labels))
        if resolved is None:
            return None
        ip = resolved
    # QR + AA + RA, RD echoed, rcode 0
    head = struct.pack(">HHHHHH", qid, 0x8480 | (flags & 0x0100), 1, int(answer), 0, 0)
    out = head + query[12:end]
    if answer:
        assert isinstance(ip, str)
        out += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return out


class _DnsHandler(socketserver.BaseRequestHandler):
    """Answer a captured guest's lookup with a pool IP (or its project gateway for the
    exceptions in :meth:`TransparentIntercept.dns_ip`). The project is the one whose subnet the
    query came from; a source on no project net gets silence (fail closed)."""

    def handle(self) -> None:
        data, sock = self.request
        ic = self.server.intercept  # type: ignore[attr-defined]
        gw = None
        with contextlib.suppress(Exception):
            pid = ic.nets.resolve_pid(self.client_address[0])
            pn = ic.nets.for_pid(pid) if pid else None
            gw = pn.gateway if pn is not None else None
        reply = dns_answer(data, lambda name: ic.dns_ip(name, gw)) if gw else None
        if reply is not None:
            with contextlib.suppress(OSError):
                sock.sendto(reply, self.client_address)


def rewrite_request(head: bytes) -> tuple[bytes, str] | None:
    """Turn an origin-form request head into (absolute-URI request head, host).

    ``GET /p HTTP/1.0\\r\\nHost: h\\r\\n...`` → ``GET http://h/p HTTP/1.0\\r\\nHost: h...``.
    Returns None if there is no request line or no Host header (can't reconstruct)."""
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        return None
    try:
        method, path, ver = lines[0].split(b" ", 2)
    except ValueError:
        return None
    host = None
    for ln in lines[1:]:
        if ln.lower().startswith(b"host:"):
            host = ln.split(b":", 1)[1].strip()
            break
    if not host:
        return None
    # wbc trusts X-WBC-Cert-Profile from the gateway, which this relay dials out from: a guest
    # must not pick its own profile through it.
    lines = [ln for ln in lines if not ln.lower().startswith(b"x-wbc-cert-profile:")]
    low = path.lower()
    if low.startswith(b"http://") or low.startswith(b"https://"):
        absurl = path
    else:
        absurl = b"http://" + host + path
    new = method + b" " + absurl + b" " + ver + b"\r\n" + b"\r\n".join(lines[1:])
    return new, host.decode("latin-1", "replace")


def inject_pid_hint(head: bytes, pid: str) -> bytes:
    """Add a trusted ``X-RVMC-Pid`` header to a (already absolute-form) request head.

    Drops any ``X-RVMC-Pid`` the guest smuggled in first, then appends our own — the
    router trusts this header only from the local relay origin (never from a guest), but
    stripping the guest's copy is defense in depth. ``head`` is the request line plus the
    header lines with NO trailing blank line (``_relay`` adds the CRLFCRLF)."""
    lines = [ln for ln in head.split(b"\r\n") if not ln.lower().startswith(b"x-rvmc-pid:")]
    lines.append(b"X-RVMC-Pid: " + pid.encode("latin-1", "replace"))
    return b"\r\n".join(lines)


def _content_length(head: bytes) -> int:
    """The request's declared body length (0 if absent/invalid). Used so ``_relay`` can
    forward a POST body that arrived AFTER the header packet — otherwise the upstream
    blocks on Content-Length until it times out."""
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.partition(b":")
        if sep and name.strip().lower() == b"content-length":
            try:
                return max(0, int(value.strip()))
            except ValueError:
                return 0
    return 0


class _Handler(socketserver.StreamRequestHandler):
    """Read one origin-form request, resolve the guest's project, relay to that
    project's wbc forward proxy, stream the response back. One request per
    connection (period clients send ``Connection: close``)."""

    def handle(self) -> None:
        srv: _Server = self.server  # type: ignore[assignment]
        ic = srv.intercept
        peer = self.client_address[0]
        # The gateway the DNAT sent us to = the guest's project gateway when isolated (the
        # accepted socket's local addr), else the single shared bind IP. It is both the
        # per-project selector AND the address we relay back out on.
        gw = ic.bind_ip
        with contextlib.suppress(OSError):
            gw = self.connection.getsockname()[0]
        try:
            head, leftover = self._read_head()
            if head is None:
                return
            rw = rewrite_request(head)
            if rw is None:
                return  # not something we can reconstruct — drop
            new_head, host = rw
            pid = ic.resolve_project(peer, gw)
            if pid is None:
                logger.debug("transparent: unmapped guest %s (host %s) — dropped", peer, host)
                return  # fail closed: never relay an unscoped guest
            if ic.per_project and host.rsplit(":", 1)[0].lower() == ic.webstore_host:
                # the project's own file server: origin-form head untouched, sent from the
                # gateway so the store resolves the same project by destination gateway
                self._relay(
                    head, leftover, (gw, ic.webstore_port), ic.connect_timeout, source_ip=gw
                )
            elif ic.router_primary:
                # Front door: relay to the router (L0/L1 ladder) on THIS project's gateway,
                # asserting the pid we know via a trusted header. Bind the outbound source to
                # the gateway so the router resolves the same project by destination gateway.
                new_head = inject_pid_hint(new_head, pid)
                upstream = (gw, ic.router_port)
                self._relay(new_head, leftover, upstream, ic.connect_timeout, source_ip=gw)
            else:
                upstream = ic.upstream_for(pid)
                self._relay(new_head, leftover, upstream, ic.connect_timeout)
        except OSError:
            return  # peer reset / closed mid-exchange — normal for these clients

    def _read_head(self) -> tuple[bytes | None, bytes]:
        return _read_head(self.connection)

    def _relay(
        self,
        new_head: bytes,
        leftover: bytes,
        upstream: tuple[str, int],
        timeout: float,
        *,
        source_ip: str | None = None,
    ) -> None:
        try:
            up = socket.create_connection(
                upstream,
                timeout=timeout,
                source_address=(source_ip, 0) if source_ip else None,
            )
        except OSError as e:
            logger.debug("transparent: upstream %s unreachable: %s", upstream, e)
            return
        try:
            up.sendall(new_head + b"\r\n\r\n" + leftover)
            # Forward the rest of the request body. `_read_head` stops at the blank line, so
            # `leftover` holds only the body bytes that arrived in the SAME packet as the head;
            # a POST body split across packets would otherwise be truncated and the upstream
            # would block on Content-Length until its 20s timeout. Read the declared remainder
            # from the client and forward it before switching to response-only streaming.
            remaining = _content_length(new_head) - len(leftover)
            while remaining > 0:
                chunk = self.connection.recv(min(_CHUNK, remaining))
                if not chunk:
                    break  # client closed early — send what we have, let upstream decide
                up.sendall(chunk)
                remaining -= len(chunk)
            # Stream proxy->client ONLY. Beyond the body forwarded above there is no further
            # client input to relay, and NOT relaying the client's half-close is exactly what
            # keeps the proxy from tearing the response down early (see module docstring).
            while True:
                data = up.recv(_CHUNK)
                if not data:
                    break
                self.connection.sendall(data)
        finally:
            up.close()


def _read_head(sock: socket.socket) -> tuple[bytes | None, bytes]:
    """(head without the blank line, bytes after it); head None on EOF/oversize before any."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(_CHUNK)
        if not chunk:
            return (None, b"") if not buf else (buf, b"")
        buf += chunk
        if len(buf) > _HEAD_MAX:
            return None, b""
    head, _, leftover = buf.partition(b"\r\n\r\n")
    return head, leftover


# --- the TLS door (:443 to the synthetic pool) ------------------------------------
def original_dst(sock: socket.socket) -> tuple[str, int] | None:
    """The (ip, port) the guest dialled before the DNAT (``SO_ORIGINAL_DST``); None if unknown."""
    try:
        raw = sock.getsockopt(socket.SOL_IP, _SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    return socket.inet_ntoa(raw[4:8]), struct.unpack(">H", raw[2:4])[0]


def client_hello(buf: bytes) -> bytes | None:
    """The reassembled ClientHello handshake message once ``buf`` holds all of it (a hello may
    span several records and TCP segments), None while bytes are missing. An SSLv2-compatible
    hello (XP Schannel with SSL 2.0 enabled) is complete at its record length and returns b""
    (it has no extensions, so no SNI). ValueError when ``buf`` is no ClientHello."""
    if len(buf) < 3:
        return None
    if buf[0] & 0x80:
        if buf[2] != 1:
            raise ValueError("SSLv2 record is not a ClientHello")
        return b"" if len(buf) >= 2 + (((buf[0] & 0x7F) << 8) | buf[1]) else None
    hs, off = b"", 0
    while len(buf) >= off + 5:
        if buf[off] != 0x16:
            raise ValueError("not a TLS handshake record")
        end = off + 5 + int.from_bytes(buf[off + 3 : off + 5], "big")
        if len(buf) < end:
            return None
        hs += buf[off + 5 : end]
        off = end
        if len(hs) >= 4:
            if hs[0] != 1:
                raise ValueError("handshake is not a ClientHello")
            need = 4 + int.from_bytes(hs[1:4], "big")
            if len(hs) >= need:
                return hs[:need]
    return None


def read_client_hello(sock: socket.socket) -> tuple[bytes, bytes]:
    """(every byte read, the ClientHello message). Raises ValueError/OSError on junk/EOF."""
    buf = b""
    while (hs := client_hello(buf)) is None:
        if len(buf) > _HEAD_MAX:
            raise ValueError("ClientHello too large")
        chunk = sock.recv(_CHUNK)
        if not chunk:
            raise ValueError("EOF inside the ClientHello")
        buf += chunk
    return buf, hs


def sni_of(hs: bytes) -> str | None:
    """The server_name (host_name) of a ClientHello message, or None."""
    try:
        i = 4 + 2 + 32  # header, client_version, random
        i += 1 + hs[i]  # session_id
        i += 2 + int.from_bytes(hs[i : i + 2], "big")  # cipher_suites
        i += 1 + hs[i]  # compression_methods
        end = i + 2 + int.from_bytes(hs[i : i + 2], "big")
        i += 2
        while i + 4 <= end:
            etype, elen = struct.unpack(">HH", hs[i : i + 4])
            i += 4
            if etype == 0:
                j = i + 2  # server_name_list length
                while j + 3 <= i + elen:
                    ntype, nlen = hs[j], int.from_bytes(hs[j + 1 : j + 3], "big")
                    if ntype == 0:
                        return _clean_name(hs[j + 3 : j + 3 + nlen].decode("ascii"))
                    j += 3 + nlen
            i += elen
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None


def _splice(a: socket.socket, b: socket.socket, idle: float) -> None:
    """Copy both directions until both ends closed. EOF on one side half-closes the other
    (``SHUT_WR``) so a TLS close_notify / FIN still travels; an error, or ``idle`` seconds with
    no byte in EITHER direction, tears both down."""
    last = [time.monotonic()]
    for s in (a, b):
        s.settimeout(min(idle, 30.0))

    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                try:
                    data = src.recv(_CHUNK)
                except TimeoutError:
                    if time.monotonic() - last[0] < idle:
                        continue  # the other direction is busy (a long download)
                    raise
                if not data:
                    with contextlib.suppress(OSError):
                        dst.shutdown(socket.SHUT_WR)
                    return
                last[0] = time.monotonic()
                dst.sendall(data)
        except OSError:
            for s in (src, dst):
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)

    t = threading.Thread(target=pump, args=(a, b), name="rvmc-tls-splice", daemon=True)
    t.start()
    pump(b, a)
    t.join()


class _TlsHandler(socketserver.BaseRequestHandler):
    """One DNATed :443 connection: name from the pool IP / SNI, CONNECT through the project's
    wbc, replay the ClientHello, splice. Fail closed on no name or no project."""

    def handle(self) -> None:
        ic: TransparentIntercept = self.server.intercept  # type: ignore[attr-defined]
        conn: socket.socket = self.request
        peer = self.client_address[0]
        gw = ic.bind_ip
        with contextlib.suppress(OSError):
            gw = conn.getsockname()[0]
        conn.settimeout(ic.connect_timeout)
        dst = original_dst(conn)
        pooled = ic.pool.name_for(dst[0]) if dst else None
        try:
            raw, hs = read_client_hello(conn)
        except (OSError, ValueError) as e:
            ic.refuse(peer, "no ClientHello", dst=dst and dst[0], name=pooled, error=str(e))
            return
        sni = sni_of(hs)
        if sni and pooled and sni != pooled:
            logger.info("transparent tls: %s SNI %s != pool name %s; using SNI", peer, sni, pooled)
        name = sni or pooled
        if name is None:
            ic.refuse(peer, "no hostname (no SNI, not a pool IP)", dst=dst and dst[0])
            return
        pid = ic.resolve_project(peer, gw)
        if pid is None:
            ic.refuse(peer, "no project", name=name)
            return
        port = dst[1] if dst else 443
        # always wbc: the router has no CONNECT (501), and wbc owns the MITM + project CA
        upstream = ic.upstream_for(pid)
        profile = None
        if ic.cert_profile_for is not None:
            try:
                profile = ic.cert_profile_for(peer, pid)
            except Exception as e:  # unknown OS / registry race: wbc's project default still works
                logger.info("transparent tls: %s cert profile lookup failed: %s", peer, e)
        hint = f"X-WBC-Cert-Profile: {profile}\r\n" if profile else ""
        try:
            up = socket.create_connection(upstream, timeout=ic.connect_timeout)
        except OSError as e:
            ic.refuse(peer, "wbc unreachable", name=name, project=pid, error=str(e))
            return
        try:
            target = f"{name}:{port}"
            up.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{hint}\r\n".encode())
            head, rest = _read_head(up)
            status = (head or b"").split(b"\r\n", 1)[0]
            if status.split(b" ")[1:2] != [b"200"]:
                ic.refuse(peer, "wbc refused CONNECT", name=name, project=pid, status=str(status))
                return
            if rest:
                conn.sendall(rest)
            up.sendall(raw)  # the ClientHello goes only after the 200 (wbc is TLS from here)
            _splice(conn, up, ic.tls_idle_timeout)
        except OSError:
            return  # peer reset mid-tunnel: normal for browsers
        finally:
            up.close()
