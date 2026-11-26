"""Guest web store — the project's files at ``http://vmctl.local/`` in EVERY guest.

The always-on complement to the datalink CD hack (rvmc.datalink, research/04): a
tiny plain-HTML file server on the libvirt gateway (virbr0, 192.168.122.1) that a
researcher opens from INSIDE the guest with the guest's own ancient browser —
IE5/6, Netscape 4, Classic Mac OS 9 — and browses/downloads the project's artwork
drive (research/68). No CD insert/eject, no TLS, no JavaScript, HTTP/1.0-friendly.
Design + decisions: research/69-guest-web-store.md.

The three moving parts (all idempotent, applied at API startup, best-effort):

* **serve** — a stdlib ThreadingHTTPServer bound to the virbr0 gateway on a HIGH
  port (unprivileged). ``protocol_version = "HTTP/1.0"`` so every legacy browser
  gets a plain close-delimited response.
* **port 80** — legacy browsers + a bare hostname mean port 80, and a user
  service can't bind it. We apply an iptables nat REDIRECT (guest->gateway:80 ->
  our high port) through the controller's ``sudo -n`` escalation
  (config.sudo_cmd). Tradeoff vs CAP_NET_BIND_SERVICE is
  documented in research/69 §3.
* **DNS** — ``vmctl.local`` resolves inside guests because libvirt's dnsmasq is
  their DHCP-provided DNS: we add a ``<dns><host>`` record to the libvirt network
  (``virsh net-update ... dns-host``), idempotently. Manual fallback in
  research/69 §2.

Per-project scoping mirrors rvmc.wbc's guest-reachability pattern (one gateway
IP, per-project mapping): every guest hits the SAME address, so the requesting
guest IP is mapped lease->instance->project (vmctl_core LibvirtBackend.guest_ip)
and a guest only ever sees ITS project's drive. Unknown IPs fail CLOSED (403) —
guests are untrusted.

Served read-only from the drive: ``datalink/`` (work/datalink/files — what the
CD carries), ``artwork/`` (the immutable original) and ``helpers/``. Bonus lane
back: a no-JS multipart form upload drops files into work/datalink/files marked
``source=guest`` (same sanitize as rvmc.uploads).
"""

from __future__ import annotations

import contextlib
import logging
import mimetypes
import mmap
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_WEBSTORE_TAG = "rvmc-webstore"  # iptables --comment for the store's INPUT ACCEPT

# the three drive sections a guest may browse (name -> blurb on the index page)
SECTIONS = (
    ("datalink", "files shared with this VM (the datalink CD content; uploads land here)"),
    ("artwork", "the original artwork bundle - read-only, immutable"),
    ("helpers", "legacy runtimes / tools resolved for this artwork"),
)
_SECTION_NAMES = tuple(s for s, _ in SECTIONS)


def _section_root(drive, section: str) -> Path:
    """The on-disk root a browsable section maps to (research/68 layout)."""
    if section == "datalink":
        return Path(drive.datalink_dir) / "files"
    if section == "artwork":
        return Path(drive.artwork_dir)
    if section == "helpers":
        return Path(drive.helpers_dir)
    raise FileNotFoundError(f"unknown section {section!r}")


def _sudo_prefix(config) -> list[str]:
    """The controller's privilege-escalation prefix for root-only host calls
    (iptables, root-owned log tails): config.sudo_cmd, independent of docker_cmd."""
    return shlex.split(getattr(config, "sudo_cmd", "sudo -n"))


# rvmc.transparent tags each project capture rule "<_TAG>:p:<pid>" (literal here: transparent
# imports this module, so importing it back would be circular).
_CAPTURE_TAG = "rvmc-wbc-transparent:"


def _after_last_capture_rule(prefix: list[str]) -> int:
    """1-based nat PREROUTING position just below the last transparent-capture DNAT (1 when
    there is none, or when the chain can't be listed)."""
    try:
        p = subprocess.run(
            [*prefix, "iptables", "-t", "nat", "-S", "PREROUTING"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return 1
    rules = [ln for ln in (p.stdout or "").splitlines() if ln.startswith("-A ")]
    last = max((i for i, ln in enumerate(rules, 1) if _CAPTURE_TAG in ln), default=0)
    return last + 1


# --- multipart/form-data (no cgi module; minimal, RFC1867 as IE5/NS4 send it) --
def multipart_file(content_type: str, body, field: str = "file") -> str:
    """Isolate the ``field`` part of a multipart/form-data body held in a real (seekable,
    mmap-able) binary file, IN PLACE: ``body`` is truncated at the part's last data byte and
    left positioned at its first, so the caller streams the file on without ever holding it
    in RAM. Returns the client filename.

    Deliberately tiny: legacy browsers emit the plain RFC1867 shape (one
    boundary, CRLF separators, quoted filename). Raises ValueError on anything
    that doesn't look like that."""
    m = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not m:
        raise ValueError("no multipart boundary")
    delim = b"--" + m.group(1).encode("latin-1")
    body.flush()
    with mmap.mmap(body.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        pos = 0
        while (pos := mm.find(delim, pos)) != -1:
            pos += len(delim)
            if mm[pos : pos + 2] == b"--":  # closing delimiter
                break
            head_end = mm.find(b"\r\n\r\n", pos)
            if head_end == -1:
                break
            start = head_end + 4
            end = mm.find(b"\r\n" + delim, start)
            if end == -1:
                raise ValueError("unterminated multipart part")
            headers = mm[pos:head_end].decode("latin-1", "replace")
            cd = next(
                (
                    ln
                    for ln in headers.split("\r\n")
                    if ln.lower().startswith("content-disposition:")
                ),
                "",
            )
            name_m = re.search(r'name="([^"]*)"', cd)
            if name_m and name_m.group(1) == field:
                file_m = re.search(r'filename="([^"]*)"', cd)
                break
            pos = end
        else:
            raise ValueError("no multipart parts")
    if not (name_m and name_m.group(1) == field):
        raise ValueError(f"no {field!r} part")
    body.truncate(end)
    body.seek(start)
    return file_m.group(1) if file_m else ""


def _client_filename(raw: str) -> str:
    """Old browsers send full client paths ('C:\\...\\a.exe', 'Mac HD:Desktop:a.sit')
    — keep only the last path segment; the store sanitizes the rest."""
    return re.split(r"[\\/:]", raw or "")[-1]


# --- IP -> project resolution (fail closed) ------------------------------------
class IpProjectResolver:
    """Map a requesting guest IP to its project via the instances' DHCP leases.

    All guests share the one gateway address, so the ONLY scoping signal is the
    source IP. We build ip->pid from the registry's instances + the backend's
    guest_ip() (dnsmasq lease / ARP, vmctl_core) and cache it briefly — a lease
    lookup is a virsh round-trip per instance, too slow per request. Unknown IPs
    resolve to None and the server fails closed (403).

    KNOWN DESIGN LIMIT (not fixable here): source-IP is a *weak* identity on a
    shared virbr0 L2 — a guest that spoofs / DHCP-collides with another guest's IP
    (last-wins in ``_refresh``) can read+write the wrong project's drive. The real
    fix is per-guest host-only isolation via the mgmt NIC (per-project bridge/vlan
    or a per-guest token instead of source-IP trust), NOT a longer/shorter cache.
    See codex-cx2 #4 / research/69.

    ``ttl`` is deliberately == ``min_refresh``: a cache hit is only trusted inside
    the rate-limit window, so after a DHCP/IP reassignment (VM restart, lease churn)
    a stale ip->pid entry is re-derived from fresh leases within ``min_refresh`` (a
    new guest can't be served the previous project's drive for the old 15s TTL). The
    ``min_refresh`` floor still caps the virsh cost so an unknown-IP scan can't storm."""

    def __init__(
        self,
        list_instances: Callable[[], list],
        guest_ip: Callable,
        *,
        ttl: float = 2.0,
        min_refresh: float = 2.0,
    ) -> None:
        self._list_instances = list_instances
        self._guest_ip = guest_ip
        self.ttl = float(ttl)
        self.min_refresh = float(min_refresh)
        self._cache: dict[str, Any] = {}  # ip -> instance
        self._built_at = 0.0
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        table: dict[str, Any] = {}
        try:
            instances = list(self._list_instances())
        except Exception as e:
            logger.warning("webstore resolver: list_instances failed: %s", e)
            instances = []
        for inst in instances:
            try:
                ip = self._guest_ip(inst)
            except Exception:
                ip = None
            if ip:
                table[str(ip)] = inst
        self._cache = table
        self._built_at = time.monotonic()

    def resolve(self, ip: str) -> str | None:
        inst = self._lookup(ip)
        return inst.project_id if inst else None

    def domain_for(self, ip: str) -> str | None:
        """The libvirt domain behind a guest IP (the transparent intercept's identity)."""
        inst = self._lookup(ip)
        return inst.domain_name if inst else None

    def _lookup(self, ip: str):
        with self._lock:
            now = time.monotonic()
            # Only trust a cached hit inside the (short) freshness window; past it,
            # re-derive ip->pid from fresh leases before answering so a reassigned IP
            # is never served the previous project's drive.
            if ip in self._cache and now - self._built_at < self.ttl:
                return self._cache[ip]
            # miss or stale: rebuild, but rate-limited so an unknown-IP scan
            # can't turn into a virsh storm
            if now - self._built_at >= self.min_refresh:
                self._refresh()
            return self._cache.get(ip)


# --- HTML (3.2-era: tables, no CSS/JS, latin-1) ---------------------------------
def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _human(n: float) -> str:
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024:
            return f"{n:.1f} {unit}"
    return f"{n:.1f} PB"


def _page(title: str, body: str) -> bytes:
    doc = (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n'
        f"<html><head><title>{_esc(title)}</title></head>\n"
        f'<body bgcolor="#ffffff">\n{body}\n'
        "<hr><p><small>vmctl guest web store</small></p>\n</body></html>\n"
    )
    return doc.encode("iso-8859-1", "xmlcharrefreplace")


class GuestWebStore:
    """The per-guest file store server + its host-side setup (DNS, port 80).

    Dependency-injected (drive_for / resolve_project / store_upload callables)
    so tests run it against a stub controller; :meth:`for_controller` wires the
    real thing."""

    def __init__(
        self,
        config,
        *,
        drive_for: Callable,
        resolve_project: Callable[..., str | None],
        store_upload: Callable[[str, str, bytes], dict] | None = None,
        project_nets: Callable[[], list[tuple[str, str]]] | None = None,
    ) -> None:
        self.cfg = config
        self.drive_for = drive_for
        self.resolve_project = resolve_project
        self.store_upload = store_upload or self._default_store_upload
        self.enabled = bool(getattr(config, "webstore_enable", True))
        self.hostname = str(getattr(config, "webstore_hostname", "vmctl.local"))
        self.bind_ip = str(getattr(config, "webstore_bind_ip", "192.168.122.1"))
        self.port = int(getattr(config, "webstore_port", 18080))
        self.upload_enabled = bool(getattr(config, "webstore_upload_enable", True))
        self.max_upload = int(getattr(config, "webstore_upload_max_mb", 512)) * 1024 * 1024
        # net-isolation: with per-project nets the store listens on 0.0.0.0 (serving every
        # project gateway), resolves a request's project from its DESTINATION gateway, and
        # publishes vmctl.local + the :80 REDIRECT per project bridge (not the one virbr0).
        self.per_project = bool(getattr(config, "per_project_net", False))
        self.serve_ip = "0.0.0.0" if self.per_project else self.bind_ip
        # () -> [(net_name, gateway)] for the active project nets (per-project DNS/redirect).
        self._project_nets = project_nets
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.last_setup: dict = {}

    @classmethod
    def for_controller(cls, ctl) -> GuestWebStore:
        """Wire against the live controller: the dual project resolver (destination gateway
        strong, source-IP fallback), the artwork drive for content, the datalink store for
        uploads (source=guest, so they surface host-side like a pull)."""

        def _project_nets() -> list[tuple[str, str]]:
            if not getattr(ctl.config, "per_project_net", False):
                return []
            return [(pn.name, pn.gateway) for pn in ctl.libvirt_nets.project_nets()]

        return cls(
            ctl.config,
            drive_for=ctl.drive,
            resolve_project=ctl.resolve_pid,
            store_upload=lambda pid, fn, f: ctl.datalink.add_stream(pid, fn, f, source="guest"),
            project_nets=_project_nets,
        )

    # --- fallback upload sink (stub-controller/tests; controller wires datalink)
    def _default_store_upload(self, pid: str, filename: str, fileobj) -> dict:
        from .uploads import sanitize_filename

        d = _section_root(self.drive_for(pid), "datalink")
        d.mkdir(parents=True, exist_ok=True)
        name = sanitize_filename(filename)
        with (d / name).open("wb") as out:
            shutil.copyfileobj(fileobj, out)
        return {"name": name, "size": (d / name).stat().st_size, "source": "guest"}

    # --- path resolution (traversal-safe) ---------------------------------
    def resolve(self, pid: str, raw_path: str) -> tuple[str, Path | None]:
        """Map a request path to ('index'|'dir'|'file', on-disk path).

        Fail-shut rules: every path segment is unquoted FIRST, then rejected if
        it is '.'/'..' or contains a separator/NUL; the resolved target must
        stay under the section root (catches symlink escapes too).
        Raises PermissionError (-> 403) on traversal, FileNotFoundError (-> 404)
        on anything unknown."""
        path = raw_path.split("?", 1)[0]
        parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
        for part in parts:
            if part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                raise PermissionError(f"rejected path segment {part!r}")
        if not parts:
            return ("index", None)
        section = parts[0]
        if section not in _SECTION_NAMES:
            raise FileNotFoundError(f"unknown section {section!r}")
        root = _section_root(self.drive_for(pid), section)
        target = root.joinpath(*parts[1:])
        real_root, real = root.resolve(), target.resolve()
        if real != real_root and not real.is_relative_to(real_root):
            raise PermissionError(f"path escapes section root: {raw_path!r}")
        if len(parts) == 1:
            return ("dir", root)  # section root; renders empty if absent
        if real.is_dir():
            return ("dir", real)
        if real.is_file():
            return ("file", real)
        raise FileNotFoundError(raw_path)

    # --- rendering ---------------------------------------------------------
    def render_index(self, pid: str) -> bytes:
        rows = "".join(
            f'<li><a href="{name}/">{name}/</a> - {_esc(blurb)}</li>\n' for name, blurb in SECTIONS
        )
        upload = ""
        if self.upload_enabled:
            upload = (
                "<hr><h3>send a file to the researcher</h3>\n"
                '<form action="upload" method="post" enctype="multipart/form-data">\n'
                '<input type="file" name="file">\n'
                '<input type="submit" value="Upload to datalink">\n'
                "</form>\n"
                "<p><small>uploads land in datalink/ marked as coming from this VM</small></p>\n"
            )
        body = (
            "<h1>vmctl file store</h1>\n"
            f"<p>project: <b>{_esc(pid)}</b> - this VM's artwork drive</p>\n"
            f"<ul>\n{rows}</ul>\n{upload}"
        )
        return _page(f"vmctl file store - {pid}", body)

    def render_listing(self, pid: str, raw_path: str) -> bytes:
        kind, dirpath = self.resolve(pid, raw_path)
        if kind != "dir" or dirpath is None:
            raise FileNotFoundError(raw_path)
        shown = (
            "/"
            + "/".join(urllib.parse.unquote(p) for p in raw_path.split("?")[0].split("/") if p)
            + "/"
        )
        entries = []
        if dirpath.is_dir():
            entries = sorted(dirpath.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        rows = ['<tr><td><a href="../">../</a></td><td></td><td></td></tr>']
        for p in entries:
            if p.name.startswith("."):
                continue
            q = urllib.parse.quote(p.name)
            if p.is_dir():
                rows.append(
                    f'<tr><td><a href="{q}/">{_esc(p.name)}/</a></td><td></td><td></td></tr>'
                )
            else:
                st = p.stat()
                mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                rows.append(
                    f'<tr><td><a href="{q}">{_esc(p.name)}</a></td>'
                    f'<td align="right">{_human(st.st_size)}</td><td>{mtime}</td></tr>'
                )
        empty = "" if len(rows) > 1 else "<p><i>(empty)</i></p>\n"
        body = (
            f"<h1>{_esc(shown)}</h1>\n"
            f"<p>project: <b>{_esc(pid)}</b></p>\n"
            '<table cellpadding="4">\n'
            '<tr><th align="left">name</th><th align="right">size</th>'
            '<th align="left">modified</th></tr>\n' + "\n".join(rows) + "\n</table>\n" + empty
        )
        return _page(f"{shown} - {pid}", body)

    # --- host-side setup (idempotent, best-effort; research/69) ------------
    def ensure_dns(self) -> dict:
        """Make ``<hostname>`` (vmctl.local) resolve to the gateway inside guests: a dns-host
        record on the libvirt network(s). With per-project isolation each active project net
        gets its OWN record pointing at ITS gateway; otherwise the single shared net. Guests
        use their net's dnsmasq as DNS via DHCP. Idempotent; never raises."""
        uri = self.cfg.libvirt_uri
        # (net_name, gateway) targets: the active project nets when isolated, else the shared net.
        targets: list[tuple[str, str]] = []
        if self.per_project and self._project_nets is not None:
            with contextlib.suppress(Exception):
                targets = list(self._project_nets())
        if not targets:
            targets = [(str(self.cfg.network), self.bind_ip)]
        results: dict[str, dict] = {}
        for net, gateway in targets:
            results[net] = self._ensure_dns_on(uri, net, gateway)
        ok = all(r.get("ok") for r in results.values()) if results else True
        return {"ok": ok, "nets": results}

    def _ensure_dns_on(self, uri: str, net: str, gateway: str) -> dict:
        host_xml = f"<host ip='{gateway}'><hostname>{self.hostname}</hostname></host>"
        try:
            p = subprocess.run(
                ["virsh", "-c", uri, "net-dumpxml", net], capture_output=True, text=True, timeout=15
            )
            if p.returncode != 0:
                return {"ok": False, "error": (p.stderr or "").strip()[-300:]}
            root = ET.fromstring(p.stdout)
            for h in root.findall("./dns/host"):
                names = [(e.text or "").strip() for e in h.findall("hostname")]
                if self.hostname in names:
                    if h.get("ip") == gateway:
                        return {"ok": True, "action": "exists"}
                    # The hostname is mapped to a STALE ip. libvirt keys dns-host entries by
                    # IP, so `net-update modify` with the NEW ip matches nothing and fails —
                    # delete the old entry (by its old ip) then re-add with the new gateway.
                    old_ip = h.get("ip")
                    old_xml = f"<host ip='{old_ip}'><hostname>{self.hostname}</hostname></host>"
                    del_ok, del_detail = self._net_update(uri, net, "delete", old_xml)
                    add_ok, add_detail = self._net_update(uri, net, "add-last", host_xml)
                    return {
                        "ok": del_ok and add_ok,
                        "action": "modified",
                        "detail": del_detail or add_detail,
                    }
            ok, detail = self._net_update(uri, net, "add-last", host_xml)
            return {"ok": ok, "action": "added", "detail": detail}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    @staticmethod
    def _net_update(uri: str, net: str, op: str, host_xml: str) -> tuple[bool, str]:
        base = ["virsh", "-c", uri, "net-update", net, op, "dns-host", host_xml]
        p = subprocess.run(
            [*base, "--live", "--config"], capture_output=True, text=True, timeout=15
        )
        if p.returncode == 0:
            return True, ""
        # inactive network: --live fails; persist config-only (applies on net start)
        p2 = subprocess.run([*base, "--config"], capture_output=True, text=True, timeout=15)
        return p2.returncode == 0, ((p2.stderr or p.stderr) or "").strip()[-300:]

    def ensure_port80_redirect(self) -> dict:
        """gateway:80 -> our high port, via an iptables nat REDIRECT scoped to
        the gateway IP + dport 80, applied through the controller's existing
        ``sudo -n`` prefix. Idempotent (-C before -A). On failure the store
        stays reachable on the high port (documented fallback).

        Net-isolation: with per-project nets the redirect matches any project bridge
        (``-i rvmc-p+``) but only a destination that is a LOCAL address OF THAT BRIDGE,
        i.e. the project's own gateway (``addrtype --limit-iface-in``). Since project nets
        hand out the gateway as default route, a bare ``-i rvmc-p+`` also caught every
        off-subnet :80 and an offline artwork drew the store's folder listing instead of a
        connection failure; off-subnet :80 must hit the normal REJECT/timeout."""
        match = (
            ["-i", "rvmc-p+", "-m", "addrtype", "--dst-type", "LOCAL", "--limit-iface-in"]
            if self.per_project
            else ["-d", self.bind_ip]
        )
        tail = ["--dport", "80", "-j", "REDIRECT", "--to-ports", str(self.port)]
        spec = ["-p", "tcp", *match, *tail]
        # the pre-scope interface-only rule, removed on upgrade
        legacy = ["-p", "tcp", "-i", "rvmc-p+", *tail] if self.per_project else None
        prefix = _sudo_prefix(self.cfg)
        try:
            # Delete any existing copy, then INSERT AT THE TOP of PREROUTING. docker inserts
            # `-m addrtype --dst-type LOCAL -j DOCKER` at position 1; since the gateway is a
            # LOCAL address, an APPENDED redirect sits after that jump and never fires. Placing
            # ours first (and re-placing it every start) makes bare http://<hostname>:80 work.
            for stale in (spec, legacy) if legacy else (spec,):
                for _ in range(4):
                    d = subprocess.run(
                        [*prefix, "iptables", "-t", "nat", "-D", "PREROUTING", *stale],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if d.returncode != 0:
                        break
            # ...but BELOW every project transparent-capture rule. Both rules match a
            # guest's :80 and the first match wins; inserting at 1 made the order depend on
            # which was added last, so an rvmc restart put the store in front of a running
            # capture and a Director work drew the store's folder listing instead of its
            # archived page (2026-10-12). Capture always inserts at 1, so placing
            # the store after the last capture rule keeps capture first in every sequence.
            pos = _after_last_capture_rule(prefix)
            add = subprocess.run(
                [*prefix, "iptables", "-t", "nat", "-I", "PREROUTING", str(pos), *spec],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if add.returncode == 0:
                return {"ok": True, "action": "inserted"}
            return {
                "ok": False,
                "action": "failed",
                "detail": (add.stderr or "").strip()[-300:],
                "fallback": f"http://{self.bind_ip}:{self.port}/",
            }
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def ensure_input_accept(self) -> dict:
        """INPUT ACCEPT for the high port the :80 REDIRECT lands on (host INPUT policy is
        DROP, so the redirected SYN is otherwise dropped). Scoped by INTERFACE
        (``-i rvmc-p+``, any project bridge) under per-project isolation, else the gateway
        IP. Idempotent (-C before -I)."""
        match = ["-i", "rvmc-p+"] if self.per_project else ["-d", self.bind_ip]
        rule = [
            "INPUT",
            "-p",
            "tcp",
            *match,
            "--dport",
            str(self.port),
            "-m",
            "comment",
            "--comment",
            _WEBSTORE_TAG,
            "-j",
            "ACCEPT",
        ]
        prefix = _sudo_prefix(self.cfg)
        try:
            chk = subprocess.run(
                [*prefix, "iptables", "-C", *rule], capture_output=True, text=True, timeout=10
            )
            if chk.returncode == 0:
                return {"ok": True, "action": "exists"}
            add = subprocess.run(
                [*prefix, "iptables", "-I", *rule], capture_output=True, text=True, timeout=10
            )
            return (
                {"ok": True, "action": "added"}
                if add.returncode == 0
                else {"ok": False, "action": "failed", "detail": (add.stderr or "").strip()[-200:]}
            )
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # --- lifecycle -----------------------------------------------------------
    def serve(self) -> dict:
        """Bind + serve on a daemon thread. Safe to call twice."""
        if self._server is not None:
            return {"ok": True, "action": "running", "bind": f"{self.bind_ip}:{self.port}"}
        handler = _make_handler(self)
        try:
            srv = _Server((self.serve_ip, self.port), handler)
        except OSError as e:
            return {"ok": False, "error": f"bind {self.serve_ip}:{self.port}: {e}"}
        self.port = srv.server_address[1]  # resolves port 0 (tests)
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, name="rvmc-webstore", daemon=True)
        self._thread.start()
        return {"ok": True, "action": "started", "bind": f"{self.bind_ip}:{self.port}"}

    def start(self) -> dict:
        """The startup entrypoint: serve + DNS record + port-80 redirect, each
        idempotent and best-effort — a dev box without virbr0 logs and moves on."""
        if not self.enabled:
            self.last_setup = {"ok": False, "enabled": False}
            return self.last_setup
        out: dict = {"enabled": True, "hostname": self.hostname}
        out["serve"] = self.serve()
        if out["serve"].get("ok"):
            out["dns"] = self.ensure_dns()
            out["input_accept"] = self.ensure_input_accept()
            if getattr(self.cfg, "webstore_redirect_port80", True):
                out["port80"] = self.ensure_port80_redirect()
            else:
                out["port80"] = {"ok": True, "action": "skipped"}
        out["ok"] = bool(out["serve"].get("ok"))
        self.last_setup = out
        if not out["ok"]:
            logger.warning("guest web store not serving: %s", out["serve"])
        else:
            logger.info(
                "guest web store on http://%s/ (bind %s:%s, dns: %s, port80: %s)",
                self.hostname,
                self.bind_ip,
                self.port,
                out["dns"].get("action") or out["dns"].get("error"),
                out["port80"].get("action") or out["port80"].get("error"),
            )
        return out

    def stop(self) -> None:
        srv, self._server = self._server, None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "running": self._server is not None,
            "hostname": self.hostname,
            "bind": f"{self.bind_ip}:{self.port}",
            "upload": self.upload_enabled,
            "setup": self.last_setup,
        }


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_handler(store: GuestWebStore):
    """A BaseHTTPRequestHandler bound to one store instance. HTTP/1.0 on the
    wire (close-delimited, no chunked/keep-alive) so 1990s browsers just work."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "rvmc-webstore"
        sys_version = ""

        def log_message(self, fmt, *args):
            logger.debug("webstore %s %s", self.client_address[0], fmt % args)

        # --- helpers ------------------------------------------------------
        def _pid(self) -> str | None:
            # Pass the DESTINATION gateway the guest hit (the accepted socket's local addr)
            # as the strong per-project selector; the resolver falls back to source-IP.
            try:
                dest = None
                with contextlib.suppress(OSError):
                    dest = self.connection.getsockname()[0]
                return store.resolve_project(self.client_address[0], dest)
            except Exception:
                return None

        def _html(self, code: int, body: bytes, head: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=iso-8859-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _simple(self, code: int, title: str, msg: str, head: bool = False) -> None:
            self._html(code, _page(title, f"<h1>{_esc(title)}</h1><p>{_esc(msg)}</p>"), head)

        def _forbidden(self, head: bool = False) -> None:
            self._simple(403, "403 Forbidden", "This address is not mapped to a project VM.", head)

        # --- GET / HEAD ----------------------------------------------------
        def do_GET(self):
            self._serve(head=False)

        def do_HEAD(self):
            self._serve(head=True)

        def _serve(self, head: bool) -> None:
            pid = self._pid()
            if pid is None:
                return self._forbidden(head)
            try:
                kind, path = store.resolve(pid, self.path)
            except PermissionError:
                return self._simple(403, "403 Forbidden", "path rejected", head)
            except FileNotFoundError:
                return self._simple(404, "404 Not Found", self.path.split("?")[0], head)
            if kind == "index":
                return self._html(200, store.render_index(pid), head)
            if kind == "dir":
                clean = self.path.split("?", 1)[0]
                if not clean.endswith("/"):
                    # relative links in the listing need the trailing slash
                    self.send_response(302)
                    self.send_header("Location", clean + "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self._html(200, store.render_listing(pid, self.path), head)
            if path is None:  # kind == "file" always carries a path; guards the type
                return self._simple(404, "404 Not Found", self.path.split("?")[0], head)
            self._send_file(path, head)

        def _send_file(self, path: Path, head: bool) -> None:
            try:
                st = path.stat()
                f = open(path, "rb")  # noqa: SIM115 — opened in try to map OSError→404; consumed by `with f` below
            except OSError:
                return self._simple(404, "404 Not Found", path.name, head)
            with f:
                ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(st.st_size))
                self.end_headers()
                if not head:
                    shutil.copyfileobj(f, self.wfile)

        # --- POST /upload ----------------------------------------------------
        def do_POST(self):
            pid = self._pid()
            if pid is None:
                return self._forbidden()
            if self.path.split("?", 1)[0] != "/upload":
                return self._simple(404, "404 Not Found", self.path)
            if not store.upload_enabled:
                return self._simple(403, "403 Forbidden", "uploads are disabled")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                return self._simple(400, "400 Bad Request", "missing request body")
            if length > store.max_upload:
                return self._simple(
                    413, "413 Too Large", f"upload exceeds {_human(store.max_upload)}"
                )
            # Spool the body to disk, never RAM: guests are untrusted and the server is
            # threaded, so N concurrent max-size uploads must not cost N x max_upload RAM.
            with tempfile.TemporaryFile() as body:
                remaining = length
                while remaining > 0 and (chunk := self.rfile.read(min(remaining, 1 << 20))):
                    body.write(chunk)
                    remaining -= len(chunk)
                try:
                    filename = multipart_file(self.headers.get("Content-Type", ""), body)
                except ValueError as e:
                    return self._simple(400, "400 Bad Request", f"bad form data: {e}")
                filename = _client_filename(filename)
                if not filename:
                    return self._simple(400, "400 Bad Request", "no file selected")
                try:
                    rec = store.store_upload(pid, filename, body)
                except Exception as e:
                    logger.warning("webstore upload failed (%s): %s", pid, e)
                    return self._simple(500, "500 Error", "could not store the file")
            name = rec.get("name", filename)
            self._html(
                200,
                _page(
                    "upload stored",
                    (
                        "<h1>upload stored</h1>"
                        f"<p><b>{_esc(name)}</b> ({_human(rec.get('size', 0))}) is now in "
                        '<a href="/datalink/">datalink/</a> on the host.</p>'
                        '<p><a href="/">back to the file store</a></p>'
                    ),
                ),
            )

    return Handler
