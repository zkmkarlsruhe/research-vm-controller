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

* an iptables **nat PREROUTING DNAT** per instance, keyed to the guest IP, that
  redirects that guest's outbound tcp :80 (whatever live IP it resolved) to this
  listener on the virbr0 gateway;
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

Stdlib only; threaded (socketserver) to match rvmc.webstore / rvmc.tcp_helper.
HTTPS (:443) is out of scope for now — 2001-era art is overwhelmingly :80; a
transparent TLS listener needs SNI + per-host leaf minting from the project CA and
is future work.
"""

from __future__ import annotations

import contextlib
import logging
import socket
import socketserver
import subprocess
import threading
from collections.abc import Callable

from .webstore import _sudo_prefix

logger = logging.getLogger(__name__)

# One stable comment on every rule we add, so cleanup never depends on remembering
# the guest IP: the stack-wide INPUT rule carries the base tag, each per-instance
# DNAT carries "<base>:<iid>".
_TAG = "rvmc-wbc-transparent"

_HEAD_MAX = 65536  # cap the header read; period requests are tiny
_CHUNK = 65536


class TransparentIntercept:
    """Stack-wide transparent HTTP intercept + per-instance iptables management.

    Dependency-injected (``resolve_project`` / ``upstream_for``) so tests drive it
    against stubs; :meth:`for_controller` wires the real controller. One listener
    for the whole stack; the only per-instance state is the DNAT rule (keyed to the
    guest IP, tagged for leak-free teardown)."""

    def __init__(
        self,
        config,
        *,
        resolve_project: Callable[..., str | None],
        upstream_for: Callable[[str], tuple[str, int]],
    ) -> None:
        self.cfg = config
        self.resolve_project = resolve_project
        self.upstream_for = upstream_for
        self.enabled = bool(getattr(config, "wbc_transparent_enable", True))
        self.bind_ip = str(getattr(config, "wbc_guest_gateway", "192.168.122.1"))
        # net-isolation: with per-project nets the listener binds 0.0.0.0 (serving every
        # project gateway), the per-instance DNAT targets the guest's OWN project gateway,
        # and the handler resolves + relays by the destination gateway it was sent to.
        self.per_project = bool(getattr(config, "per_project_net", False))
        self.serve_ip = "0.0.0.0" if self.per_project else self.bind_ip
        self.port = int(getattr(config, "wbc_transparent_port", 28700))
        # dports the DNAT catches (str list for iptables multiport); :80 by default
        self.ports = [str(p) for p in getattr(config, "wbc_transparent_ports", ["80"])]
        self.connect_timeout = float(getattr(config, "wbc_transparent_connect_timeout", 20.0))
        # Route to the front-door router (L0-plugin → L1-proxy ladder) instead of wbc when the
        # stack is router-primary. The router is a single stack-wide listener on the gateway, so
        # the relay passes the pid it knows via a trusted X-RVMC-Pid header (see _Handler.handle).
        self.router_primary = bool(getattr(config, "router_primary", False)) and bool(
            getattr(config, "router_gateway_enable", True)
        )
        self.router_port = int(getattr(config, "router_gateway_port", 28080))
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self._applied: dict[str, tuple[str, tuple[str, ...]]] = {}  # iid -> (guest_ip, ports)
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
        inp = self._ensure_input_accept()
        self.last_setup = {
            "ok": True,
            "enabled": True,
            "bind": f"{self.bind_ip}:{self.port}",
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
        # remove every rule we own (INPUT + all per-instance DNAT), best-effort
        with self._lock:
            iids = list(self._applied)
        for iid in iids:
            self.clear(iid)
        self._delete_by_comment("filter", "INPUT", _TAG)

    def status(self) -> dict:
        with self._lock:
            applied = {iid: ip for iid, (ip, _) in self._applied.items()}
        return {
            "enabled": self.enabled,
            "running": self._server is not None,
            "bind": f"{self.bind_ip}:{self.port}",
            "ports": self.ports,
            "route": "router" if self.router_primary else "wbc",
            "instances": applied,
            "setup": self.last_setup,
        }

    # --- per-instance redirect (apply on proxy-apply/start; clear on stop) --
    def apply(self, guest_ip: str, instance_id: str, gateway: str | None = None) -> dict:
        """Redirect this guest's outbound tcp :80 to the listener. Idempotent;
        rebuilt automatically if the guest IP changed since a prior apply. ``gateway`` is
        the DNAT target the guest can reach (its project gateway when isolated); defaults
        to the shared bind IP."""
        if not self.enabled:
            return {"ok": False, "enabled": False}
        if not guest_ip:
            return {"ok": False, "error": "no guest ip"}
        with self._lock:
            prev = self._applied.get(instance_id)
            if prev and prev[0] != guest_ip:
                # DHCP lease moved — drop the stale rule before adding the new one
                self._clear_locked(instance_id)
            r = self._dnat(guest_ip, instance_id, add=True, target_ip=gateway or self.bind_ip)
            if r.get("ok"):
                self._applied[instance_id] = (guest_ip, tuple(self.ports))
            return r

    def clear(self, instance_id: str) -> dict:
        with self._lock:
            return self._clear_locked(instance_id)

    def _clear_locked(self, instance_id: str) -> dict:
        # Delete by comment tag so teardown never depends on the remembered guest IP
        # (a lease change or rvmc restart still leaves a deletable, tagged rule).
        r = self._delete_by_comment("nat", "PREROUTING", f"{_TAG}:{instance_id}")
        self._applied.pop(instance_id, None)
        return r

    # --- iptables helpers (idempotent, comment-tagged; reuse the docker sudo) ---
    def _dnat(
        self, guest_ip: str, instance_id: str, *, add: bool, target_ip: str | None = None
    ) -> dict:
        # the rule spec (everything after the chain), reused verbatim for -C/-A
        target_ip = target_ip or self.bind_ip
        spec = [
            "-s",
            guest_ip,
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--dports",
            ",".join(self.ports),
            "-m",
            "comment",
            "--comment",
            f"{_TAG}:{instance_id}",
            "-j",
            "DNAT",
            "--to-destination",
            f"{target_ip}:{self.port}",
        ]
        prefix = _sudo_prefix(self.cfg)
        base = [*prefix, "iptables", "-t", "nat"]
        try:
            if not add:
                run = subprocess.run(
                    [*base, "-D", "PREROUTING", *spec], capture_output=True, text=True, timeout=10
                )
                if run.returncode == 0:
                    return {"ok": True, "action": "removed"}
                return {
                    "ok": False,
                    "action": "failed",
                    "detail": (run.stderr or "").strip()[-300:],
                }
            # add: delete any stale copy then INSERT AT THE TOP. docker's `--dst-type LOCAL
            # -j DOCKER` sits at PREROUTING position 1; the DNAT target is a LOCAL gateway IP,
            # so an APPENDED rule sits after that jump and never fires. Insert ours first.
            for _ in range(4):
                d = subprocess.run(
                    [*base, "-D", "PREROUTING", *spec], capture_output=True, text=True, timeout=10
                )
                if d.returncode != 0:
                    break
            run = subprocess.run(
                [*base, "-I", "PREROUTING", "1", *spec], capture_output=True, text=True, timeout=10
            )
            if run.returncode == 0:
                return {"ok": True, "action": "inserted"}
            return {"ok": False, "action": "failed", "detail": (run.stderr or "").strip()[-300:]}
        except Exception as e:  # best-effort; surface the reason
            return {"ok": False, "error": str(e)}

    def _ensure_input_accept(self) -> dict:
        """One stack-wide INPUT ACCEPT for the listener port. The DNAT target is a gateway
        IP → a host-local socket → the INPUT chain (policy DROP on this box); without this
        the redirected SYN is silently dropped. With per-project nets the accepted surface
        is scoped by INTERFACE instead of one gateway. With per-project nets the intercepted
        traffic can arrive on EITHER a per-project bridge (``rvmc-p+``) OR the shared libvirt
        NAT bridge (``virbr0``, where the mac9 / shared-net guests sit) — so accept on both,
        mirroring router_gateway, or the :80 DNAT from a virbr0 guest lands on INPUT-DROP."""
        if self.per_project:
            matchsets = [["-i", "rvmc-p+"], ["-i", "virbr0"]]
        else:
            matchsets = [["-d", self.bind_ip]]
        prefix = _sudo_prefix(self.cfg)
        results: list[str] = []
        for match in matchsets:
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

    def _delete_by_comment(self, table: str, chain: str, comment: str) -> dict:
        """Delete every rule in <table>/<chain> whose --comment matches, by rebuilding
        each as a -D from `iptables -S`. Loops until none remain (a rule can appear
        more than once after retries). Never raises."""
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
                    if line.startswith("-A ") and f'--comment "{comment}"' in line:
                        target = line
                        break
                    # iptables -S may print the comment unquoted for single-word tags
                    if line.startswith("-A ") and f"--comment {comment}" in line.split():
                        target = line
                        break
                if target is None:
                    break
                spec = target.split()[1:]  # drop leading "-A"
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


# --- the relay server + handler ------------------------------------------------
class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    intercept: TransparentIntercept  # set after construction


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
            if ic.router_primary:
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
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.connection.recv(_CHUNK)
            if not chunk:
                return (None, b"") if not buf else (buf, b"")
            buf += chunk
            if len(buf) > _HEAD_MAX:
                return None, b""
        head, _, leftover = buf.partition(b"\r\n\r\n")
        return head, leftover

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
