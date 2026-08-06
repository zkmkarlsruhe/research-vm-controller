"""Front-door guest-egress router listener (P2 cutover).

An in-process HTTP forward-proxy the guest points at INSTEAD of wbc, for a router-enabled
project. Each request becomes a ``vmctl_core.router.Flow``; the project's ``Router`` (plugin
rung-0, then wbc as a fetch rung) decides. For a plugin-only artwork this replaces wbc
entirely — the plugin is served in-process with method+body native, and an owned-but-absent
path is a clean 404 (``Terminal``), never silent archive/live content.

HTTP only for now (the baked backends we handle are plain HTTP). This handler serves BOTH doors that
carry HTTP :80: the WinINET-proxy guest (absolute-form request, keyed on source IP) AND the
raw-socket guest (Director/Flash/Java) — the transparent intercept (``rvmc.transparent``)
reconstructs the absolute-URI and relays it here on the guest's behalf from a trusted local
origin, asserting the pid it already knows via an ``X-RVMC-Pid`` header (honoured only from that
trusted origin — a real guest can never forge it; see ``_Handler._resolve_pid``). CONNECT/:443-SNI
is the one remaining door (P2b — needs project-CA leaf minting). A project not flipped to the
router keeps its wbc path untouched, so the two coexist during cutover.

Supervised (restart-on-crash) — unlike the bare-daemon ``TransparentIntercept`` — and it
installs the same stack-wide INPUT ACCEPT for its port (host INPUT policy is DROP).
"""

from __future__ import annotations

import http.server
import logging
import socketserver
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable

from vmctl_core.router import Flow, Handled, Router, Terminal

from .webstore import _sudo_prefix

logger = logging.getLogger("rvmc.router_gateway")

_TAG = "rvmc-router-gateway"


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silence default stderr access log
        pass

    def _resolve_pid(self, srv: _Server) -> str | None:
        """Resolve the requesting guest's project id.

        The router normally keys on the SOURCE IP (the transparent intercept's resolver).
        But the transparent raw-socket door relays HTTP :80 on a guest's behalf from a
        trusted LOCAL origin (loopback / the virbr0 gateway) — the connection's source IP
        is the gateway, not the guest, so source-IP resolution would fail. That door
        already knows the pid (it mapped source-IP→project itself) and passes it as an
        ``X-RVMC-Pid`` header. We honour that header ONLY when the request arrives from a
        trusted origin; a real guest (its own DHCP source IP) is never trusted to name its
        own project, so its copy of the header is ignored and we fall back to source-IP
        resolution — a guest can never impersonate another project by forging the header."""
        hinted = self.headers.get("X-RVMC-Pid")
        if hinted and self.client_address[0] in srv.trusted_hint_origins:
            return hinted.strip() or None
        # Pass BOTH the source IP and the DESTINATION gateway the guest routed to (the
        # accepted socket's local addr). On a per-project isolated net the destination
        # gateway is the strong, unspoofable selector; the resolver falls back to source-IP.
        try:
            dest_ip = self.connection.getsockname()[0]
        except OSError:
            dest_ip = None
        return srv.resolve_pid(self.client_address[0], dest_ip)

    def _dispatch(self) -> None:
        srv: _Server = self.server  # type: ignore[assignment]
        # A proxy request is absolute-form: `GET http://host[:port]/path?q HTTP/1.1`.
        u = urllib.parse.urlsplit(self.path)
        if not u.hostname:
            self._reply(400, b"router: expected an absolute-form proxy request")
            return
        pid = self._resolve_pid(srv)
        if pid is None:
            self._reply(403, b"router: unknown guest (source IP not mapped to a project)")
            return
        body = b""
        n = int(self.headers.get("Content-Length") or 0)
        if n > 0:
            body = self.rfile.read(n)
        path = u.path or "/"
        if u.query:
            path = f"{path}?{u.query}"
        flow = Flow(
            proto=u.scheme or "http",
            dst_host=u.hostname,
            dst_port=u.port or (443 if u.scheme == "https" else 80),
            method=self.command,
            path=path,
            headers={k: v for k, v in self.headers.items()},
            body=body,
            guest_ip=self.client_address[0],
            pid=pid,
        )
        try:
            out = srv.router_for(pid).route(flow)
        except Exception as e:  # a rung crashed — surface, don't silently fall through
            srv.on_error(pid, flow, e)
            self._reply(502, b"router: rung error")
            return
        if out is None:
            self._reply(502, b"router: no rung answered (ladder miss)")
            return
        if isinstance(out, Terminal):
            payload = out.response if isinstance(out.response, (bytes, bytearray)) else b""
            self._reply(out.status, bytes(payload))
            return
        if isinstance(out, Handled):
            resp = out.response
            payload = (
                resp.body if isinstance(resp.body, (bytes, bytearray)) else str(resp.body).encode()
            )
            self._reply(
                resp.status,
                bytes(payload),
                content_type=getattr(resp, "content_type", "application/octet-stream"),
            )
            return
        self._reply(500, b"router: unknown outcome")

    do_GET = _dispatch
    do_POST = _dispatch
    do_HEAD = _dispatch

    def do_CONNECT(self) -> None:
        # https/CONNECT is P2b (needs an SNI-terminating door). Reject cleanly for now.
        self._reply(501, b"router: https/CONNECT not supported yet (P2b)")

    def _reply(
        self, status: int, body: bytes, content_type: str = "text/plain; charset=utf-8"
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    resolve_pid: Callable[..., str | None]
    router_for: Callable[[str], Router]
    on_error: Callable[[str, Flow, Exception], None]
    trusted_hint_origins: frozenset[str]


class RouterGateway:
    """Supervised front-door listener. ``resolve_pid`` + ``router_for`` are injected so the
    gateway is unit-testable without the controller, and the controller wires the real ones."""

    def __init__(
        self,
        *,
        bind_ip: str,
        port: int,
        config,
        resolve_pid: Callable[..., str | None],
        router_for: Callable[[str], Router],
        on_error: Callable[[str, Flow, Exception], None] | None = None,
        trusted_hint_origins: Iterable[str] | None = None,
    ) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self.cfg = config
        self._resolve_pid = resolve_pid
        self._router_for = router_for
        # Origins allowed to assert identity via the X-RVMC-Pid header (the transparent
        # raw-socket door, which relays from the gateway/loopback). Default: this bind IP
        # + loopback. A real guest's DHCP address is NOT in here, so it can't forge a pid.
        self._trusted_hint_origins = frozenset(
            trusted_hint_origins
            if trusted_hint_origins is not None
            else {bind_ip, "127.0.0.1", "::1"}
        )
        self._on_error = on_error or (
            lambda pid, flow, e: logger.warning("router rung error pid=%s: %s", pid, e)
        )
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.last_setup: dict = {}

    def serve(self) -> dict:
        """Bind + serve (supervised) and install the INPUT ACCEPT. Idempotent."""
        with self._lock:
            if self._server is None:
                try:
                    srv = _Server((self.bind_ip, self.port), _Handler)
                except OSError as e:
                    self.last_setup = {
                        "ok": False,
                        "error": f"bind {self.bind_ip}:{self.port}: {e}",
                    }
                    logger.warning("router gateway not serving: %s", self.last_setup)
                    return self.last_setup
                srv.resolve_pid = self._resolve_pid
                srv.router_for = self._router_for
                srv.on_error = self._on_error
                srv.trusted_hint_origins = self._trusted_hint_origins
                self.port = srv.server_address[1]
                self._server = srv
                self._thread = threading.Thread(
                    target=self._serve_supervised,
                    args=(srv,),
                    name="rvmc-router-gateway",
                    daemon=True,
                )
                self._thread.start()
        inp = self._ensure_input_accept()
        self.last_setup = {"ok": True, "bind": f"{self.bind_ip}:{self.port}", "input_accept": inp}
        logger.info(
            "router gateway on %s:%s (input_accept: %s)", self.bind_ip, self.port, inp.get("action")
        )
        return self.last_setup

    def _serve_supervised(self, srv: _Server) -> None:
        # Supervision: a crash in the accept loop restarts it (handler exceptions are already
        # per-request-isolated by ThreadingTCPServer.handle_error). Bounded by the process.
        while True:
            try:
                srv.serve_forever()
                return  # clean shutdown()
            except Exception:
                logger.exception("router gateway serve loop crashed; restarting")
                time.sleep(0.5)

    def stop(self) -> None:
        with self._lock:
            if self._server is not None:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
        # Symmetric teardown: remove the INPUT ACCEPT rule(s) start() installed, so the
        # stack-wide accept for this port isn't leaked past shutdown (setup/teardown parity).
        self._remove_input_accept()

    def _input_accept_matchsets(self) -> list[list[str]]:
        # When bound to 0.0.0.0 (per-project isolated nets) the accepted surface is
        # restricted by INTERFACE, not destination IP, so the wide bind is NOT exposed on
        # the tailnet/LAN: only the guest bridges may reach the port -- the per-project
        # bridges (rvmc-p<idx>0, matched by the `rvmc-p+` wildcard) and the legacy shared
        # virbr0. A specific bind keeps the destination-IP rule as before.
        if self.bind_ip == "0.0.0.0":
            return [["-i", "rvmc-p+"], ["-i", "virbr0"]]
        return [["-d", self.bind_ip]]

    def _input_accept_rule(self, ms: list[str]) -> list[str]:
        return [
            "INPUT",
            "-p",
            "tcp",
            *ms,
            "--dport",
            str(self.port),
            "-m",
            "comment",
            "--comment",
            _TAG,
            "-j",
            "ACCEPT",
        ]

    def _remove_input_accept(self) -> dict:
        """Delete the INPUT ACCEPT rule(s) installed by _ensure_input_accept (best-effort).
        Deletes every duplicate for the rule (a repeated start could have inserted more than
        one before the -C guard matched)."""
        prefix = _sudo_prefix(self.cfg)
        results: list[str] = []
        for ms in self._input_accept_matchsets():
            rule = self._input_accept_rule(ms)
            removed = 0
            try:
                # -C then -D in a bounded loop so stray duplicates are all cleared.
                for _ in range(8):
                    chk = subprocess.run(
                        [*prefix, "iptables", "-C", *rule],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if chk.returncode != 0:
                        break
                    d = subprocess.run(
                        [*prefix, "iptables", "-D", *rule],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if d.returncode != 0:
                        results.append(f"failed:{(d.stderr or '').strip()[-120:]}")
                        break
                    removed += 1
                else:
                    results.append("failed:too-many-duplicates")
                    continue
                results.append(f"removed:{removed}" if removed else "absent")
            except Exception as e:  # best-effort
                results.append(f"error:{e}")
        return {
            "ok": all(r.startswith(("removed", "absent")) for r in results),
            "action": ",".join(results),
        }

    def _ensure_input_accept(self) -> dict:
        matchsets = self._input_accept_matchsets()
        prefix = _sudo_prefix(self.cfg)
        results: list[str] = []
        for ms in matchsets:
            rule = self._input_accept_rule(ms)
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
