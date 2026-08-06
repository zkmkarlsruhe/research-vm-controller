#!/usr/bin/env python3
"""Legacy-TCP guest-agent transport — per-instance host-side proxy (research/58 pattern).

TCP-only guests (Win2000, Win98, IRIX, and future ones) run the in-guest agent on a
plain TCP listener (:9009) because they have no virtio-serial driver. This helper is
the host-side bridge that lets those guests be driven through the SAME contract as a
vioser guest: it LISTENS on a host AF_UNIX socket at the vioser convention path
(``<state>/agent-sock/<domain>[.<lane>].sock``) and forwards each NDJSON JSON-RPC line
to the guest's TCP host:port, connect-per-RPC, line-for-line.

Topology (mirrors the mac9 helper, research/58 — but AF_UNIX->TCP instead of TCP->HTTP):

    controller._agent_endpoint(inst)   -> str(<domain>.sock)     # byte-identical caller
        -> guest_bridge.guest_call/guest_rpc(<domain>.sock, ...) # NDJSON JSON-RPC/2.0
            -> THIS helper, listening AF_UNIX on <domain>.sock
                -> TCP connect (guest_ip, 9009)                  # host-only NIC (see report)
                    -> in-guest rvmc_agent (TCP listener)
                <- {"jsonrpc":"2.0","id":..,"result":{...}}      # returned line-for-line
        <- {"result": ...}

Why a helper (vs the controller talking the raw (host,port) tuple directly, which
guest_bridge already supports):
  1. It keeps ``_agent_endpoint`` returning a UNIX socket path, so ``guest_call`` runs
     its normal ``resolve_lane_endpoint`` routing + per-lane locking + .0 fallback —
     the raw-tuple path bypasses all of that (research/56 parity for TCP guests).
  2. It is the SOLE, KNOWN terminator of the guest's agent traffic, so the network-tab
     capture filter can exclude exactly it (``register_capture_exclusion`` -> tcpdump
     BPF ``and not ( tcp port 9009 )``) and leave the conservator's capture clean.
  3. It is where the optional shared-secret token is injected (defense-in-depth for the
     guest NIC), so guest_bridge and the vioser wire stay untouched.

Per-instance: ONE helper per running TCP-only instance (like the per-VM agent
endpoint). The controller starts/tracks it lazily in ``_agent_endpoint`` and stops it
on power-off/delete. Optional per-lane fan-out (``lanes`` > 1) binds
``<domain>.<lane>.sock`` -> guest TCP port ``base_port + lane`` for multi-lane parity;
the default single lane (.0 -> :9009) matches today's win2000 golden.

Stdlib only; importable (``TcpHelper``) or runnable standalone (env-driven ``serve``).
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import socket
import socketserver
import threading
import time
from pathlib import Path
from typing import cast

# Lane<->socket-path mapping is shared with the vioser path so a lane socket the helper
# binds is the exact path resolve_lane_endpoint() will dial.
from .guest_bridge import lane_sock_path

DEFAULT_GUEST_PORT = 9009
# Same retryable-connect set as guest_bridge._connect: the guest may not have opened
# its TCP listener yet (agent still starting), or a transient refuse/reset.
_RETRYABLE = {errno.EAGAIN, errno.EWOULDBLOCK, errno.EBUSY, errno.ECONNREFUSED}


def _connect_guest(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP connection to the guest agent, retrying while it is still coming up.
    Mirrors guest_bridge._connect's AF_INET branch + the vioser retry/backoff loop."""
    deadline = time.monotonic() + timeout
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, int(port)))
            return s
        except OSError as e:
            s.close()
            if e.errno in _RETRYABLE and time.monotonic() < deadline:
                time.sleep(0.2)  # guest not ready / listener busy — back off and retry
                continue
            raise


class _LaneServer(socketserver.ThreadingUnixStreamServer):
    """AF_UNIX listener for ONE lane, forwarding each line to a fixed guest TCP port.
    Config rides on the server instance so the per-connection handler can read it."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        sock_path,
        guest_host: str,
        guest_port: int,
        token: str | None,
        rpc_timeout: float,
        connect_timeout: float,
    ):
        # Bind the vioser-convention path. agent_channel=false means libvirt never
        # bound this socket, so a stale file is ours to remove.
        p = Path(str(sock_path))
        with contextlib.suppress(FileNotFoundError):
            p.unlink()
        p.parent.mkdir(parents=True, exist_ok=True)
        super().__init__(str(p), _Handler)
        self.guest_host = guest_host
        self.guest_port = int(guest_port)
        self.token = token
        self.rpc_timeout = rpc_timeout
        self.connect_timeout = connect_timeout

    def forward(self, line: str) -> str:
        """Forward one NDJSON request line to the guest and return its response line.
        Injects the shared-secret token (if configured) so it is enforced on the guest
        NIC without guest_bridge ever knowing. Connect-per-RPC, like guest_rpc."""
        payload = line
        rid = None
        # Parse once for the id (used in synthesized errors) and to inject the token.
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if isinstance(msg, dict):
            rid = msg.get("id")
            if self.token:
                msg["token"] = self.token
                payload = json.dumps(msg)
        try:
            s = _connect_guest(self.guest_host, self.guest_port, self.connect_timeout)
        except OSError as e:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {
                        "code": -32000,
                        "message": f"tcp helper: cannot reach guest {self.guest_host}:{self.guest_port}: {e}",
                    },
                }
            )
        try:
            # The read phase gets the (longer) RPC backstop: slow guest ops (event-log
            # dumps, CA installs) legitimately run past the connect deadline, and the
            # caller's own per-call timeout on the AF_UNIX side bounds the real wait.
            s.settimeout(self.rpc_timeout)
            f = s.makefile("rwb")
            f.write((payload + "\n").encode("utf-8"))
            f.flush()
            resp = f.readline()
            if not resp:
                return json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "error": {"code": -32000, "message": "tcp helper: guest gave no response"},
                    }
                )
            return resp.decode("utf-8", "replace").rstrip("\n")
        except OSError as e:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32000, "message": f"tcp helper: guest I/O error: {e}"},
                }
            )
        finally:
            s.close()


class _Handler(socketserver.StreamRequestHandler):
    """One NDJSON request per line; each is forwarded to the guest connect-per-RPC.
    guest_bridge dials connect-per-RPC (one line then close), so this loop typically
    handles a single line, but it tolerates a client that pipelines several."""

    def handle(self) -> None:
        srv = cast("_LaneServer", self.server)  # socketserver types this as BaseServer
        # Guard the WHOLE read/write cycle: guest_bridge dials connect-per-RPC and drops
        # the socket the instant its RPC deadline passes, so a ConnectionResetError (or
        # any OSError) mid-`for raw in self.rfile` is a normal client disconnect. Without
        # this the read raise escapes handle() and socketserver logs a full traceback for
        # every timed-out legacy-TCP guest call.
        try:
            for raw in self.rfile:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                out = srv.forward(line)
                self.wfile.write((out + "\n").encode("utf-8"))
                self.wfile.flush()
        except OSError:
            return  # peer reset / closed mid-read or mid-write — stop cleanly


class TcpHelper:
    """A per-instance AF_UNIX->TCP agent proxy. Bind one lane (default) or a fan-out of
    lanes; ``sock_path`` is the base lane-.0 path the controller returns from
    ``_agent_endpoint`` (so it is what guest_call routes over)."""

    def __init__(
        self,
        sock_path,
        guest_host: str,
        guest_port: int = DEFAULT_GUEST_PORT,
        token: str | None = None,
        lanes: int = 1,
        rpc_timeout: float = 120.0,
        connect_timeout: float = 30.0,
    ):
        self.sock_path = Path(str(sock_path))
        self.guest_host = guest_host
        self.guest_port = int(guest_port)
        self.token = token or None
        self.lanes = max(1, int(lanes))
        # rpc_timeout is the read-side BACKSTOP, not the per-call deadline: it must
        # exceed the longest per-call timeout guest_call sets on the AF_UNIX side
        # (60 s today), or long guest ops die here at the proxy instead of there.
        self.rpc_timeout = rpc_timeout
        self.connect_timeout = connect_timeout
        self._servers: list[_LaneServer] = []
        self._threads: list[threading.Thread] = []
        self.alive = False

    def start(self) -> TcpHelper:
        """Bind + serve every lane in its own daemon thread. Lane L binds
        ``lane_sock_path(base, L)`` and forwards to guest TCP ``base_port + L``.
        Atomic: if a later lane's bind fails, the lanes already started are torn
        down before re-raising, so a half-started helper never leaks threads/sockets."""
        try:
            for lane in range(self.lanes):
                path = lane_sock_path(self.sock_path, lane)
                srv = _LaneServer(
                    path,
                    self.guest_host,
                    self.guest_port + lane,
                    self.token,
                    self.rpc_timeout,
                    self.connect_timeout,
                )
                t = threading.Thread(
                    target=srv.serve_forever,
                    daemon=True,
                    name=f"tcp-helper-{self.sock_path.name}.{lane}",
                )
                t.start()
                self._servers.append(srv)
                self._threads.append(t)
        except Exception:
            self.stop()  # roll back already-bound lanes, then re-raise
            raise
        self.alive = True
        return self

    def stop(self) -> None:
        """Shut every lane down and remove its socket file (best-effort)."""
        for srv in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
            with contextlib.suppress(FileNotFoundError, TypeError):
                Path(str(srv.server_address)).unlink()
        self._servers = []
        self._threads = []
        self.alive = False

    def register_capture_exclusion(self) -> dict:
        """Descriptor the capture pipeline uses to keep the agent's traffic out of the
        conservator's pcap (research/58 §filter). The controller feeds ``bpf_exclude``
        to NetworkMonitor.start(..., exclude=...) -> tcpdump ``and not ( <expr> )``.

        Excludes the WHOLE lane port range (base .. base+lanes-1), not just the base
        port: with lanes>1 the worker lanes talk to guest ports base_port+lane, whose
        traffic would otherwise leak into the conservator's capture."""
        lo = self.guest_port
        hi = self.guest_port + self.lanes - 1
        if self.lanes > 1:
            bpf = f"tcp portrange {lo}-{hi}"
            endpoint = f"{self.guest_host}:{lo}-{hi}"
        else:
            bpf = f"tcp port {lo}"
            endpoint = f"{self.guest_host}:{lo}"
        return {
            "proto": "tcp",
            "guest_endpoint": endpoint,
            "host_listen": str(self.sock_path),
            "bpf_exclude": bpf,
        }


# --- standalone entrypoint (container / host thread), env-driven like mac9_helper ----
def serve() -> None:
    sock = os.environ.get("LISTEN_SOCK", "/tmp/rvmc-agent.sock")
    guest_host = os.environ.get("GUEST_HOST", "192.168.122.2")
    guest_port = int(os.environ.get("GUEST_PORT", str(DEFAULT_GUEST_PORT)))
    token = os.environ.get("RVMC_AGENT_TOKEN") or os.environ.get("RVMC_AGENT_TCP_TOKEN")
    lanes = int(os.environ.get("LANES", "1"))
    h = TcpHelper(sock, guest_host, guest_port=guest_port, token=token or None, lanes=lanes).start()
    print(
        f"tcp helper: AF_UNIX {sock}  <->  TCP {guest_host}:{guest_port} "
        f"({lanes} lane(s), auth={'on' if token else 'off'})"
    )
    print("capture exclusion:", h.register_capture_exclusion())
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        h.stop()


if __name__ == "__main__":
    serve()
