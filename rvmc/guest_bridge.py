"""Host side of the in-guest agent bridge (research/15, multi-lane pool research/56).

Talks JSON-RPC (newline-delimited, the same framing as the exhibition host_mcp.py)
to the in-guest `rvmc_agent` over **host-only virtio-serial channels** — unix sockets
libvirt binds at `<state>/agent-sock/<domain>[.<lane>].sock`. The guest opens the
matching vioser ports `de.zkm.rvmc.agent.0/.1/.2/...`. No network, no listener the
artwork can see.

MULTI-LANE POOL (research/56): one channel saturated → the others stay free. The
channel is a POOL of independent single-client vioser lanes (count = ``DEFAULT_AGENT_LANES``,
raised via env ``AGENT_LANES``), addressed by index. **The default is 1**: >2 vioser ports
destabilise the modern virtio-win driver (win10/11), so the multi-lane pool is opt-in until
that is resolved — widen it per-OS once the driver issue is fixed. Lane roles when widened:

  - .0  control  — cheap/frequent: guest_status, polls. Must stay responsive.
  - .1  drive    — fast/high-rate input/observe: send_keys, pointer, screenshot
                   (the AutoIt install wizard-walk flood).
  - .2..N-1 worker pool — everything heavy/slow: eventlog/log/file scans, run_shell,
                   python/exec, installer, registry, kill — and any UNKNOWN tool.
                   These are dispatched across the worker lanes round-robin (LRU) by a
                   small thread-safe pool picker, so N concurrent heavy calls spread
                   over distinct worker lanes instead of queueing on one.

Independent single-client lanes + a PER-LANE lock (not a per-VM global lock) mean a
sustained drive flood no longer head-of-line blocks a bulk eventlog read, and several
heavy calls run truly in parallel across the worker pool. Back-compat: if a chosen
lane socket is absent (old single-channel golden) the caller falls back to lane .0 —
everything still works single-lane.
"""

from __future__ import annotations

import base64
import errno
import itertools
import json
import os
import socket
import threading
import time
from pathlib import Path


class GuestAgentError(RuntimeError):
    pass


class GuestProtocolError(GuestAgentError):
    """The in-guest agent speaks a wire protocol this host cannot drive."""


class GuestTransportError(GuestAgentError):
    """The TRANSPORT to the agent failed (connect/read/timeout) — distinct from a tool-level
    error (the tool ran and returned isError). ``reached_guest`` says whether the request
    definitely never reached the guest (connect failure) vs may have been executing when the
    reply was lost (read/timeout). A caller can safely re-issue ANY tool when the guest was
    NOT reached; when it WAS (or may have been), only idempotent reads / calls carrying a
    ``client_req_id`` the agent has already ANSWERED are safe to re-issue."""

    def __init__(self, *args, reached_guest: bool = True) -> None:
        super().__init__(*args)
        self.reached_guest = reached_guest


# --- wire-protocol handshake (host side) --------------------------------------
# The host owns the rvmc wire-contract version. Agents >= 0.4.0 emit `rvmcProtocol` from
# `initialize`; the host reads it and gates compatibility. HOST_PROTOCOL is what this host
# speaks; HOST_MIN_AGENT_PROTOCOL is the oldest agent protocol it will drive. Legacy agents
# (pre-0.4.0, no `rvmcProtocol` field) report protocol 0 and are TOLERATED — the wire is
# byte-identical, so a new host must not break an un-rebaked fleet (migration discipline).
# Raise HOST_MIN_AGENT_PROTOCOL above 0 only once every golden is rebaked past that floor.
HOST_PROTOCOL = 1
HOST_MIN_AGENT_PROTOCOL = 0
# Per-endpoint memo of the last handshake so guest_call needn't re-initialize every RPC.
_HANDSHAKE_CACHE: dict = {}
_HANDSHAKE_LOCK = threading.Lock()


# --- lane routing (research/56 pool) ------------------------------------------
# Pool layout: .0 control, .1 drive, .2..N-1 worker pool. N = AGENT_LANES (default 1).
# Must match vmctl_core.clone.AGENT_LANES (how many channels the domain XML emits) and
# rvmc_agent's served ports. A larger host N than the guest exposes is harmless: a
# missing worker lane socket falls back to .0 at connect time (resolve_lane_endpoint).
#
# DEFAULT capped at 1 (lane .0 only): exposing >2 virtio-serial ports
# WEDGES the modern virtio-win driver (win11/win10) — a read_file reply on any lane
# stalls once the guest serves 3+ ports concurrently, so portal PULL timed out there
# (verified 2026-07-18: win11 pull fails at 8 ports, works byte-identical at 1; still timed out at 2).
# winxp/win7 (older driver) and Linux tolerate 8, but 2 is fine for them too. Raise via
# env AGENT_LANES only on hosts with no modern-Windows goldens.
LANE_CONTROL = 0
LANE_DRIVE = 1
WORKER_BASE = 2  # first worker-pool lane index

DEFAULT_AGENT_LANES = 1


def _agent_lanes() -> int:
    """Configured pool size (env AGENT_LANES, default 8, floored at 1). Kept in sync
    with vmctl_core.clone so host routing and emitted channels agree."""
    try:
        return max(1, int(os.environ.get("AGENT_LANES", DEFAULT_AGENT_LANES)))
    except (TypeError, ValueError):
        return DEFAULT_AGENT_LANES


# Tools pinned to the control/drive lanes. Everything NOT listed here (heavy categories
# AND unknown tools) goes to the worker pool round-robin. Keep in sync with the guest
# tool set (rvmc_agent.TOOLS).
CONTROL_TOOLS = frozenset(
    {
        # cheap, frequent — status/polls; must stay responsive
        "system_info",
        "list_processes",
        "list_resolutions",
    }
)
DRIVE_TOOLS = frozenset(
    {
        # fast, high-rate input/observe — the AutoIt/screenshot flood
        "send_keys",
        "click",
        "pixel",
        "screenshot",
        "list_windows",
        "window_action",
        "install_from_cd",  # the installer wizard-walk IS the drive flood
    }
)
# File-transfer RPCs are pinned to the CONTROL lane (.0), NOT the worker pool. A large
# read_file reply (base64, up to the chunk size) wedges a vioser WORKER lane (.2+) — the
# reply stalls and desyncs the connect-per-RPC lane — whereas lane .0 carries it cleanly
# (verified 2026-07-18: single-lane goldens winxp/win7 pull multi-MB fine because file I/O
# .0-falls-back, while the multi-lane win11/debian goldens timed out on worker lanes). Pin
# the whole chunked-transfer family to .0 so every golden takes the proven path. A big
# transfer briefly shares .0 with status polls; correctness beats that responsiveness here.
FILE_TOOLS = frozenset({"read_file", "write_file", "delete_file"})

# Heavy categories (eventlog/log/shell/exec/installer/registry/...) are intentionally
# NOT enumerated for pinning — they (and any unknown tool) fall through to the worker pool.


# --- worker-pool picker (thread-safe round-robin / LRU) -----------------------
# One rotating counter per base socket so concurrent heavy calls to the same VM spread
# across distinct worker lanes (.2..N-1). Round-robin == least-recently-used for a pure
# rotation. The per-lane connect lock still serialises same-lane callers; this only
# decides WHICH worker lane a heavy call targets.
_POOL_CURSORS: dict[str, itertools.count] = {}
_POOL_GUARD = threading.Lock()


def _next_worker_lane(base_sock, lanes: int) -> int:
    """Pick the next worker-pool lane index (.2..N-1) for `base_sock`, round-robin.
    Falls back to LANE_DRIVE-style behaviour only if the pool is empty (lanes<=2)."""
    n_workers = max(0, lanes - WORKER_BASE)
    if n_workers <= 0:
        return LANE_CONTROL  # no worker pool configured -> .0 (will also .0-fallback)
    key = str(base_sock)
    with _POOL_GUARD:
        cur = _POOL_CURSORS.get(key)
        if cur is None:
            cur = _POOL_CURSORS[key] = itertools.count()
        i = next(cur)
    return WORKER_BASE + (i % n_workers)


def lane_for_tool(tool: str, *, base_sock=None, lanes: int | None = None) -> int:
    """Which pool lane a guest tool routes to. control->.0, drive->.1, everything else
    (heavy + unknown) -> a worker lane (.2..N-1) chosen round-robin. `base_sock` scopes
    the round-robin per VM; omit it for a stable (non-rotating) probe of the category.

    Any lane index the configured pool is too small to provide collapses to .0, so an
    AGENT_LANES=1 host (or an old single-channel golden) routes everything to lane .0.
    (resolve_lane_endpoint ALSO .0-falls-back at connect time if a lane socket is
    missing, covering a host pool wider than the guest actually exposes.)"""
    if lanes is None:
        lanes = _agent_lanes()
    if tool in CONTROL_TOOLS or tool in FILE_TOOLS:
        return LANE_CONTROL
    if tool in DRIVE_TOOLS:
        return LANE_DRIVE if lanes > LANE_DRIVE else LANE_CONTROL
    if base_sock is None:
        return WORKER_BASE if lanes > WORKER_BASE else LANE_CONTROL
    return _next_worker_lane(base_sock, lanes)


def lane_sock_path(base_sock, lane: int):
    """Per-lane socket path for a base `<domain>.sock`. Lane 0 keeps the bare
    `<domain>.sock` (back-compat with single-channel goldens); lanes 1+ get
    `<domain>.<lane>.sock`. Returns a Path."""
    p = Path(str(base_sock))
    if lane == 0:
        return p
    # <domain>.sock -> <domain>.<lane>.sock
    return p.with_suffix(f".{lane}.sock") if p.suffix == ".sock" else Path(str(p) + f".{lane}.sock")


def resolve_lane_endpoint(base_sock, tool: str):
    """Pick the lane socket for `tool` (control/drive pinned, heavy -> worker pool
    round-robin), falling back to lane .0 if the chosen lane socket is absent (old
    single-channel golden, or a host pool wider than the guest exposes). Returns the
    socket path to connect to."""
    lane = lane_for_tool(tool, base_sock=base_sock)
    cand = lane_sock_path(base_sock, lane)
    if lane != 0 and not cand.exists():
        return Path(str(base_sock))  # fall back to the single legacy lane
    return cand


# The libvirt virtio-serial channel socket accepts only ONE client at a time, so
# concurrent guest calls (e.g. the log viewer polling several sources at once, plus
# screenshots/polls) collide on connect() with EAGAIN ("Resource temporarily
# unavailable") — the intermittent "cannot reach guest agent". We serialize calls
# per-endpoint AND retry the connect while the channel is busy or the guest hasn't
# opened its port yet.
_ENDPOINT_LOCKS: dict[str, threading.Lock] = {}
_ENDPOINT_LOCKS_GUARD = threading.Lock()
_RETRYABLE = {errno.EAGAIN, errno.EWOULDBLOCK, errno.EBUSY, errno.ECONNREFUSED}


def _lock_for(endpoint) -> threading.Lock:
    key = str(endpoint)
    with _ENDPOINT_LOCKS_GUARD:
        lk = _ENDPOINT_LOCKS.get(key)
        if lk is None:
            lk = _ENDPOINT_LOCKS[key] = threading.Lock()
        return lk


def _connect(endpoint, timeout: float):
    """endpoint = unix socket path (str/Path, vioser channel) OR (host, port) tuple (TCP
    over the guest NIC, for guests without the virtio-serial driver, e.g. pristine XP)."""
    if isinstance(endpoint, tuple):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(endpoint)
        return s
    p = str(endpoint)
    if not Path(p).exists():
        raise GuestAgentError("agent channel socket missing (VM has no agentbox / not running)")
    deadline = time.monotonic() + timeout
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(p)
            return s
        except OSError as e:
            s.close()
            if e.errno in _RETRYABLE and time.monotonic() < deadline:
                time.sleep(0.2)  # channel busy / guest not ready — back off and retry
                continue
            raise


def guest_rpc(
    endpoint,
    method: str,
    params: dict | None = None,
    timeout: float = 30.0,
    *,
    client_req_id: str | None = None,
) -> dict:
    # Serialize PER-ENDPOINT (= per-lane: each lane is a distinct socket path → a
    # distinct lock): the vioser channel is single-client, so two concurrent callers on
    # the SAME lane would race on connect() and one gets EAGAIN. Different lanes have
    # different endpoints → different locks → no cross-lane head-of-line blocking.
    with _lock_for(endpoint):
        try:
            s = _connect(endpoint, timeout)
        except (TimeoutError, FileNotFoundError, ConnectionRefusedError, OSError) as e:
            # connect failed => the request definitely never reached the guest.
            raise GuestTransportError(f"cannot reach guest agent: {e}", reached_guest=False) from e
        try:
            frame: dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
            # A stable idempotency key (top-level, sibling to method/params) — the agent caches
            # id->response under it (dedup LRU), so a mutation re-issued after a transport switch
            # returns the cached result instead of double-executing. Absent => legacy behaviour.
            if client_req_id is not None:
                frame["client_req_id"] = client_req_id
            f = s.makefile("rwb")
            f.write((json.dumps(frame) + "\n").encode())
            f.flush()
            line = f.readline()
            if not line:
                raise GuestTransportError(
                    "guest agent gave no response (agent not running in guest?)"
                )
            return json.loads(line)
        except TimeoutError:
            raise GuestTransportError(
                "guest agent timed out (agent not running in guest?)"
            ) from None
        except (ConnectionResetError, BrokenPipeError, OSError) as e:
            # A connection reset / broken pipe (or any I/O error) AFTER connect — the channel
            # dropped mid-RPC. Surface it as a GuestTransportError like the timeout above, so
            # guest_call's loop falls to the outbound poll rung instead of leaking a raw OSError
            # the callers don't handle uniformly. Post-connect => ambiguous whether the guest
            # ran it (reached_guest=True; re-issued only for reads / dedup-capable tiers).
            raise GuestTransportError(
                f"guest agent connection dropped mid-RPC: {e}", reached_guest=True
            ) from e
        finally:
            s.close()


def guest_call(
    sock_path: str | Path | tuple[str, int],
    tool: str,
    *,
    rpc_timeout: float = 30.0,
    client_req_id: str | None = None,
    **args,
) -> dict:
    """Call a guest tool; unwrap the MCP-shaped result.

    `sock_path` is the base lane-.0 socket path (or a (host, port) TCP tuple); the tool
    is routed to its purpose lane and connected on that lane's socket (falling back to
    .0 if the lane socket is absent). `rpc_timeout` is the transport deadline (named so
    it can't clash with a tool's own `timeout` argument, e.g. run_shell). Returns
    {"image_b64":.., "mime":..} for image tools, a parsed dict/text under
    {"result": ...} otherwise. Raises GuestAgentError.
    """
    endpoint = sock_path if isinstance(sock_path, tuple) else resolve_lane_endpoint(sock_path, tool)
    r = guest_rpc(
        endpoint,
        "tools/call",
        {"name": tool, "arguments": args},
        timeout=rpc_timeout,
        client_req_id=client_req_id,
    )
    if "error" in r:
        msg = r["error"].get("message", "rpc error")
        # The legacy-TCP tcp_helper synthesizes TRANSPORT failures as JSON-RPC errors prefixed
        # "tcp helper:" (it could not reach / got no line from the guest's TCP agent). Surface
        # those as GuestTransportError so guest_call's loop falls to the OUTBOUND poll rung
        # instead of raising a tool error the rung's `except GuestTransportError` can't catch.
        # "cannot reach guest" = the guest connect FAILED => the call definitely never executed
        # (reached_guest=False, always safe to re-issue); a post-connect no-response / I/O error
        # is ambiguous (reached_guest=True, re-issued only for reads or dedup-capable tiers).
        if msg.startswith("tcp helper:"):
            raise GuestTransportError(msg, reached_guest="cannot reach guest" not in msg)
        raise GuestAgentError(msg)
    return unwrap_tool_result(r.get("result", {}))


def unwrap_tool_result(res: dict) -> dict:
    """Unwrap an MCP ``tools/call`` ``result`` object (``{content, isError}``) into the host
    shape: ``{"image_b64":.., "mime":..}`` for an image tool, else ``{"result": parsed-dict-
    or-text}``. Raises GuestAgentError on a tool-level ``isError``. Shared by the vioser/TCP
    path (:func:`guest_call`) and the outbound-poll rung — both receive the same object (the
    guest poll client posts ``response["result"]``), so a poll fallback returns identically."""
    if res.get("isError"):
        msg = (res.get("content") or [{}])[0].get("text", "guest tool error")
        raise GuestAgentError(msg)
    content = res.get("content") or []
    if content and content[0].get("type") == "image":
        return {"image_b64": content[0]["data"], "mime": content[0].get("mimeType", "image/bmp")}
    text = content[0].get("text", "") if content else ""
    try:
        return {"result": json.loads(text)}
    except (ValueError, TypeError):
        return {"result": text}


def guest_handshake(sock_path, *, rpc_timeout: float = 10.0, force: bool = False) -> dict:
    """Initialize + version/protocol gate for the agent behind ``sock_path``.

    Does ONE ``initialize`` RPC on the control lane and records the agent's version +
    ``rvmcProtocol``, with a ``compat`` verdict. Cached per endpoint (the agent is
    stateless, so we needn't re-handshake every call); ``force=True`` refreshes it (e.g.
    after a transport failover). Never raises on a *reachable but legacy* agent — only
    ``GuestProtocolError`` when the agent's protocol is below ``HOST_MIN_AGENT_PROTOCOL``.
    Returns ``{agent_version, protocol, host_protocol, compat, message}`` where compat is
    ``ok`` | ``legacy`` | ``newer``.
    """
    endpoint = (
        sock_path
        if isinstance(sock_path, tuple)
        else resolve_lane_endpoint(sock_path, "system_info")  # control lane .0
    )
    if not force:
        with _HANDSHAKE_LOCK:
            cached = _HANDSHAKE_CACHE.get(endpoint)
        if cached is not None:
            return cached
    r = guest_rpc(endpoint, "initialize", {"protocolVersion": "2024-11-05"}, timeout=rpc_timeout)
    if "error" in r:
        raise GuestAgentError(r["error"].get("message", "initialize failed"))
    res = r.get("result", {})
    info = res.get("serverInfo", {})
    proto = res.get("rvmcProtocol", info.get("rvmcProtocol"))
    version = info.get("version", "?")
    if proto is None:
        proto_num, compat = 0, "legacy"
        message = (
            f"agent {version} predates the handshake (no rvmcProtocol); driving in "
            "compat mode (wire byte-identical)"
        )
    else:
        proto_num = int(proto)
        if proto_num < HOST_MIN_AGENT_PROTOCOL:
            raise GuestProtocolError(
                f"agent protocol {proto_num} < host minimum {HOST_MIN_AGENT_PROTOCOL} "
                f"(agent {version}); rebake this golden"
            )
        if proto_num > HOST_PROTOCOL:
            compat = "newer"
            message = (
                f"agent protocol {proto_num} newer than host {HOST_PROTOCOL} "
                f"(agent {version}); driving forward-compat"
            )
        else:
            compat, message = "ok", f"agent {version} protocol {proto_num}"
    out = {
        "agent_version": version,
        "protocol": proto_num,
        "host_protocol": HOST_PROTOCOL,
        "compat": compat,
        "message": message,
    }
    with _HANDSHAKE_LOCK:
        _HANDSHAKE_CACHE[endpoint] = out
    return out


def forget_handshake(sock_path) -> None:
    """Drop the cached handshake for an endpoint (call on transport failover / VM restart)."""
    endpoint = (
        sock_path
        if isinstance(sock_path, tuple)
        else resolve_lane_endpoint(sock_path, "system_info")
    )
    with _HANDSHAKE_LOCK:
        _HANDSHAKE_CACHE.pop(endpoint, None)


def guest_screenshot_png_bytes(
    sock_path: str | Path, rpc_timeout: float = 30.0
) -> tuple[bytes, str]:
    r = guest_call(sock_path, "screenshot", rpc_timeout=rpc_timeout)
    if "image_b64" not in r:
        raise GuestAgentError("no image returned")
    return base64.b64decode(r["image_b64"]), r.get("mime", "image/bmp")


# ============================================================================
# === Mac OS 9 agent transport (research/64) — SEPARATE from the vioser path ==
# The classic Mac OS 9 guest agent is NOT a vioser channel and does NOT speak the
# MCP/JSON-RPC framing above. It is a faceless MacPython 2.3.3 app that listens for
# PLAIN HTTP JSON-RPC over the libvirt NAT:
#
#   POST http://<guest_ip>:9610/rpc   body {"name": T, "arguments": A}
#       -> {"ok": true,  "result": <tool JSON>}
#       -> {"ok": false, "error":  <message>}
#   :9611 is the ctl failsafe agent (same contract; read_file/exec only).
#
# This lives in its own function so the x86 guest_call() above is byte-for-byte
# unchanged — only the mac9 branch in the controller reaches this.
import urllib.request  # noqa: E402

MAC9_AGENT_PORT = 9610
MAC9_CTL_PORT = 9611


def mac9_guest_call(
    host: str, tool: str, *, port: int = MAC9_AGENT_PORT, rpc_timeout: float = 20.0, **args
) -> dict:
    """POST one tool call to the Mac OS 9 faceless agent's HTTP /rpc endpoint and
    return the unwrapped result as ``{"result": <tool JSON>}`` (matching the shape
    the vioser ``guest_call`` returns, so callers/modules can treat both alike).

    Raises GuestAgentError on transport failure or ``{"ok": false}``.
    """
    url = f"http://{host}:{int(port)}/rpc"
    body = json.dumps({"name": tool, "arguments": args}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=rpc_timeout) as resp:
            raw = resp.read()
    except Exception as e:
        # TRANSPORT failure (connect/timeout) — uniform with the NDJSON path so the control
        # loop can fall through to the poll rung. Not reached => safe to re-issue.
        raise GuestTransportError(
            f"cannot reach mac9 agent at {url}: {e}", reached_guest=False
        ) from e
    try:
        r = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise GuestTransportError(f"mac9 agent gave non-JSON response: {e}") from e
    if not r.get("ok"):
        raise GuestAgentError(r.get("error") or "mac9 tool error")
    # The full RvmcMainApp wraps tool output as {"ok":true,"result":<payload>}. The
    # boot core, however, answers ping/system_info with a FLAT envelope (the info
    # fields sit at the top level next to "ok", with no "result" key). Surface that
    # flat payload as the result so guest_status() shows real info, not null.
    if "result" in r:
        return {"result": r["result"]}
    flat = dict(r)
    flat.pop("ok", None)
    return {"result": flat}


# ---- mac9 screenshot: paged BMP over HTTP -> PNG ---------------------------
# The hypervisor `virsh screenshot` 409s on the screamer-qemu PPC build (no libpng
# in that fork). The in-guest MacPython agent instead exposes a `screenshot` tool
# that returns the main screen as a 32-bit top-down BMP, base64-encoded and PAGED
# (a full 640x480x32 frame is ~1.6 MB base64, over OS 9's ~1.2 MB MaxBlock, so it
# is sliced into pages). Page 0 captures a fresh frame and returns its first slice
# (field `chunk`, or `image_b64` when it fits one page); pages 1..N-1 slice that
# same cached frame. Concatenating every page's base64 reconstructs the whole BMP
# stream (the agent splits on raw-byte boundaries that base64 cleanly across pages).
def mac9_screenshot_bmp(
    host: str, *, port: int = MAC9_AGENT_PORT, rpc_timeout: float = 40.0, max_pages: int = 64
) -> bytes:
    """Fetch the mac9 agent screenshot, reassemble all pages, return raw BMP bytes."""
    first = mac9_guest_call(host, "screenshot", port=port, rpc_timeout=rpc_timeout, page=0)[
        "result"
    ]
    if not isinstance(first, dict):
        raise GuestAgentError(f"mac9 screenshot: unexpected result {first!r}")
    b64_parts = [first.get("chunk") or first.get("image_b64") or ""]
    pages = int(first.get("pages") or 1)
    eof = bool(first.get("eof", pages <= 1))
    page = 1
    while not eof and page < pages and page < max_pages:
        r = mac9_guest_call(host, "screenshot", port=port, rpc_timeout=rpc_timeout, page=page)[
            "result"
        ]
        if not isinstance(r, dict):
            raise GuestAgentError(f"mac9 screenshot page {page}: bad result")
        b64_parts.append(r.get("chunk") or r.get("image_b64") or "")
        eof = bool(r.get("eof"))
        page += 1
    try:
        bmp = base64.b64decode("".join(b64_parts))
    except Exception as e:
        raise GuestAgentError(f"mac9 screenshot: base64 decode failed: {e}") from e
    if len(bmp) < 54 or bmp[:2] != b"BM":
        raise GuestAgentError(f"mac9 screenshot: reassembled data is not a BMP ({len(bmp)} bytes)")
    return bmp


def bmp_to_png(bmp: bytes) -> bytes:
    """Convert a 24/32-bit uncompressed BMP to PNG. Prefers Pillow; falls back to a
    self-contained pure-Python encoder (zlib + manual chunks) so the box needs no
    image library. The mac9 agent emits a 32-bit top-down BGRA BMP."""
    try:
        import io

        from PIL import Image  # type: ignore

        img = Image.open(io.BytesIO(bmp)).convert("RGB")
        out = io.BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()
    except Exception:
        return _bmp_to_png_minimal(bmp)


def _bmp_to_png_minimal(bmp: bytes) -> bytes:
    """Pure-Python BMP->PNG (no deps). Handles uncompressed 24/32-bit BMPs incl. the
    top-down (negative height) 32-bit BGRA frame the mac9 agent produces. Emits a
    truecolor (RGB, 8-bit) PNG."""
    import struct
    import zlib

    if len(bmp) < 54 or bmp[:2] != b"BM":
        raise ValueError("not a BMP")
    pixel_off = struct.unpack_from("<I", bmp, 10)[0]
    hdr_size = struct.unpack_from("<I", bmp, 14)[0]
    width = struct.unpack_from("<i", bmp, 18)[0]
    height_raw = struct.unpack_from("<i", bmp, 22)[0]
    bpp = struct.unpack_from("<H", bmp, 28)[0]
    compression = struct.unpack_from("<I", bmp, 30)[0]
    if compression not in (0, 3):  # BI_RGB / BI_BITFIELDS
        raise ValueError(f"unsupported BMP compression {compression}")
    if bpp not in (24, 32):
        raise ValueError(f"unsupported BMP bpp {bpp}")
    top_down = height_raw < 0
    height = abs(height_raw)
    bytes_pp = bpp // 8
    # BMP rows are padded to a 4-byte boundary (no-op for 32bpp).
    row_stride = ((width * bytes_pp + 3) // 4) * 4

    # Build raw RGB scanlines, each prefixed with a 0 filter byte (PNG filter: none).
    raw = bytearray()
    for y in range(height):
        # PNG is always top-to-bottom; map to the right BMP source row.
        src_y = y if top_down else (height - 1 - y)
        base = pixel_off + src_y * row_stride
        raw.append(0)
        line = bmp[base : base + width * bytes_pp]
        # BMP stores BGR(A); emit RGB.
        for x in range(width):
            px = x * bytes_pp
            b = line[px]
            g = line[px + 1]
            r = line[px + 2]
            raw.append(r)
            raw.append(g)
            raw.append(b)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit, color type 2 (RGB)
    idat = zlib.compress(bytes(raw), 6)
    _ = hdr_size  # parsed for clarity; not otherwise needed
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
