"""VA1 lane selection and image conversion for guest operations."""

from __future__ import annotations

import itertools
import os
import threading
from pathlib import Path

GUEST_EXEC_MARGIN = 15
GUEST_EXEC_MAX_TIMEOUT = 290


def exec_timeout(timeout) -> int:
    """Bound guest execution time; agentwire adds the transport grace period."""
    return max(1, min(int(timeout), GUEST_EXEC_MAX_TIMEOUT))


LANE_CONTROL = 0
LANE_DRIVE = 1
WORKER_BASE = 2  # first worker-pool lane index

DEFAULT_AGENT_LANES = 1


def _agent_lanes() -> int:
    """Configured pool size (env AGENT_LANES, default 1, floored at 1). Kept in sync
    with vmctl_core.clone so host routing and emitted channels agree."""
    try:
        return max(1, int(os.environ.get("AGENT_LANES", DEFAULT_AGENT_LANES)))
    except (TypeError, ValueError):
        return DEFAULT_AGENT_LANES


# Tools pinned to the control/drive lanes. Everything NOT listed here (heavy categories
# AND unknown tools) goes to the worker pool round-robin. Keep in sync with the guest
# VA1 catalog.
CONTROL_TOOLS = frozenset(
    {
        # cheap, frequent — liveness and metadata
        "hello",
        "ping",
        "list_processes",
        "list_resolutions",
    }
)
DRIVE_TOOLS = frozenset(
    {
        # fast, high-rate input/observe — the AutoIt/screenshot flood
        "send_keys",
        "mouse",
        "pixel",
        "screenshot",
        "list_windows",
        "window_action",
        "win.install_from_cd",  # the installer wizard-walk IS the drive flood
    }
)
# File-transfer RPCs are pinned to the CONTROL lane (.0), NOT the worker pool. A large
# read_file reply (base64, up to the chunk size) wedges a vioser WORKER lane (.2+) — the
# reply stalls and desyncs the connect-per-RPC lane — whereas lane .0 carries it cleanly
# (verified 2026-07-18: single-lane goldens winxp/win7 pull multi-MB fine because file I/O
# .0-falls-back, while the multi-lane win11/debian goldens timed out on worker lanes). Pin
# the whole chunked-transfer family to .0 so every golden takes the proven path. A big
# transfer briefly shares .0 with status polls; correctness beats that responsiveness here.
FILE_TOOLS = frozenset({"read_file", "write_file", "delete"})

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
