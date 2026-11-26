"""RFB relay that divides a guest's absolute-pointer gain out of noVNC PointerEvents.

Mac OS X Tiger maps the usb-tablet onto ~1.178x its screen around the centre
(vmctl-core ``abs_pointer_gain``). ``pointer_action`` compensates API clicks; this relay
does the same for the browser viewer. websockify's token for such an instance points at
a per-instance unix socket served here instead of qemu's VNC; every byte is forwarded
unchanged except the x/y of client->server PointerEvents.

The client->server stream is parsed by a small state machine (messages may be split
across reads): handshake (ProtocolVersion, security type, VNC-auth response,
ClientInit), then RFB messages by type. An unknown message type switches the parser
to plain pass-through for the rest of the connection — never corrupts the stream.
"""

from __future__ import annotations

import contextlib
import os
import socket
import struct
import threading
from collections.abc import Callable
from pathlib import Path

Endpoint = tuple[str, int | str]  # ("127.0.0.1", 5901) or ("unix_socket", path)

# Fixed-length client->server messages (type -> total length).
_FIXED = {0: 20, 3: 10, 4: 8, 5: 6, 150: 10, 250: 4}


def map_point(x: int, y: int, width: int, height: int, gain: float) -> tuple[int, int]:
    """Target framebuffer pixel -> point to send so the guest lands on it (same math as
    ``vnc_input.pointer_action``), clamped to the framebuffer."""
    cx, cy = width / 2, height / 2
    sx, sy = round(cx + (x - cx) / gain), round(cy + (y - cy) / gain)
    return max(0, min(sx, width - 1)), max(0, min(sy, height - 1))


class ClientStreamRewriter:
    """Feed client->server bytes, get them back with PointerEvent x/y remapped."""

    def __init__(self, gain: float, width: int, height: int) -> None:
        self.gain, self.width, self.height = gain, width, height
        self._buf = b""
        self._state = "version"  # version | sectype | auth | init | msg | raw
        self._version = b""

    def feed(self, data: bytes) -> bytes:
        if self._state == "raw":
            return data
        self._buf += data
        out = bytearray()
        while True:
            n = self._need()
            if n is None:  # unknown message: pass the rest through untouched
                self._state = "raw"
                out += self._buf
                self._buf = b""
                break
            if len(self._buf) < n:
                break
            chunk, self._buf = self._buf[:n], self._buf[n:]
            out += self._consume(chunk)
        return bytes(out)

    def _need(self) -> int | None:
        """Bytes needed for the next complete unit (may peek a header); None = unknown."""
        st, b = self._state, self._buf
        if st == "version":
            return 12
        if st in ("sectype", "init"):
            return 1
        if st == "auth":
            return 16
        if not b:
            return 1  # wait for a type byte
        t = b[0]
        if t in _FIXED:
            return _FIXED[t]
        if t == 2:  # SetEncodings: u8, pad, u16 n, n*s32
            return 4 if len(b) < 4 else 4 + 4 * struct.unpack(">H", b[2:4])[0]
        if t == 6:  # ClientCutText: u8, 3 pad, s32 len (negative = extended clipboard)
            return 8 if len(b) < 8 else 8 + abs(struct.unpack(">i", b[4:8])[0])
        if t == 248:  # ClientFence: u8, 3 pad, u32 flags, u8 len, payload
            return 9 if len(b) < 9 else 9 + b[8]
        if t == 251:  # SetDesktopSize: u8, pad, u16 w, u16 h, u8 n, pad, n*16
            return 8 if len(b) < 8 else 8 + 16 * b[6]
        if t == 255:  # QEMU client message: u8 255, u8 subtype, ...
            if len(b) < 2:
                return 2
            if b[1] == 0:  # extended key event
                return 12
            if b[1] == 1:  # audio: u16 op (0 enable, 1 disable: 4; 2 set-format: 10)
                return 4 if len(b) < 4 else (10 if struct.unpack(">H", b[2:4])[0] == 2 else 4)
            return None
        return None

    def _consume(self, chunk: bytes) -> bytes:
        st = self._state
        if st == "version":
            self._version = chunk
            # 3.3: server dictates security (qemu local VNC: None) -> ClientInit next
            self._state = "sectype" if chunk >= b"RFB 003.007\n" else "init"
        elif st == "sectype":
            self._state = "auth" if chunk[0] == 2 else "init"
        elif st == "auth":
            self._state = "init"
        elif st == "init":
            self._state = "msg"
        elif chunk[0] == 5:
            x, y = struct.unpack(">HH", chunk[2:6])
            x, y = map_point(x, y, self.width, self.height, self.gain)
            return chunk[:2] + struct.pack(">HH", x, y)
        return chunk


def _connect(ep: Endpoint) -> socket.socket:
    if ep[0] == "unix_socket":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(str(ep[1]))
        return s
    return socket.create_connection((ep[0], int(ep[1])))


def _pump(src: socket.socket, dst: socket.socket, rewrite=None) -> None:
    try:
        while data := src.recv(65536):
            dst.sendall(rewrite(data) if rewrite else data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)


class GainRelay:
    """One listening unix socket per instance; each accepted connection is relayed to
    the instance's current VNC endpoint with PointerEvents remapped."""

    def __init__(
        self,
        path: Path,
        upstream: Endpoint,
        gain: float,
        fb_size: Callable[[Endpoint], tuple[int, int]],
    ) -> None:
        self.path, self.upstream, self.gain, self._fb_size = path, upstream, gain, fb_size
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(path))
        os.chmod(path, 0o600)
        self._srv.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                cli, _ = self._srv.accept()
            except OSError:
                return  # closed
            threading.Thread(target=self._serve, args=(cli,), daemon=True).start()

    def _serve(self, cli: socket.socket) -> None:
        try:
            # ponytail: size read once per viewer connection; a guest resolution change
            # mid-session keeps the old centre until the viewer reconnects (Tiger is fixed).
            w, h = self._fb_size(self.upstream)
            up = _connect(self.upstream)
        except Exception:
            cli.close()
            return
        rw = ClientStreamRewriter(self.gain, w, h)
        threading.Thread(target=_pump, args=(up, cli), daemon=True).start()
        _pump(cli, up, rw.feed)
        for s in (cli, up):
            s.close()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._srv.close()
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()
