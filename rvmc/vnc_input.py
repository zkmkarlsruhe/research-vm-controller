"""Out-of-band absolute pointer + click over the guest's VNC (RFB) socket.

WHY out-of-band. Driving a period GUI through the in-guest agent is fragile (a
classic-Mac cooperative launch modal wedges the agent; the guest may be mid-boot or
blind). The host CAN see (QMP screendump) and CAN point (this module) with **no guest
cooperation** — so a see-act-verify loop works even when the guest agent is stuck. And
crucially (proven 2026-07-26 on a classic Mac OS 9 bench): with the USB Tablet INIT installed,
the **VNC PointerEvent path drives the OS 9 cursor 1:1**, while qemu HMP
``input-send-event abs`` does NOT. So absolute pointing MUST ride the real RFB pointer
channel — which is exactly this module.

Minimal RFB 3.x client: version + security(None) handshake, ClientInit, read ServerInit
for the framebuffer size, then send ``PointerEvent`` messages (§7.5.5). No third-party
dep (twisted/vncdotool) — the qemu VNC is local, unauthenticated (bound 127.0.0.1), and
we only ever send pointer events. Coordinates are screen pixels (RFB PointerEvent x/y are
framebuffer coordinates), so a caller targets from a screendump 1:1.
"""

from __future__ import annotations

import socket
import struct
import time

# RFB PointerEvent button mask bits (§7.5.5): bit0 = left button.
_BTN_LEFT = 1
_MSG_POINTER = 5  # client-to-server message type


class VncError(RuntimeError):
    pass


class RfbPointer:
    """A short-lived RFB connection used only to move the pointer + click.

    Open per action (connect → handshake → send → close). The qemu VNC accepts many
    concurrent viewers, so this never disturbs a human's noVNC session.
    """

    def __init__(self, host: str, port: int | str, timeout: float = 8.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self.width = 0
        self.height = 0

    # -- handshake ---------------------------------------------------------
    def __enter__(self) -> RfbPointer:
        self._connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _recvn(self, n: int) -> bytes:
        assert self._sock is not None
        buf = b""
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise VncError(f"VNC connection closed mid-read ({len(buf)}/{n} bytes)")
            buf += chunk
        return buf

    def _connect(self) -> None:
        if self.host == "unix_socket":  # ("unix_socket", path): a q800 instance's vnc.sock
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            try:
                s.connect(str(self.port))
            except OSError:
                s.close()
                raise
        else:
            s = socket.create_connection((self.host, int(self.port)), timeout=self.timeout)
        s.settimeout(self.timeout)
        self._sock = s
        # ProtocolVersion: server sends "RFB 003.00N\n"; echo the same (cap at 3.8).
        server_ver = self._recvn(12)
        if not server_ver.startswith(b"RFB "):
            raise VncError(f"not an RFB server (got {server_ver!r})")
        ver = b"RFB 003.008\n" if server_ver >= b"RFB 003.008\n" else server_ver
        s.sendall(ver)
        # Security handshake differs by version.
        if ver >= b"RFB 003.007\n":
            n = self._recvn(1)[0]
            if n == 0:
                self._read_fail_reason()
                raise VncError("VNC server offered no security types")
            types = self._recvn(n)
            if 1 not in types:  # 1 = None (no auth) — our local qemu VNC
                raise VncError(
                    f"VNC server requires auth (security types {list(types)}); "
                    "this pointer path only supports the unauthenticated local socket"
                )
            s.sendall(bytes([1]))
            # 3.8+: server returns a SecurityResult even for None.
            if ver >= b"RFB 003.008\n" and struct.unpack(">I", self._recvn(4))[0] != 0:
                self._read_fail_reason()
                raise VncError("VNC security handshake failed")
        else:  # 3.3: server dictates a single 32-bit security type
            sec = struct.unpack(">I", self._recvn(4))[0]
            if sec != 1:
                raise VncError(f"VNC 3.3 server requires security type {sec} (need 1/None)")
        # ClientInit (shared-flag=1 so we don't kick other viewers) → ServerInit.
        s.sendall(b"\x01")
        hdr = self._recvn(24)
        self.width, self.height = struct.unpack(">HH", hdr[:4])
        name_len = struct.unpack(">I", hdr[20:24])[0]
        if name_len:
            self._recvn(name_len)  # drain the desktop name
        # Announce ourselves as an active client. qemu (and most RFB servers) gate
        # CLIENT INPUT — PointerEvent included — on the client having sent SetEncodings
        # + a FramebufferUpdateRequest; a fresh connection that only sends a PointerEvent
        # is silently ignored (verified: held-open moved the cursor, reconnect-per-move
        # did nothing until these were added). We never read the resulting framebuffer.
        # SetEncodings(§7.5.2): message-type 2, padding, count, then Raw(0).
        s.sendall(struct.pack(">BxHi", 2, 1, 0))
        # FramebufferUpdateRequest(§7.5.3): type 3, incremental=0, x,y,w,h = full screen.
        s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, self.width, self.height))

    def _read_fail_reason(self) -> None:
        try:
            ln = struct.unpack(">I", self._recvn(4))[0]
            self._recvn(ln)
        except Exception:
            pass

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._finish()
                self._sock.close()
            finally:
                self._sock = None

    def _finish(self, limit: float = 2.0) -> None:
        """Half-close, then read until the server closes, before the socket is closed.

        Closing with the requested framebuffer update still unread makes the kernel send
        RST instead of FIN. qemu's VNC checks HUP/ERR before IN (``vnc_client_io``) and
        then disconnects without reading what is left, so every PointerEvent its main
        loop had not read yet was lost: on a busy Mac OS 9 guest whole clicks vanished.
        After SHUT_WR qemu reads all our events, sees EOF and closes; draining its
        output until then keeps our own close a clean FIN."""
        assert self._sock is not None
        try:
            self._sock.shutdown(socket.SHUT_WR)
            self._sock.settimeout(0.5)
            deadline = time.monotonic() + limit
            while time.monotonic() < deadline and self._sock.recv(65536):
                pass
        except OSError:
            pass  # server already gone / timeout: nothing left to protect

    # -- pointer -----------------------------------------------------------
    def _pointer(self, x: int, y: int, mask: int) -> None:
        if self._sock is None:
            raise VncError("not connected")
        x = max(0, min(x, (self.width or 0xFFFF) - 1))
        y = max(0, min(y, (self.height or 0xFFFF) - 1))
        self._sock.sendall(struct.pack(">BBHH", _MSG_POINTER, mask & 0xFF, x, y))

    def move(self, x: int, y: int) -> None:
        """Move the absolute pointer to (x, y) — no buttons.

        Sent TWICE: qemu's VNC swallows the FIRST PointerEvent on a fresh connection as a
        position baseline (verified — a lone move never landed; the second one did), so a
        one-shot connect→move→close needs the repeat. Idempotent for a held connection.
        """
        self._pointer(x, y, 0)
        self._pointer(x, y, 0)

    def click(self, x: int, y: int, *, double: bool = False, settle: float = 0.06) -> None:
        """Move to (x, y) then press+release the left button (a real click).

        A brief settle between move and press lets the guest's cursor tracking catch up
        (the tablet driver updates on the move event); without it a fast press can land
        at the previous position. ``double`` sends two press/release pairs.
        """
        self.move(x, y)
        time.sleep(settle)
        for _ in range(2 if double else 1):
            self._pointer(x, y, _BTN_LEFT)
            # A single click holds the button long enough for guests that poll the mouse
            # per frame (Director); a double click keeps short gaps or it becomes two clicks.
            time.sleep(settle if double else _CLICK_HOLD_S)
            self._pointer(x, y, 0)
            time.sleep(settle)


_CLICK_HOLD_S = 0.3


def pointer_action(
    host: str,
    port: int | str,
    x: int,
    y: int,
    *,
    click: bool = False,
    double: bool = False,
    timeout: float = 8.0,
    gain: float = 1.0,
) -> dict:
    """One-shot: connect, move (and optionally click) at (x, y), close.

    ``gain`` is the guest's own scaling of the absolute pointer around the screen centre
    (guest lands at c + gain*(p - c); Mac OS X Tiger 1.178): the sent point is divided
    back so the guest lands on framebuffer pixel (x, y).

    Returns the framebuffer size actually seen (so a caller can sanity-check the target
    was in-bounds) plus what was done.
    """
    with RfbPointer(host, port, timeout=timeout) as p:
        sx, sy = x, y
        if gain != 1.0 and p.width and p.height:
            cx, cy = p.width / 2, p.height / 2
            sx, sy = round(cx + (x - cx) / gain), round(cy + (y - cy) / gain)
        if click or double:
            p.click(sx, sy, double=double)
            did = "double_click" if double else "click"
        else:
            p.move(sx, sy)
            did = "move"
        res = {"did": did, "x": x, "y": y, "fb_width": p.width, "fb_height": p.height}
        if (sx, sy) != (x, y):
            res.update(sent_x=sx, sent_y=sy)
        return res
