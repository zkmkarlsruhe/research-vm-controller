"""A click must survive a VNC server whose main loop is busy when the client closes.

The fake server behaves like qemu's ``vnc_client_io``: after a delay it polls the client socket and, if
HUP/ERR is set, disconnects without reading. A client that closed with the framebuffer update unread sent
RST, so the press/release were never read (a Mac OS 9 work: clicks ignored)."""

from __future__ import annotations

import contextlib
import select
import socket
import struct
import threading
import time

from rvmc.vnc_input import pointer_action


def _qemu_like_server(srv: socket.socket, result: dict) -> None:
    c, _ = srv.accept()
    c.sendall(b"RFB 003.008\n")
    c.recv(12)
    c.sendall(bytes([1, 1]))
    c.recv(1)
    c.sendall(struct.pack(">I", 0))
    c.recv(1)  # ClientInit
    c.sendall(struct.pack(">HH", 640, 480) + b"\x00" * 16 + struct.pack(">I", 0))
    got = b""
    while len(got) < 8 + 10:  # SetEncodings + FramebufferUpdateRequest
        got += c.recv(64)
    c.setblocking(False)
    # the full-screen update the request asked for, more than the client's socket buffer
    with contextlib.suppress(BlockingIOError):
        c.sendall(b"\x00" * 3_000_000)
    c.setblocking(True)
    time.sleep(1.0)  # main loop busy (TCG holds the lock) while the client finishes and closes
    p = select.poll()
    p.register(c, select.POLLIN | select.POLLHUP | select.POLLERR)
    ev = p.poll(1000)[0][1]
    if ev & (select.POLLHUP | select.POLLERR):
        result["dropped"] = True  # qemu: vnc_disconnect_start() without reading
    else:
        c.settimeout(2)
        while True:
            try:
                b = c.recv(4096)
            except OSError:
                break
            if not b:
                break
            got += b
    result["events"] = [struct.unpack(">BBHH", got[i : i + 6]) for i in range(18, len(got) - 5, 6)]
    c.close()


def test_click_reaches_a_busy_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    result: dict = {}
    t = threading.Thread(target=_qemu_like_server, args=(srv, result))
    t.start()
    res = pointer_action("127.0.0.1", srv.getsockname()[1], 100, 200, click=True)
    t.join(10)
    srv.close()
    assert res["did"] == "click"
    assert not result.get("dropped")
    assert result["events"] == [
        (5, 0, 100, 200),
        (5, 0, 100, 200),
        (5, 1, 100, 200),
        (5, 0, 100, 200),
    ]
