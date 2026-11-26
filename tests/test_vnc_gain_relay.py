"""noVNC gain relay: client->server RFB parser remaps only PointerEvent x/y, byte-exact
otherwise, across arbitrary read splits."""

from __future__ import annotations

import socket
import struct
import threading

from rvmc.vnc_gain_relay import ClientStreamRewriter, GainRelay, map_point

HANDSHAKE_38 = b"RFB 003.008\n" + b"\x01" + b"\x01"  # version, sec None, ClientInit shared
MSGS = b"".join(
    [
        b"\x00" + b"\x00" * 19,  # SetPixelFormat
        struct.pack(">BxHiii", 2, 3, 0, -223, -258),  # SetEncodings n=3
        struct.pack(">BBHHHH", 3, 0, 0, 0, 800, 600),  # FramebufferUpdateRequest
        struct.pack(">BBxxI", 4, 1, 0x61),  # KeyEvent
        struct.pack(">BBBBI", 255, 0, 0, 1, 0x1E) + b"\x00\x00\x00\x1e",  # QEMU ext key
        struct.pack(">BxxxI", 248, 0) + b"\x02" + b"ab",  # ClientFence len 2
        struct.pack(">Bxxxi", 6, 5) + b"hello",  # ClientCutText
        struct.pack(">BBHH", 5, 1, 778, 121),  # PointerEvent (remapped)
        struct.pack(">BBHHBx", 251, 0, 800, 600, 1) + b"\x00" * 16,  # SetDesktopSize n=1
        struct.pack(">BBH", 255, 1, 0),  # QEMU audio enable
        struct.pack(">BBHH", 5, 0, 400, 300),  # PointerEvent at centre
    ]
)


def _expected(stream: bytes) -> bytes:
    return stream.replace(
        struct.pack(">BBHH", 5, 1, 778, 121), struct.pack(">BBHH", 5, 1, 721, 148)
    )


def test_map_point_matches_pointer_action_and_clamps():
    assert map_point(778, 121, 800, 600, 1.178) == (721, 148)
    assert map_point(400, 300, 800, 600, 1.178) == (400, 300)
    assert map_point(0, 0, 800, 600, 0.5) == (0, 0)  # clamped
    assert map_point(799, 599, 800, 600, 0.5) == (799, 599)


def test_whole_stream_rewrites_only_pointer_events():
    rw = ClientStreamRewriter(1.178, 800, 600)
    data = HANDSHAKE_38 + MSGS
    assert rw.feed(data) == _expected(data)


def test_byte_by_byte_split_is_identical():
    data = HANDSHAKE_38 + MSGS
    rw = ClientStreamRewriter(1.178, 800, 600)
    out = b"".join(rw.feed(data[i : i + 1]) for i in range(len(data)))
    assert out == _expected(data)


def test_uneven_splits():
    data = HANDSHAKE_38 + MSGS
    for step in (2, 3, 5, 7, 13):
        rw = ClientStreamRewriter(1.178, 800, 600)
        out = b"".join(rw.feed(data[i : i + step]) for i in range(0, len(data), step))
        assert out == _expected(data), step


def test_rfb33_and_vnc_auth_handshakes():
    ptr = struct.pack(">BBHH", 5, 0, 778, 121)
    rw = ClientStreamRewriter(1.178, 800, 600)  # 3.3: no security byte from the client
    assert rw.feed(b"RFB 003.003\n\x01" + ptr)[-6:] == struct.pack(">BBHH", 5, 0, 721, 148)
    rw = ClientStreamRewriter(1.178, 800, 600)  # 3.8 + VNC auth (type 2, 16-byte response)
    out = rw.feed(b"RFB 003.008\n\x02" + b"\x05" * 16 + b"\x01" + ptr)
    assert out[-6:] == struct.pack(">BBHH", 5, 0, 721, 148)


def test_unknown_type_passes_rest_through_untouched():
    rw = ClientStreamRewriter(1.178, 800, 600)
    tail = b"\x99junk" + struct.pack(">BBHH", 5, 0, 778, 121)
    assert rw.feed(HANDSHAKE_38 + tail) == HANDSHAKE_38 + tail
    assert rw.feed(b"more") == b"more"


def test_relay_forwards_both_ways_and_remaps(tmp_path):
    up_path = tmp_path / "up.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(up_path))
    srv.listen(1)
    got = []

    def upstream():
        c, _ = srv.accept()
        c.sendall(b"RFB 003.008\n")
        buf = b""
        while len(buf) < len(HANDSHAKE_38) + 6:
            buf += c.recv(100)
        got.append(buf)
        c.close()

    threading.Thread(target=upstream, daemon=True).start()
    relay = GainRelay(
        tmp_path / "r.sock", ("unix_socket", str(up_path)), 1.178, lambda ep: (800, 600)
    )
    cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cli.settimeout(5)
    cli.connect(str(relay.path))
    assert cli.recv(12) == b"RFB 003.008\n"
    cli.sendall(HANDSHAKE_38 + struct.pack(">BBHH", 5, 0, 778, 121))
    cli.recv(10)  # EOF once upstream closes
    relay.close()
    assert got == [HANDSHAKE_38 + struct.pack(">BBHH", 5, 0, 721, 148)]
