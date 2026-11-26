"""RFB framing for the out-of-band pointer (rvmc.vnc_input).

Drives RfbPointer against an in-memory fake socket so the wire protocol is pinned
without a live VNC: version echo, None-security handshake, ClientInit, the
SetEncodings + FramebufferUpdateRequest that make qemu process our input, and the
PointerEvent framing (double-send move + the click press/release sequence).
"""

from __future__ import annotations

import struct

import pytest

from rvmc.vnc_input import RfbPointer, VncError


class FakeSock:
    """Feeds a scripted server handshake; records everything the client sends."""

    def __init__(self, server_frames: list[bytes]) -> None:
        self._inbuf = b"".join(server_frames)
        self.sent = b""
        self.shut_wr = False

    def settimeout(self, _t: float) -> None:
        pass

    def sendall(self, b: bytes) -> None:
        self.sent += b

    def recv(self, n: int) -> bytes:
        chunk, self._inbuf = self._inbuf[:n], self._inbuf[n:]
        return chunk

    def shutdown(self, how: int) -> None:
        self.shut_wr = True

    def close(self) -> None:
        pass


def _server_handshake(width: int = 640, height: int = 480) -> list[bytes]:
    # ServerInit: width,height (2xH), 16-byte pixel-format, name-length=0.
    server_init = struct.pack(">HH", width, height) + b"\x00" * 16 + struct.pack(">I", 0)
    return [
        b"RFB 003.008\n",  # ProtocolVersion
        bytes([1]),  # number of security types
        bytes([1]),  # type 1 = None
        struct.pack(">I", 0),  # SecurityResult = OK
        server_init,
    ]


def _connect(monkeypatch, server_frames: list[bytes]) -> tuple[RfbPointer, FakeSock]:
    fake = FakeSock(server_frames)
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: fake)
    p = RfbPointer("127.0.0.1", 5900)
    p._connect()
    return p, fake


def test_handshake_reads_framebuffer_and_activates(monkeypatch):
    p, fake = _connect(monkeypatch, _server_handshake(800, 600))
    assert (p.width, p.height) == (800, 600)
    # echoed the version, selected security None (1), sent ClientInit shared-flag 1
    assert fake.sent.startswith(b"RFB 003.008\n" + bytes([1]) + b"\x01")
    # SetEncodings(type 2, count 1, Raw 0) + FramebufferUpdateRequest(type 3, full screen)
    assert struct.pack(">BxHi", 2, 1, 0) in fake.sent
    assert struct.pack(">BBHHHH", 3, 0, 0, 0, 800, 600) in fake.sent


def test_move_double_sends_pointer_event(monkeypatch):
    p, fake = _connect(monkeypatch, _server_handshake())
    fake.sent = b""  # ignore handshake bytes
    p.move(120, 90)
    # move() sends the position TWICE (qemu swallows the first on a fresh connection)
    ev = struct.pack(">BBHH", 5, 0, 120, 90)
    assert fake.sent == ev * 2


def test_click_is_move_then_press_release(monkeypatch):
    p, fake = _connect(monkeypatch, _server_handshake())
    fake.sent = b""
    p.click(300, 240, settle=0)
    at = lambda mask: struct.pack(">BBHH", 5, mask, 300, 240)  # noqa: E731
    # move (x2), then button down (mask 1), then up (mask 0)
    assert fake.sent == at(0) * 2 + at(1) + at(0)


def test_coordinates_clamped_to_framebuffer(monkeypatch):
    p, fake = _connect(monkeypatch, _server_handshake(640, 480))
    fake.sent = b""
    p.move(9999, 9999)
    # clamped to width-1, height-1
    assert fake.sent == struct.pack(">BBHH", 5, 0, 639, 479) * 2


def test_auth_required_is_rejected(monkeypatch):
    # server offers only VNC-auth (type 2) → we refuse (only None supported)
    frames = [b"RFB 003.008\n", bytes([1]), bytes([2])]
    with pytest.raises(VncError):
        _connect(monkeypatch, frames)


def test_pointer_action_divides_out_guest_gain_around_centre(monkeypatch):
    from rvmc.vnc_input import pointer_action

    fake = FakeSock(_server_handshake(800, 600))
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: fake)
    # Tiger: guest lands at c + 1.178*(p - c) -> target 778,121 is sent as 721,148
    res = pointer_action("h", 1, 778, 121, gain=1.178)
    assert (res["x"], res["y"], res["sent_x"], res["sent_y"]) == (778, 121, 721, 148)
    assert fake.sent.endswith(struct.pack(">BBHH", 5, 0, 721, 148) * 2)


def test_pointer_action_one_to_one_sends_target(monkeypatch):
    from rvmc.vnc_input import pointer_action

    fake = FakeSock(_server_handshake(640, 480))
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: fake)
    res = pointer_action("h", 1, 80, 400)
    assert "sent_x" not in res
    assert fake.sent.endswith(struct.pack(">BBHH", 5, 0, 80, 400) * 2)
    assert fake.shut_wr  # half-closed before close, so no RST drops unread events
