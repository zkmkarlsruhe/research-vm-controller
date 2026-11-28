"""The :443 half of the transparent intercept: the synthetic DNS pool, SO_ORIGINAL_DST, the
ClientHello/SNI parser (fixtures captured from ``openssl s_client``), and the TLS door's
CONNECT -> 200 -> ClientHello ordering + splice against a fake wbc."""

from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
import types
from pathlib import Path

import pytest

from rvmc import transparent
from rvmc.transparent import (
    SyntheticPool,
    TransparentIntercept,
    client_hello,
    original_dst,
    read_client_hello,
    sni_of,
)

FIX = Path(__file__).parent / "fixtures" / "tls"


def _hello(name: str) -> bytes:
    return (FIX / name).read_bytes()


# --- synthetic pool ----------------------------------------------------------------
def test_pool_counts_up_from_198_18_0_1_and_is_stable(tmp_path):
    pool = SyntheticPool(tmp_path / "synthetic_dns.json")
    assert pool.ip_for("example.com") == "198.18.0.1"
    assert pool.ip_for("www.example.org") == "198.18.0.2"
    assert pool.ip_for("EXAMPLE.com.") == "198.18.0.1"  # case + trailing dot normalised
    assert pool.name_for("198.18.0.2") == "www.example.org"
    assert pool.name_for("198.18.0.9") is None


def test_pool_persists_across_restarts(tmp_path):
    path = tmp_path / "state" / "synthetic_dns.json"
    SyntheticPool(path).ip_for("a.example")
    SyntheticPool(path).ip_for("b.example")
    again = SyntheticPool(path)
    assert again.ip_for("a.example") == "198.18.0.1"
    assert again.ip_for("c.example") == "198.18.0.3"  # counter continues, nothing reused
    assert json.loads(path.read_text())["names"]["c.example"] == "198.18.0.3"
    assert [p.name for p in path.parent.iterdir()] == ["synthetic_dns.json"]  # no .tmp left


def test_pool_rejects_non_hostnames_and_survives_a_corrupt_file(tmp_path):
    path = tmp_path / "synthetic_dns.json"
    path.write_text("{not json")
    pool = SyntheticPool(path)
    assert pool.ip_for("evil.example\r\nX: y") is None
    assert pool.ip_for("a b") is None
    assert pool.ip_for("") is None
    assert pool.ip_for("ok.example") is None
    assert path.read_text() == "{not json"


def test_dns_ip_keeps_store_host_and_gateway_on_the_gateway(tmp_path):
    ic = TransparentIntercept(
        types.SimpleNamespace(state_dir=str(tmp_path)),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("127.0.0.1", 1),
    )
    gw = "10.177.2.1"
    assert ic.dns_ip("vmctl.local", gw) == gw
    assert ic.dns_ip("VMCTL.local.", gw) == gw
    assert ic.dns_ip(socket.gethostname(), gw) == gw
    assert ic.dns_ip(gw, gw) == gw
    assert ic.dns_ip("seeded.from.contract.example", gw) == "198.18.0.1"


# --- SO_ORIGINAL_DST -----------------------------------------------------------------
def test_original_dst_reads_the_pre_dnat_address():
    seen = []

    class Sock:
        def getsockopt(self, level, opt, size):
            seen.append((level, opt, size))
            return b"\x02\x00\x01\xbb" + socket.inet_aton("198.18.0.7") + b"\x00" * 8

    assert original_dst(Sock()) == ("198.18.0.7", 443)  # type: ignore[arg-type]
    assert seen == [(socket.SOL_IP, 80, 16)]


def test_original_dst_none_without_conntrack():
    class Sock:
        def getsockopt(self, *a):
            raise OSError(92, "Protocol not available")

    assert original_dst(Sock()) is None  # type: ignore[arg-type]


# --- ClientHello / SNI ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("fixture", "sni"),
    [
        ("tls13-sni.bin", "example.com"),
        ("tls12-sni.bin", "www.example.org"),
        ("tls13-nosni.bin", None),
        ("tls10-nosni.bin", None),  # what XP Schannel sends (TLS 1.0, no extension)
    ],
)
def test_sni_from_real_client_hellos(fixture, sni):
    raw = _hello(fixture)
    hs = client_hello(raw)
    assert hs is not None and hs[0] == 1
    assert sni_of(hs) == sni
    assert client_hello(raw[:-1]) is None  # one byte short: keep reading


def test_hello_split_across_records_is_reassembled():
    raw = _hello("tls13-sni.bin")
    hs = raw[5:]
    two = b"".join(
        b"\x16\x03\x01" + len(part).to_bytes(2, "big") + part for part in (hs[:40], hs[40:])
    )
    assert client_hello(two) == hs
    assert sni_of(hs) == "example.com"


def test_hello_split_across_tcp_segments():
    raw = _hello("tls12-sni.bin")
    a, b = socket.socketpair()
    with a, b:

        def dribble():
            for i in range(0, len(raw), 7):
                a.sendall(raw[i : i + 7])
                time.sleep(0.002)

        t = threading.Thread(target=dribble)
        t.start()
        b.settimeout(5)
        got, hs = read_client_hello(b)
        t.join()
    assert got == raw and sni_of(hs) == "www.example.org"


def test_sslv2_compatible_hello_is_complete_without_sni():
    body = b"\x01\x03\x01\x00\x03\x00\x00\x00\x10" + b"\x00\x00\x04" + b"r" * 16
    raw = bytes([0x80, len(body)]) + body
    assert client_hello(raw) == b""
    assert client_hello(raw[:-1]) is None
    assert sni_of(b"") is None


def test_non_tls_is_rejected():
    with pytest.raises(ValueError):
        client_hello(b"GET / HTTP/1.0\r\n")


# --- the door against a fake wbc -----------------------------------------------------
class FakeWbc:
    """Accepts one CONNECT, asserts no byte follows it before the 200, records the hello, then
    exchanges data and checks the half-close travels."""

    def __init__(self, status=b"HTTP/1.1 200 Connection Established\r\n\r\n"):
        self.status = status
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.connect_line = b""
        self.early = b""
        self.hello = b""
        self.from_client = b""
        self.accepted = threading.Event()
        self.done = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        self.srv.settimeout(5)
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        self.accepted.set()
        with c:
            c.settimeout(5)
            head = b""
            while b"\r\n\r\n" not in head:
                head += c.recv(4096)
            self.connect_line = head.split(b"\r\n", 1)[0]
            self.head = head
            c.settimeout(0.3)
            with contextlib.suppress(TimeoutError):  # must time out: the hello waits for our 200
                self.early = c.recv(4096)
            c.settimeout(5)
            c.sendall(self.status)
            if not self.status.startswith(b"HTTP/1.1 200"):
                self.done.set()
                return
            want = len(_hello("tls12-sni.bin"))
            while len(self.hello) < want:
                self.hello += c.recv(4096)
            c.sendall(b"server-bytes")
            while chunk := c.recv(4096):  # until the client's half-close arrives
                self.from_client += chunk
            c.sendall(b"after-client-eof")
            c.shutdown(socket.SHUT_WR)
        self.done.set()


def _door(
    tmp_path, monkeypatch, wbc_port, *, dst=("198.18.0.1", 443), pid="p", cert_profile_for=None
):
    audits = []
    ic = TransparentIntercept(
        types.SimpleNamespace(
            wbc_guest_gateway="127.0.0.1",
            wbc_transparent_port=0,
            wbc_transparent_tls_port=0,
            wbc_transparent_connect_timeout=5.0,
            wbc_transparent_tls_idle_timeout=5.0,
            state_dir=str(tmp_path),
            router_primary=True,  # the door still goes to wbc (router CONNECT is 501)
        ),
        resolve_project=lambda ip, dest=None: pid,
        upstream_for=lambda p: ("127.0.0.1", wbc_port),
        audit=lambda action, target, **kw: audits.append((action, target, kw)),
        cert_profile_for=cert_profile_for,
    )
    monkeypatch.setattr(transparent, "original_dst", lambda s: dst)
    monkeypatch.setattr(ic, "_ensure_input_accept", lambda: {"ok": True})
    ic.serve()
    return ic, audits


def test_door_connects_then_replays_hello_then_splices(tmp_path, monkeypatch):
    wbc = FakeWbc()
    ic, audits = _door(tmp_path, monkeypatch, wbc.port)
    ic.pool.ip_for("www.example.org")  # 198.18.0.1, same as the SNI
    raw = _hello("tls12-sni.bin")
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(raw)
            got = b""
            while b"server-bytes" not in got:
                got += c.recv(4096)
            c.sendall(b"client-bytes")
            c.shutdown(socket.SHUT_WR)  # half-close: the server must still be able to answer
            while chunk := c.recv(4096):
                got += chunk
        assert wbc.done.wait(5)
    finally:
        ic.stop()
    assert wbc.connect_line == b"CONNECT www.example.org:443 HTTP/1.1"
    assert wbc.early == b""  # nothing before the 200
    assert wbc.hello == raw
    assert wbc.from_client == b"client-bytes"
    assert got == b"server-bytes" + b"after-client-eof"
    assert audits == []


def test_door_uses_the_pool_name_without_sni(tmp_path, monkeypatch):
    """IE6 on XP: no SNI, the pool IP it dialled names the site."""
    wbc = FakeWbc(status=b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    ic, audits = _door(tmp_path, monkeypatch, wbc.port, dst=("198.18.0.1", 443))
    ic.pool.ip_for("example.com")
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(_hello("tls10-nosni.bin"))
            assert c.recv(4096) == b""  # wbc said no -> closed
        assert wbc.done.wait(5)
    finally:
        ic.stop()
    assert wbc.connect_line == b"CONNECT example.com:443 HTTP/1.1"
    assert audits[0][0] == "transparent_tls_refused" and "CONNECT" in audits[0][2]["reason"]


def test_door_prefers_sni_over_the_pool_name(tmp_path, monkeypatch):
    wbc = FakeWbc(status=b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    ic, _ = _door(tmp_path, monkeypatch, wbc.port)
    ic.pool.ip_for("stale.example")  # 198.18.0.1 maps to another name
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(_hello("tls13-sni.bin"))
            c.recv(4096)
        assert wbc.done.wait(5)
    finally:
        ic.stop()
    assert wbc.connect_line == b"CONNECT example.com:443 HTTP/1.1"


@pytest.mark.parametrize("pid", ["p", None])
def test_door_fails_closed(tmp_path, monkeypatch, pid):
    """No SNI and an address outside the pool, or no project: closed, audited, wbc untouched."""
    wbc = FakeWbc()
    dst = ("203.0.113.5", 443) if pid else ("198.18.0.1", 443)
    ic, audits = _door(tmp_path, monkeypatch, wbc.port, dst=dst, pid=pid)
    ic.pool.ip_for("example.com")
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(_hello("tls10-nosni.bin"))
            assert c.recv(4096) == b""
    finally:
        ic.stop()
    assert not wbc.accepted.is_set()
    assert [a[0] for a in audits] == ["transparent_tls_refused"]


def test_door_fails_closed_on_non_tls(tmp_path, monkeypatch):
    wbc = FakeWbc()
    ic, audits = _door(tmp_path, monkeypatch, wbc.port)
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(b"GET / HTTP/1.0\r\n\r\n")
            assert c.recv(4096) == b""
    finally:
        ic.stop()
    assert not wbc.accepted.is_set()
    assert audits[0][2]["reason"] == "no ClientHello"
