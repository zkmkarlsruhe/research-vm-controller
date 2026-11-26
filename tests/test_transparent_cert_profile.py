"""Per-guest wbc cert profile through the TLS door: the door names the guest's profile on the
CONNECT (X-WBC-Cert-Profile), the :80 relay strips a guest-supplied copy, and the rendered wbc
config trusts the hint only from loopback + the project gateway."""

from __future__ import annotations

import socket
import types

import pytest

from rvmc.transparent import _guest_cert_profile, rewrite_request
from tests.test_transparent_tls import FakeWbc, _door, _hello
from tests.test_wbc_header_bar import _render


def _connect_head(tmp_path, monkeypatch, cert_profile_for):
    wbc = FakeWbc(status=b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    ic, _ = _door(tmp_path, monkeypatch, wbc.port, cert_profile_for=cert_profile_for)
    try:
        with socket.create_connection(("127.0.0.1", ic.tls_port), timeout=5) as c:
            c.sendall(_hello("tls12-sni.bin"))
            c.recv(4096)
        assert wbc.done.wait(5)
    finally:
        ic.stop()
    return wbc.head


def _boom(ip, pid):
    raise RuntimeError("registry race")


@pytest.mark.parametrize(
    "lookup, want",
    [
        (
            lambda ip, pid: "legacy_nosha2" if (ip, pid) == ("127.0.0.1", "p") else None,
            b"legacy_nosha2",
        ),
        (lambda ip, pid: None, None),
        (_boom, None),
        (None, None),
    ],
)
def test_door_names_the_guest_profile_on_connect(tmp_path, monkeypatch, lookup, want):
    head = _connect_head(tmp_path, monkeypatch, lookup)
    assert head.startswith(b"CONNECT www.example.org:443 HTTP/1.1\r\n")
    hint = [ln for ln in head.split(b"\r\n") if ln.lower().startswith(b"x-wbc-cert-profile:")]
    assert hint == ([b"X-WBC-Cert-Profile: " + want] if want else [])


def test_port80_relay_strips_a_guest_supplied_profile_hint():
    head = b"CONNECT x:443 HTTP/1.1\r\nHost: x\r\nX-WBC-Cert-Profile: modern\r\nA: b"
    new, _ = rewrite_request(head)
    assert b"cert-profile" not in new.lower() and new.endswith(b"\r\nA: b")


def _ctl(profiles):
    insts = [
        types.SimpleNamespace(id="xp1", project_id="p", domain_name="rvmc-p-xp1"),
        types.SimpleNamespace(id="w10", project_id="p", domain_name="rvmc-p-w10"),
    ]
    ips = {"10.177.2.10": "rvmc-p-xp1", "10.177.2.11": "rvmc-p-w10"}
    return types.SimpleNamespace(
        resolve_domain_by_ip=ips.get,
        registry=types.SimpleNamespace(list_instances=lambda: insts),
        _wbc_cert_profile=lambda iid, probe: {"profile": profiles[iid]},
    )


def test_guest_profile_per_instance_in_one_project():
    ctl = _ctl({"xp1": "legacy_nosha2", "w10": "modern"})
    assert _guest_cert_profile(ctl, "10.177.2.10", "p") == "legacy_nosha2"
    assert _guest_cert_profile(ctl, "10.177.2.11", "p") == "modern"
    assert _guest_cert_profile(ctl, "10.177.2.11", "other") is None  # foreign project
    assert _guest_cert_profile(ctl, "10.177.2.99", "p") is None  # no instance


def test_rendered_config_trusts_only_loopback_and_the_project_gateway(tmp_path):
    https = _render(tmp_path)["https"]
    assert https["profile_hint_trusted"] == ["127.0.0.0/8", "::1", "10.177.2.1"]
    assert https["leaf_hash"] == "sha1"  # project default unchanged
