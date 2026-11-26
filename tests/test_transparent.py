"""The transparent raw-socket :80 intercept: origin-form → absolute-URI rewrite, the trusted
``X-RVMC-Pid`` hint injection, and the router-vs-wbc relay decision driven by ``router_primary``.

The relay itself is monkeypatched to a recorder so the tests assert WHERE the request would go
and WHAT head it carries, with no real upstream socket / iptables.
"""

from __future__ import annotations

import contextlib
import re
import shlex
import socket
import tempfile
import threading
import types

import pytest
from vmctl_core.project_net import ProjectNet

from rvmc import transparent
from rvmc.transparent import TransparentIntercept, inject_pid_hint, rewrite_request


def test_rewrite_request_origin_to_absolute():
    head = b"GET /scripts/x.php?a=1 HTTP/1.0\r\nHost: art.example\r\nUser-Agent: Director"
    out = rewrite_request(head)
    assert out is not None
    new_head, host = out
    assert new_head.startswith(b"GET http://art.example/scripts/x.php?a=1 HTTP/1.0\r\n")
    assert host == "art.example"


def test_rewrite_request_needs_host_header():
    assert rewrite_request(b"GET /x HTTP/1.0\r\nUser-Agent: y") is None


def test_inject_pid_hint_appends_trusted_header():
    head = b"GET http://h/x HTTP/1.0\r\nHost: h"
    out = inject_pid_hint(head, "p9")
    assert b"\r\nX-RVMC-Pid: p9" in out
    assert out.startswith(b"GET http://h/x HTTP/1.0\r\n")


def test_inject_pid_hint_strips_guest_forged_copy():
    # a guest that smuggles its own X-RVMC-Pid must not survive — we drop it, then add ours
    head = b"GET http://h/x HTTP/1.0\r\nHost: h\r\nX-RVMC-Pid: attacker"
    out = inject_pid_hint(head, "real")
    assert b"attacker" not in out
    assert out.count(b"X-RVMC-Pid:") == 1
    assert b"X-RVMC-Pid: real" in out


def _cfg(**over):
    base = dict(
        wbc_transparent_enable=True,
        wbc_guest_gateway="127.0.0.1",
        wbc_transparent_port=0,
        wbc_transparent_ports=["80"],
        wbc_transparent_connect_timeout=5.0,
        router_primary=False,
        router_gateway_enable=True,
        router_gateway_port=28080,
        state_dir=tempfile.mkdtemp(prefix="rvmc-transparent-"),  # the synthetic pool file
    )
    base.update(over)
    return types.SimpleNamespace(**base)


@pytest.fixture()
def relay_recorder(monkeypatch):
    """Capture every _Handler._relay call + an Event fired when one lands."""
    calls: list[dict] = []
    got = threading.Event()

    def fake_relay(self, new_head, leftover, upstream, timeout, *, source_ip=None):
        calls.append(
            {"head": new_head, "upstream": upstream, "source_ip": source_ip, "timeout": timeout}
        )
        got.set()

    monkeypatch.setattr(transparent._Handler, "_relay", fake_relay)
    return calls, got


def _serve(ic, monkeypatch):
    monkeypatch.setattr(ic, "_ensure_input_accept", lambda: {"ok": True, "action": "skipped"})
    ic.serve()
    return ic


def _send_origin_request(port, path="/index.html", host="art.example"):
    req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(req.encode())
        with contextlib.suppress(OSError):
            s.recv(64)  # handler returns after the (faked) relay; EOF/close is fine


def test_router_primary_relays_to_router_with_pid_hint(relay_recorder, monkeypatch):
    calls, got = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=True, router_gateway_port=28081),
        resolve_project=lambda ip, dest=None: "p7",
        upstream_for=lambda pid: ("wbc-should-not-be-used", 9999),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
        assert got.wait(5)
    finally:
        ic.stop()
    assert len(calls) == 1
    c = calls[0]
    assert c["upstream"] == ("127.0.0.1", 28081)  # the router, not wbc
    assert c["source_ip"] == "127.0.0.1"  # trusted local origin so the router honours the hint
    assert b"X-RVMC-Pid: p7" in c["head"]


def test_wbc_path_unchanged_when_router_off(relay_recorder, monkeypatch):
    calls, got = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=False),
        resolve_project=lambda ip, dest=None: "p7",
        upstream_for=lambda pid: ("wbc-host", 9999),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
        assert got.wait(5)
    finally:
        ic.stop()
    assert len(calls) == 1
    c = calls[0]
    assert c["upstream"] == ("wbc-host", 9999)  # straight to wbc
    assert c["source_ip"] is None
    assert b"X-RVMC-Pid" not in c["head"]  # no hint on the wbc path


def test_unmapped_guest_never_relays(relay_recorder, monkeypatch):
    calls, _ = relay_recorder
    ic = TransparentIntercept(
        _cfg(router_primary=True),
        resolve_project=lambda ip, dest=None: None,  # fail closed
        upstream_for=lambda pid: ("x", 1),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port)
    finally:
        ic.stop()
    assert calls == []


class _Nets:
    """The project-net manager surface the intercept uses: project 'p' owns 10.177.2.0/24."""

    def __init__(self, src_ip="127.0.0.1"):
        self.src_ip = src_ip

    def for_pid(self, pid):
        return ProjectNet.from_index(2) if pid == "p" else None

    def resolve_pid(self, ip):
        return "p" if ip == self.src_ip or ProjectNet.from_index(2).contains(ip) else None


def _dns_query(name: bytes) -> bytes:
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q += b"".join(bytes([len(p)]) + p for p in name.split(b".")) + b"\x00"
    return q + b"\x00\x01\x00\x01"  # A IN


def _ask_dns(port: int, name: bytes) -> bytes | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.sendto(_dns_query(name), ("127.0.0.1", port))
        try:
            return s.recvfrom(512)[0]
        except TimeoutError:
            return None


@pytest.mark.parametrize(
    ("name", "ip"),
    [(b"www.made-up-2001.jp", "198.18.0.1"), (b"vmctl.local", "10.177.2.1")],
)
def test_dns_door_answers_any_name(monkeypatch, name, ip):
    """A Director work: Director resolves the host itself; the isolated net has no outside DNS, so a
    made-up URL never opened a socket (netError 4146). Every name resolves: to a synthetic pool
    IP (so :443 keeps the hostname), the store's vmctl.local to the source project's gateway."""
    ic = TransparentIntercept(
        _cfg(),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
        nets=_Nets(),
    )
    _serve(ic, monkeypatch)
    try:
        reply = _ask_dns(ic.port, name)
    finally:
        ic.stop()
    assert reply is not None
    assert reply[:2] == b"\x12\x34" and reply[7] == 1  # same id, one answer
    assert reply[-4:] == socket.inet_aton(ip)


def test_dns_door_silent_for_a_source_on_no_project_net(monkeypatch):
    ic = TransparentIntercept(
        _cfg(),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
        nets=_Nets(src_ip="192.0.2.1"),  # the test client (127.0.0.1) is on no project net
    )
    _serve(ic, monkeypatch)
    try:
        assert _ask_dns(ic.port, b"example.com") is None  # fail closed
    finally:
        ic.stop()


# --- per-project capture rules -------------------------------------------------
class _FakeIptables:
    """Records iptables calls; ``present`` = specs ``-C`` reports as installed; ``listing`` =
    the ``-S`` output (rules are removed from it as ``-D`` deletes them). Build listing lines
    with :func:`_listed`: iptables -S prints a ``:``-bearing comment in double quotes."""

    def __init__(self, present=(), listing=()):
        self.calls: list[list[str]] = []
        self.present = [list(x) for x in present]
        self.listing = list(listing)

    def __call__(self, cmd, **kw):
        import subprocess

        self.calls.append(cmd)
        out, rc = "", 0
        if "-C" in cmd:
            rc = 0 if cmd[cmd.index("PREROUTING") + 1 :] in self.present else 1
        elif "-S" in cmd:
            out = "\n".join(["-P PREROUTING ACCEPT", *self.listing])
        elif "-D" in cmd:
            # like iptables: the argv must match a rule exactly (a literal '"' in a comment
            # names a different rule and fails)
            args = cmd[cmd.index("-D") + 1 :]
            hit = [ln for ln in self.listing if shlex.split(ln)[1:] == args]
            if hit:
                self.listing.remove(hit[0])
            else:
                rc = 1
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")

    def of(self, flag):
        return [c[c.index(flag) + 1 :] for c in self.calls if flag in c]


def _listed(spec: str) -> str:
    """One ``iptables -S`` line for ``spec``, comment quoted the way iptables prints it."""
    return "-A PREROUTING " + re.sub(r"--comment (\S+)", r'--comment "\1"', spec)


def _project_ic(monkeypatch, fake, **over):
    monkeypatch.setattr(transparent.subprocess, "run", fake)
    return TransparentIntercept(
        _cfg(per_project_net=True, wbc_transparent_port=28700, **over),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
        nets=_Nets(),
    )


_TCP_OFFNET = (
    "-i rvmc-p20 -p tcp -m multiport --dports 80 ! -d 10.177.2.0/24 "
    "-m comment --comment rvmc-wbc-transparent:p:p -j DNAT --to-destination 10.177.2.1:28700"
)
_TCP_GW = (
    "-i rvmc-p20 -d 10.177.2.1/32 -p tcp -m multiport --dports 80 "
    "-m comment --comment rvmc-wbc-transparent:p:p -j DNAT --to-destination 10.177.2.1:28700"
)
_UDP_DNS = (
    "-i rvmc-p20 -d 10.177.2.1/32 -p udp -m udp --dport 53 "
    "-m comment --comment rvmc-wbc-transparent:p:p -j REDIRECT --to-ports 28700"
)
_TLS = (
    "-i rvmc-p20 -d 198.18.0.0/15 -p tcp -m tcp --dport 443 "
    "-m comment --comment rvmc-wbc-transparent:p:p -j DNAT --to-destination 10.177.2.1:28701"
)
_ALL = (_TCP_OFFNET, _TCP_GW, _UDP_DNS, _TLS)


def test_apply_project_inserts_the_four_rules_at_the_top(monkeypatch):
    fake = _FakeIptables()
    r = _project_ic(monkeypatch, fake).apply_project("p")
    assert r == {"ok": True, "action": "inserted"}
    inserted = [" ".join(c[2:]) for c in fake.of("-I")]  # drop "PREROUTING 1"
    assert all(c[:2] == ["PREROUTING", "1"] for c in fake.of("-I"))  # above docker's jump
    assert sorted(inserted) == sorted(_ALL)


def test_tcp_rule_excludes_own_subnet_dns_rule_does_not():
    ic = TransparentIntercept(
        _cfg(per_project_net=True, wbc_transparent_port=28700),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
    )
    offnet, gw, dns, _tls = ic._project_specs("p", ProjectNet.from_index(2))
    assert offnet[offnet.index("!") + 1 :][:2] == ["-d", "10.177.2.0/24"]
    assert "!" not in gw and "!" not in dns
    assert dns[dns.index("-d") + 1] == "10.177.2.1/32"  # only the guests' resolver


def test_apply_project_is_idempotent(monkeypatch):
    present = [s.split() for s in _ALL]
    fake = _FakeIptables(present=present)
    assert _project_ic(monkeypatch, fake).apply_project("p") == {"ok": True, "action": "exists"}
    assert fake.of("-I") == [] and fake.of("-D") == []


def test_apply_project_rebuilds_a_partial_set(monkeypatch):
    """One rule missing (or a stale bridge/port): drop the project's tagged rules, re-add all."""
    fake = _FakeIptables(present=[_TCP_OFFNET.split()], listing=[_listed(_TCP_OFFNET)])
    assert _project_ic(monkeypatch, fake).apply_project("p")["action"] == "inserted"
    assert len(fake.of("-D")) == 1 and len(fake.of("-I")) == 4


def test_apply_project_without_a_project_net_is_skipped(monkeypatch):
    fake = _FakeIptables()
    r = _project_ic(monkeypatch, fake).apply_project("other")
    assert r["ok"] is False and "skipped" in r
    assert fake.calls == []


def test_clear_project_removes_only_that_projects_rules(monkeypatch):
    other = _TCP_OFFNET.replace(":p:p ", ":p:pp ")
    fake = _FakeIptables(
        listing=[_listed(x) for x in (_TCP_OFFNET, other, _TCP_GW, _UDP_DNS, _TLS)]
    )
    assert _project_ic(monkeypatch, fake).clear_project("p")["removed"] == 4
    assert fake.listing == [_listed(other)]


def test_drop_instance_rules_keeps_project_rules(monkeypatch):
    legacy = (
        "-A PREROUTING -s 10.177.2.172/32 -p tcp -m multiport --dports 80 -m comment --comment "
        '"rvmc-wbc-transparent:c45a33" -j DNAT --to-destination 10.177.2.1:28700'
    )
    store = "-A PREROUTING -i rvmc-p+ -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 18080"
    fake = _FakeIptables(listing=[legacy, _listed(_TCP_GW), store])
    assert _project_ic(monkeypatch, fake).drop_instance_rules()["removed"] == 1
    assert fake.listing == [_listed(_TCP_GW), store]


def test_stop_leaves_project_rules_in_place(monkeypatch):
    """Rules belong to the project, not the process: an rvmc restart must not open a gap."""
    fake = _FakeIptables(listing=[_listed(_TCP_GW)])
    ic = _project_ic(monkeypatch, fake)
    ic.stop()
    assert fake.listing == [_listed(_TCP_GW)]


def test_webstore_host_goes_to_the_store_not_wbc(relay_recorder, monkeypatch):
    """Capture wins gateway:80, so vmctl.local inside a captured guest must be handed to the
    project file server instead of being fetched from the Wayback Machine."""
    calls, got = relay_recorder
    ic = TransparentIntercept(
        _cfg(per_project_net=True, webstore_port=18080),
        resolve_project=lambda ip, dest=None: "p7",
        upstream_for=lambda pid: ("wbc-host", 9999),
    )
    _serve(ic, monkeypatch)
    try:
        _send_origin_request(ic.port, path="/datalink/", host="vmctl.local")
        assert got.wait(5)
    finally:
        ic.stop()
    c = calls[0]
    assert c["upstream"] == ("127.0.0.1", 18080)
    assert c["head"].startswith(b"GET /datalink/ HTTP/1.0")  # origin-form, as the store expects


def test_router_primary_off_when_gateway_disabled():
    ic = TransparentIntercept(
        _cfg(router_primary=True, router_gateway_enable=False),
        resolve_project=lambda ip, dest=None: "p",
        upstream_for=lambda pid: ("x", 1),
    )
    assert ic.router_primary is False  # both flags required; disabled gateway wins
