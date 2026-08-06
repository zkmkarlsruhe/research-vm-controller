"""The DNS door: read a project's autopsy network-config, emit gateway-pointing libvirt
dnsmasq ``<dns><host>`` records for its baked hostnames, and remove them on clear. Driven
against a fake ``virsh`` runner + a fake network-config — no libvirt.
"""

from __future__ import annotations

import subprocess
import types

from vmctl_core.network_config import Dns, Endpoint, NetworkConfig

from rvmc.dns_door import ProjectDnsDoor, hostnames_from_config

_GW = "192.168.122.1"

_DUMPXML = f"""
<network>
  <name>default</name>
  <dns>
    <host ip='{_GW}'><hostname>already.gw.example</hostname></host>
    <host ip='10.0.0.5'><hostname>stale.example</hostname></host>
  </dns>
</network>
""".strip()


def _cfg():
    return types.SimpleNamespace(
        libvirt_uri="qemu:///system", network="default", wbc_guest_gateway=_GW
    )


class FakeVirsh:
    """Record every virsh invocation; answer net-dumpxml with a canned network XML and
    every net-update with success."""

    def __init__(self, dumpxml: str = _DUMPXML, dump_rc: int = 0):
        self.dumpxml = dumpxml
        self.dump_rc = dump_rc
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **kw) -> subprocess.CompletedProcess:
        self.calls.append(cmd)
        if "net-dumpxml" in cmd:
            return subprocess.CompletedProcess(cmd, self.dump_rc, stdout=self.dumpxml, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def net_updates(self) -> list[tuple[str, str]]:
        """(op, hostname) for each net-update call, parsed out of the argv."""
        out = []
        for c in self.calls:
            if "net-update" in c and "dns-host" in c:
                op = c[c.index("net-update") + 2]
                host_xml = c[c.index("dns-host") + 1]
                name = host_xml.split("<hostname>")[1].split("</hostname>")[0]
                out.append((op, name))
        return out


def test_hostnames_from_config_filters_and_parses():
    cfg = NetworkConfig(
        dns=Dns(seed_hosts=["new.example", "already.gw.example", "1.2.3.4", "localhost"]),
        endpoints=[
            Endpoint(host="stale.example"),
            Endpoint(url="http://fromurl.example/path?q=1"),
            Endpoint(host="192.168.0.9"),  # IP literal → dropped
            Endpoint(url="bare-no-scheme.example/x"),  # scheme added, host parsed
        ],
    )
    assert hostnames_from_config(cfg) == [
        "already.gw.example",
        "bare-no-scheme.example",
        "fromurl.example",
        "new.example",
        "stale.example",
    ]


def test_apply_emits_add_modify_and_skips_existing():
    fake = FakeVirsh()
    cfg = NetworkConfig(
        dns=Dns(seed_hosts=["new.example", "already.gw.example"]),
        endpoints=[Endpoint(host="stale.example")],
    )
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    res = door.apply("p1")

    assert res["ok"] is True
    assert res["hosts"] == ["already.gw.example", "new.example", "stale.example"]
    # already at the gateway → no net-update (idempotent)
    assert res["records"]["already.gw.example"]["action"] == "exists"
    assert res["records"]["new.example"]["action"] == "add-last"
    # present but pointing elsewhere (10.0.0.5) → modify to the gateway
    assert res["records"]["stale.example"]["action"] == "modify"

    ops = fake.net_updates()
    assert ("add-last", "new.example") in ops
    assert ("modify", "stale.example") in ops
    assert not any(name == "already.gw.example" for _, name in ops)


def test_apply_records_point_at_gateway():
    fake = FakeVirsh()
    cfg = NetworkConfig(dns=Dns(seed_hosts=["new.example"]))
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    door.apply("p1")
    add = next(c for c in fake.calls if "net-update" in c and "add-last" in c)
    host_xml = add[add.index("dns-host") + 1]
    assert f"ip='{_GW}'" in host_xml
    assert "<hostname>new.example</hostname>" in host_xml


def test_apply_no_contract_is_noop():
    fake = FakeVirsh()
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: None, run=fake)
    res = door.apply("p1")
    assert res["ok"] is True
    assert res["hosts"] == []
    assert fake.net_updates() == []


def test_per_project_net_writes_to_the_projects_own_net_and_gateway():
    """Net-isolation: with a per-project resolver, records land in the PROJECT's own net
    (rvmc-p<idx>) pointing at ITS gateway -- so two projects baking the same hostname get
    separate records on separate dnsmasqs (the shared-net collision is gone)."""
    fake = FakeVirsh(dumpxml="<network><name>rvmc-p3</name></network>")
    cfg = NetworkConfig(dns=Dns(seed_hosts=["art.example"]))
    door = ProjectDnsDoor(
        _cfg(),
        load_network_config=lambda pid: cfg,
        net_gateway_for=lambda pid: ("rvmc-p3", "10.177.3.1"),
        run=fake,
    )
    res = door.apply("proj3")
    assert res["ok"] is True and res["net"] == "rvmc-p3"
    # every virsh call targets the project net, and the record points at its gateway
    dump = next(c for c in fake.calls if "net-dumpxml" in c)
    assert "rvmc-p3" in dump
    add = next(c for c in fake.calls if "net-update" in c and "add-last" in c)
    assert "rvmc-p3" in add
    host_xml = add[add.index("dns-host") + 1]
    assert "ip='10.177.3.1'" in host_xml


def test_apply_surfaces_wildcard_flag():
    fake = FakeVirsh()
    cfg = NetworkConfig(dns=Dns(seed_hosts=["new.example"], wildcard=True))
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    res = door.apply("p1")
    assert res["wildcard"] is True  # flagged for the caller; libvirt dns-host can't wildcard


def test_clear_deletes_applied_hosts():
    fake = FakeVirsh()
    cfg = NetworkConfig(
        dns=Dns(seed_hosts=["new.example"]), endpoints=[Endpoint(host="stale.example")]
    )
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    door.apply("p1")
    res = door.clear("p1")
    assert res["ok"] is True
    deletes = [(op, name) for op, name in fake.net_updates() if op == "delete"]
    assert ("delete", "new.example") in deletes
    assert ("delete", "stale.example") in deletes


def test_clear_without_prior_apply_rederives_from_contract():
    fake = FakeVirsh()
    cfg = NetworkConfig(dns=Dns(seed_hosts=["new.example"]))
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    # no apply() first — clear must re-derive the hostname set from the contract
    door.clear("p1")
    assert ("delete", "new.example") in fake.net_updates()


def test_apply_dumpxml_failure_is_best_effort():
    fake = FakeVirsh(dump_rc=1)
    cfg = NetworkConfig(dns=Dns(seed_hosts=["new.example"]))
    door = ProjectDnsDoor(_cfg(), load_network_config=lambda pid: cfg, run=fake)
    res = door.apply("p1")
    assert res["ok"] is False
    assert "net-dumpxml" in res["error"]
