"""The wbc proxy must publish on a gateway the project's guests can actually reach.

A domain defined before per-project nets were enabled still names the shared `network`. Deriving
its gateway from the project-net index instead gave an address on a bridge the guest is not on —
and, when that net had never been created, one that did not exist, so the proxy could not bind and
the artwork lost its whole backend chain.
"""

from types import SimpleNamespace

from rvmc.controller import ResearchController

_XML = """<domain><devices><interface type='network'>
  <source network='{net}'/></devices></interface></domain>"""


def _ctl(tmp_path, nets, monkeypatch):
    ctl = ResearchController.__new__(ResearchController)
    ctl.config = SimpleNamespace(network="default")
    ctl.wbc = SimpleNamespace(guest_gateway="192.168.122.1")
    ctl.libvirt_nets = SimpleNamespace(
        project_net=lambda pid: SimpleNamespace(gateway="10.177.3.1")
    )

    insts = []
    for i, net in enumerate(nets):
        p = tmp_path / f"d{i}.xml"
        p.write_text(
            _XML.format(net=net).replace("</devices></interface>", "</interface></devices>")
        )
        insts.append(SimpleNamespace(xml_path=str(p)))
    ctl.registry = SimpleNamespace(list_instances=lambda pid: insts)
    return ctl


def test_legacy_guest_on_the_shared_net_gets_the_shared_gateway(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, ["default"], monkeypatch)
    assert ctl._project_gateway("p") == "192.168.122.1"


def test_isolated_guest_gets_its_project_gateway(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, ["rvmc-p3"], monkeypatch)
    assert ctl._project_gateway("p") == "10.177.3.1"


def test_project_with_no_instance_yet_gets_its_project_gateway(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, [], monkeypatch)
    assert ctl._project_gateway("p") == "10.177.3.1"


def test_unreadable_domain_xml_does_not_decide_the_gateway(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, [], monkeypatch)
    ctl.registry = SimpleNamespace(
        list_instances=lambda pid: [SimpleNamespace(xml_path=str(tmp_path / "missing.xml"))]
    )
    assert ctl._project_gateway("p") == "10.177.3.1"
