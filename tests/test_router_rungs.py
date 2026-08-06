"""rvmc router rungs: plugin rung-0 (method+body forwarding, owned-but-absent Terminal) and
the wbc archive rung, assembled into a per-project ladder.
"""

from __future__ import annotations

from pathlib import Path

from vmctl_core.plugins import PluginRegistry
from vmctl_core.plugins.runtime import LoadedPlugin, PluginResponse
from vmctl_core.plugins.spec import PluginManifest
from vmctl_core.router import Flow, Handled, Terminal

from rvmc.router_rungs import PluginRung, WbcRung, build_project_router

_HOST = "192.168.29.29"


def _registry_with_plugin(handler) -> PluginRegistry:
    reg = PluginRegistry()
    reg.register_request_handler(handler)
    reg.loaded.append(
        LoadedPlugin(
            manifest=PluginManifest(id="legacy-shim", name="legacy-shim", backend_host=_HOST),
            path=Path("."),
        )
    )
    return reg


def _flow(host=_HOST, method="GET", path="/config.xml", proto="http", port=80, body=None):
    return Flow(proto=proto, dst_host=host, dst_port=port, method=method, path=path, body=body)


# --- PluginRung ---------------------------------------------------------------
def test_plugin_rung_forwards_method_and_body():
    seen = {}

    def handler(req):
        seen["method"] = req.method
        seen["body"] = req.body
        seen["path"] = req.path
        seen["query"] = req.query
        return PluginResponse(body=b"served", content_type="application/xml", status=200)

    rung = PluginRung(_registry_with_plugin(handler))
    flow = _flow(method="POST", path="/scripts/xml.php?m=news&q=zkm", body=b"payload")
    assert rung.can_handle(flow)
    out = rung.handle(flow)
    assert isinstance(out, Handled) and out.response.body == b"served"
    # the method+body the old wbc `local` rung dropped now reach the plugin
    assert seen["method"] == "POST"
    assert seen["body"] == b"payload"
    assert seen["path"] == "/scripts/xml.php"
    assert seen["query"] == {"m": "news", "q": "zkm"}


def test_plugin_rung_owned_but_absent_is_terminal():
    # handler declines everything (returns None) -> owned host, no answer -> Terminal, no fallthrough
    rung = PluginRung(_registry_with_plugin(lambda req: None))
    out = rung.handle(_flow())
    assert isinstance(out, Terminal) and out.status == 404


def test_plugin_rung_declines_unclaimed_host():
    rung = PluginRung(_registry_with_plugin(lambda req: None))
    assert not rung.can_handle(_flow(host="other.example"))


def test_plugin_rung_ignores_non_http():
    rung = PluginRung(_registry_with_plugin(lambda req: None))
    assert not rung.can_handle(_flow(proto="tcp", port=1935))


# --- WbcRung ------------------------------------------------------------------
def test_wbc_rung_returns_content():
    rung = WbcRung(fetch=lambda flow: (200, "text/html", b"<archived/>"))
    out = rung.handle(_flow(host="dead.example"))
    assert isinstance(out, Handled) and out.response.body == b"<archived/>"


def test_wbc_rung_miss_declines():
    from vmctl_core.router import DECLINE

    rung = WbcRung(fetch=lambda flow: None)
    assert rung.handle(_flow(host="dead.example")) is DECLINE


# --- assembled ladder ---------------------------------------------------------
def test_ladder_plugin_first_then_wbc():
    reg = _registry_with_plugin(
        lambda req: PluginResponse(body=b"plugin") if req.path == "/config.xml" else None
    )
    wbc_hits = []

    def wbc_fetch(flow):
        wbc_hits.append(flow.dst_host)
        return (200, "text/html", b"archive")

    router = build_project_router(reg, wbc_fetch)
    # claimed host + handled path -> plugin serves, wbc untouched
    out = router.route(_flow(host=_HOST, path="/config.xml"))
    assert isinstance(out, Handled) and out.response.body == b"plugin"
    assert wbc_hits == []
    # unclaimed host -> plugin declines -> wbc serves
    out2 = router.route(_flow(host="dead.example", path="/old.html"))
    assert isinstance(out2, Handled) and out2.response.body == b"archive"
    assert wbc_hits == ["dead.example"]
    # claimed host but unhandled path -> Terminal, wbc NOT consulted
    out3 = router.route(_flow(host=_HOST, path="/nope"))
    assert isinstance(out3, Terminal)
    assert wbc_hits == ["dead.example"]  # unchanged


def test_plugin_only_router_has_no_wbc():
    reg = _registry_with_plugin(lambda req: None)
    router = build_project_router(reg, None)
    assert len(router.rungs) == 1
