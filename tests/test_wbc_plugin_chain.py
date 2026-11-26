"""The guest-proxy chain is PLUGIN-first: a backend-shim plugin's ``backend_host`` becomes the first
``type: local`` backend, so the guest's calls to a legacy artwork's baked backend host are served by
the plugin, and everything else falls through to pywb/cache/wayback.

Gateway vs archiving are DECOUPLED: the plugin backend is rendered whenever a shim is present; the
archive backends (pywb/cache/wayback) are rendered ONLY when archiving (``cfg["enabled"]``) is on. A
plugin-only artwork gets a chain of just its plugin backend — no "enable archiving" required.
"""

from __future__ import annotations

from types import SimpleNamespace

from rvmc.wbc import WbcProxy


class _Wbc(WbcProxy):
    def __init__(self, plugins_dir):  # bypass the config-heavy base __init__
        self.cfg = SimpleNamespace(
            plugins_dir=str(plugins_dir),
            wbc_plugin_base_url="http://host.docker.internal:8000/_plugin",
        )

    def _spawner(self):  # no project-workspace dir in the test
        raise RuntimeError("no spawner in test")


def _write_plugin(root, name, *, backend_host=None):
    d = root / name
    d.mkdir(parents=True)
    lines = [f"id: {name}", f"name: {name}", "version: 0.1.0"]
    if backend_host:
        lines.append(f'backend_host: "{backend_host}"')
    (d / "manifest.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_plugin_backend_host_is_discovered(tmp_path):
    _write_plugin(tmp_path, "legacy-shim", backend_host="192.168.29.29")
    _write_plugin(tmp_path, "a-ui-plugin")  # no backend_host -> not a network shim
    wbc = _Wbc(tmp_path)
    backs = wbc._plugin_backends("proj-x")
    assert backs == [("192.168.29.29", "http://host.docker.internal:8000/_plugin/proj-x")]


def test_render_chain_puts_plugin_first_then_wayback(tmp_path):
    _write_plugin(tmp_path, "legacy-shim", backend_host="192.168.29.29")
    wbc = _Wbc(tmp_path)
    # archiving ON: plugin first, then the archive chain cache -> wayback
    chain = wbc._render_chain(
        {"_pid": "proj-x", "warcs": [], "live_fallback": True, "enabled": True}
    )
    lines = [ln.strip() for ln in chain.splitlines() if ln.strip()]
    assert lines[0] == "- type: local"
    assert "hostnames:" in chain and '- "192.168.29.29"' in chain
    assert "_plugin/proj-x" in chain
    assert (
        lines.index("- type: local") < lines.index("- type: cache") < lines.index("- type: wayback")
    )


def test_render_chain_plugin_only_no_archive_backends(tmp_path):
    """Decoupled: a plugin present but archiving OFF -> chain is JUST the plugin backend, no
    pywb/cache/wayback. The gateway routes the shim host without spinning the archive stack."""
    _write_plugin(tmp_path, "legacy-shim", backend_host="192.168.29.29")
    wbc = _Wbc(tmp_path)
    chain = wbc._render_chain({"_pid": "proj-x", "warcs": [], "live_fallback": True})
    assert "- type: local" in chain and '- "192.168.29.29"' in chain
    assert "- type: cache" not in chain
    assert "- type: wayback" not in chain
    assert "- type: pywb" not in chain


def test_render_chain_no_plugin_archiving_on_is_archive_only(tmp_path):
    """No shim but archiving ON -> the classic archive chain (cache -> wayback), no local backend."""
    _write_plugin(tmp_path, "a-ui-plugin")  # no backend_host
    wbc = _Wbc(tmp_path)
    chain = wbc._render_chain(
        {"_pid": "proj-x", "warcs": [], "live_fallback": True, "enabled": True}
    )
    assert "type: local" not in chain
    assert "- type: cache" in chain and "- type: wayback" in chain


def test_render_chain_no_plugin_archiving_off_is_empty(tmp_path):
    """No shim and archiving OFF -> empty chain (the gateway would not run for this project)."""
    _write_plugin(tmp_path, "a-ui-plugin")  # no backend_host
    wbc = _Wbc(tmp_path)
    chain = wbc._render_chain({"_pid": "proj-x", "warcs": [], "live_fallback": True})
    assert chain.strip() == ""


def _wbc_with_workspace(global_dir, workspace):
    wbc = _Wbc(global_dir)
    wbc._spawner = lambda: SimpleNamespace(plugins_dir=lambda pid: workspace)  # type: ignore[method-assign]
    # is_enabled reads state on disk; stub it False so gateway_needed rests purely on the plugin.
    wbc.is_enabled = lambda pid: False  # type: ignore[method-assign]
    return wbc


def test_gateway_needed_true_for_plugin_only(tmp_path):
    """gateway_needed is True when the project's OWN workspace has a shim, archiving off (decoupling)."""
    ws = tmp_path / "ws"
    _write_plugin(ws, "legacy-shim", backend_host="192.168.29.29")
    wbc = _wbc_with_workspace(tmp_path / "global", ws)
    assert wbc._has_plugin_backends("proj-x") is True
    assert wbc.gateway_needed("proj-x") is True


def test_global_shim_does_not_make_every_project_need_a_gateway(tmp_path):
    """A shim in the GLOBAL registry is visible to every project; it must not turn a wbc-off
    project into a gateway project (auto_proxy then baked the proxy into a golden, 2026-10-15)."""
    _write_plugin(tmp_path / "global", "legacy-shim", backend_host="192.168.29.29")
    (tmp_path / "ws").mkdir()
    wbc = _wbc_with_workspace(tmp_path / "global", tmp_path / "ws")
    assert wbc.gateway_needed("proj-x") is False
    # ...but once a gateway runs, the global shim still joins the chain.
    assert wbc._plugin_backends("proj-x") == [
        ("192.168.29.29", "http://host.docker.internal:8000/_plugin/proj-x")
    ]


def test_gateway_not_needed_without_plugin_or_archiving(tmp_path):
    _write_plugin(tmp_path, "a-ui-plugin")  # no backend_host
    wbc = _Wbc(tmp_path)
    wbc.is_enabled = lambda pid: False  # type: ignore[method-assign]
    assert wbc._has_plugin_backends("proj-x") is False
    assert wbc.gateway_needed("proj-x") is False


def test_set_config_rerenders_for_a_plugin_only_project(tmp_path):
    """Same decoupling on the WRITE path: `set_config` used to gate the re-render on
    `cfg["enabled"]`, so a plugin-only artwork's config.yaml stayed frozen at its first render
    and a throttle change silently did nothing."""
    rendered = {}

    class _W(WbcProxy):
        def __init__(self):
            pass

        def get_config(self, pid):
            return {"enabled": False, "speed": "56k", "target_date": "20010911"}

        def _put_config(self, pid, cfg):
            rendered["cfg"] = cfg

        def _render_config(self, pid, cfg):
            rendered["rendered"] = cfg["speed"]

        def _reload_proxy(self, pid):
            rendered["reloaded"] = True

    out = _W().set_config("p", speed="none")
    assert out["speed"] == "none"
    assert rendered["rendered"] == "none" and rendered["reloaded"] is True
