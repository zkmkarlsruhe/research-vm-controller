"""The proxy's injected top bar adds an <a> to every page; a work that counts links, so the bar
must be switchable per project and render into config.yaml."""

from __future__ import annotations

import yaml

from tests.test_wbc_plugin_chain import _Wbc


def _render(tmp_path, **cfg):
    wbc = _Wbc(tmp_path / "plugins")
    wbc.port = 8888
    wbc._config_file = lambda pid: tmp_path / pid / "config.yaml"
    wbc._admin_password = lambda pid: "x"
    wbc.gateway_for = lambda pid: "10.177.2.1"
    base = {
        "target_date": "20010911",
        "speed": "56k",
        "speed_user_override": True,
        "access_mode": "open",
        "warcs": [],
        "enabled": False,
    }
    return yaml.safe_load(wbc._render_config("p", {**base, **cfg}).read_text())


def test_header_bar_defaults_on(tmp_path):
    assert _render(tmp_path)["header_bar"]["enabled"] is True


def test_header_bar_off_renders_disabled(tmp_path):
    assert _render(tmp_path, header_bar=False)["header_bar"]["enabled"] is False
