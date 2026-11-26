"""Continue.dev ignores MCP server `instructions`, so the per-project Continue config must carry
the prompt-injection rule itself as a Continue `rules:` entry (config schema v1)."""

from types import SimpleNamespace

import yaml

from rvmc.capabilities import UNTRUSTED_CONTENT_RULE
from rvmc.spawner import Spawner


def test_continue_yaml_parses_and_carries_untrusted_rule(tmp_path):
    cfg = SimpleNamespace(
        spawner_work_dir=str(tmp_path),
        state_dir=str(tmp_path),
        drives_root_path=str(tmp_path),
        traefik_dynamic_dir=str(tmp_path / "dyn"),
        stack_network="net",
        code_server_image="img",
        docker_cmd="docker",
        owui_url="",  # no OWUI note -> no plugins dir needed
        mcp_token="secret",
    )
    sp = Spawner(cfg)
    assert sp._render_ai_files("7")["ok"]
    doc = yaml.safe_load((tmp_path / "project_7" / "code-config" / "continue.yaml").read_text())
    assert doc["schema"] == "v1"
    assert doc["mcpServers"][0]["url"].endswith("/mcp/7/")
    assert doc["rules"] == [
        {
            "name": "vmctl-untrusted-guest-content",
            "alwaysApply": True,
            "rule": UNTRUSTED_CONTENT_RULE,
        }
    ]
