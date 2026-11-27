"""Continue.dev ignores MCP server `instructions`, so the per-project Continue config must carry
the prompt-injection rule itself as a Continue `rules:` entry (config schema v1)."""

from types import SimpleNamespace

import pytest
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


def _spawner(tmp_path, **kw):
    cfg = {
        "spawner_work_dir": str(tmp_path),
        "state_dir": str(tmp_path),
        "drives_root_path": str(tmp_path),
        "traefik_dynamic_dir": str(tmp_path / "dyn"),
        "stack_network": "net",
        "code_server_image": "img",
        "docker_cmd": "docker",
        "owui_url": "",
        "mcp_token": "secret",
        **kw,
    }
    return Spawner(SimpleNamespace(**cfg))


def _continue_doc(tmp_path, sp):
    assert sp._render_ai_files("7")["ok"]
    return yaml.safe_load((tmp_path / "project_7" / "code-config" / "continue.yaml").read_text())


def test_continue_yaml_without_models_has_no_model_entries(tmp_path, caplog):
    """No model default: unset aliases leave the roles out and log the env var to set."""
    with caplog.at_level("INFO", logger="rvmc.spawner"):
        doc = _continue_doc(tmp_path, _spawner(tmp_path))
    assert doc["models"] == []
    assert "RVMC_CODE_AI_CHAT_MODEL" in caplog.text
    assert "RVMC_CODE_AI_AUTOCOMPLETE_MODEL" in caplog.text


def test_continue_yaml_carries_configured_models(tmp_path):
    sp = _spawner(tmp_path, code_ai_chat_model="chat-a", code_ai_autocomplete_model="coder-b")
    doc = _continue_doc(tmp_path, sp)
    assert [(m["name"], m["model"], m["roles"]) for m in doc["models"]] == [
        ("project-chat", "chat-a", ["chat", "edit", "apply"]),
        ("project-autocomplete", "coder-b", ["autocomplete"]),
    ]
    only_chat = _continue_doc(tmp_path, _spawner(tmp_path, code_ai_chat_model="chat-a"))
    assert [m["name"] for m in only_chat["models"]] == ["project-chat"]


def test_unset_traefik_dir_refuses_to_write_routes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sp = _spawner(tmp_path, traefik_dynamic_dir=None)
    with pytest.raises(RuntimeError, match="RVMC_TRAEFIK_DYNAMIC_DIR"):
        sp.up("7")  # before any compose file or container
    fa = _spawner(tmp_path, traefik_dynamic_dir=None, authentik_host="auth.example.org")
    with pytest.raises(RuntimeError, match="RVMC_TRAEFIK_DYNAMIC_DIR"):
        fa._ensure_fa_file()
    assert list(tmp_path.iterdir()) == []


def test_forward_auth_file_uses_authentik_host(tmp_path):
    sp = _spawner(tmp_path, authentik_host="auth.example.org")
    sp._ensure_fa_file()
    doc = yaml.safe_load((tmp_path / "dyn" / "authentik-fa.yml").read_text())
    fa = doc["http"]["middlewares"]["authentik"]["forwardAuth"]
    assert fa["address"] == "https://auth.example.org/outpost.goauthentik.io/auth/traefik"
    servers = doc["http"]["services"]["authentik-outpost"]["loadBalancer"]["servers"]
    assert servers == [{"url": "https://auth.example.org"}]


def test_forward_auth_file_skipped_without_authentik_host(tmp_path, caplog):
    sp = _spawner(tmp_path, authentik_host="")
    with caplog.at_level("WARNING", logger="rvmc.spawner"):
        sp._ensure_fa_file()
    assert not (tmp_path / "dyn").exists()
    assert "RVMC_AUTHENTIK_HOST" in caplog.text
