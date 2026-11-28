import io
import logging
import os

import pytest
from vmctl_core.project import Registry

from rvmc.config import RvmcConfig
from rvmc.controller import ResearchController
from rvmc.libvirt_net import LibvirtNetManager
from rvmc.mcp_access_tokens import McpAccessTokens
from rvmc.state_json import StateFileError, load, save
from rvmc.uploads import UploadStore


@pytest.fixture
def cfg(tmp_path):
    return RvmcConfig(state_dir=tmp_path, drives_root=str(tmp_path / "drives"))


def test_load_only_defaults_for_missing_files(tmp_path):
    path = tmp_path / "state.json"
    assert load(path, []) == []
    path.write_bytes(b"{")
    with pytest.raises(StateFileError, match=str(path)):
        load(path, [])
    assert path.read_bytes() == b"{"
    with pytest.raises(StateFileError, match=str(tmp_path)):
        load(tmp_path, [])


def test_failed_save_preserves_previous_file(tmp_path):
    path = tmp_path / "state.json"
    save(path, ["existing"])
    with pytest.raises(TypeError):
        save(path, [object()])
    assert load(path, []) == ["existing"]
    assert list(tmp_path.iterdir()) == [path]


def test_corrupt_upload_index_survives_add(tmp_path):
    path = tmp_path / "uploads.json"
    path.write_bytes(b"[")
    store = UploadStore(lambda pid: tmp_path)
    with pytest.raises(StateFileError, match=str(path)):
        store.add_stream("alpha", "sample.txt", io.BytesIO(b"sample"), "user")
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b"["


def test_corrupt_net_registry_refuses_allocation(cfg):
    manager = LibvirtNetManager(cfg)
    assert manager.project_net("alpha").index == 0
    path = cfg.state_dir / "project_nets.json"
    path.write_bytes(b'{"map":{"alpha":0')
    restarted = LibvirtNetManager(cfg)
    with pytest.raises(StateFileError, match=str(path)):
        restarted.project_net("beta")
    assert path.read_bytes() == b'{"map":{"alpha":0'


def test_failed_net_write_never_hands_out_an_index(cfg, monkeypatch):
    manager = LibvirtNetManager(cfg)
    assert manager.project_net("alpha").index == 0

    def refuse_replace(src, dst):
        raise PermissionError(dst)

    monkeypatch.setattr(os, "replace", refuse_replace)
    for _ in range(2):
        with pytest.raises(OSError):
            manager.project_net("beta")
    assert manager.for_pid("beta") is None
    assert LibvirtNetManager(cfg).for_pid("alpha").index == 0


@pytest.mark.parametrize("live", [False, True])
def test_controller_only_revokes_orphans_with_live_projects(cfg, live):
    if live:
        Registry(cfg.state_dir).create_project("alpha")
    store = McpAccessTokens(cfg)
    for pid in ("alpha", "beta"):
        store.mint(pid, "user")
    path = cfg.state_dir / "mcp_access_tokens.json"
    original = path.read_bytes()

    ctl = ResearchController(cfg)
    assert ctl.mcp_access_tokens.list("alpha")
    assert bool(McpAccessTokens(cfg).list("beta")) == (not live)
    if not live:
        assert path.read_bytes() == original


def test_controller_with_corrupt_optional_state(cfg, caplog):
    paths = [
        cfg.state_dir / name for name in ("mcp_access_tokens.json", "owui-keys.json", "wbc.json")
    ]
    for path in paths:
        path.write_bytes(b"{")
    Registry(cfg.state_dir).create_project("alpha")

    with caplog.at_level(logging.ERROR):
        ctl = ResearchController(cfg)
    for path in paths:
        assert any(
            str(path) in r.getMessage() and r.levelno >= logging.ERROR for r in caplog.records
        )
    with pytest.raises(StateFileError, match=str(paths[0])):
        ctl.mcp_access_tokens.mint("alpha", "user")
    assert all(path.read_bytes() == b"{" for path in paths)


def test_cached_tokens_preserve_state_damaged_after_startup(cfg):
    store = McpAccessTokens(cfg)
    store.mint("alpha", "user")
    path = cfg.state_dir / "mcp_access_tokens.json"
    path.write_bytes(b"[")
    with pytest.raises(StateFileError, match=str(path)):
        store.mint("beta", "user")
    assert store.list("beta") == []
    assert path.read_bytes() == b"["


@pytest.mark.parametrize(
    ("name", "payload"), [("mcp_access_tokens.json", '{"rows":[null]}'), ("wbc.json", "42")]
)
def test_optional_state_with_invalid_shape_does_not_block_startup(cfg, caplog, name, payload):
    path = cfg.state_dir / name
    path.write_text(payload)
    Registry(cfg.state_dir).create_project("alpha")
    with caplog.at_level(logging.ERROR):
        ResearchController(cfg)
    assert str(path) in caplog.text
    assert path.read_text() == payload


def test_corrupt_token_store_cannot_confirm_revocation(cfg):
    path = cfg.state_dir / "mcp_access_tokens.json"
    path.write_bytes(b"[")
    store = McpAccessTokens(cfg)
    with pytest.raises(StateFileError, match=str(path)):
        store.revoke_project("alpha")
    assert store.resolve("rvmctl_alpha_unknown", "alpha") is None
    assert path.read_bytes() == b"["
