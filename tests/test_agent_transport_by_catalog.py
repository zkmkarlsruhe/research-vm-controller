"""The agent transport follows the catalog, not a leftover socket file (tcp_helper left unix sockets behind)."""

from pathlib import Path
from types import SimpleNamespace

from rvmc.controller import _uses_vioser


def _ctl(tmp_path: Path, agent_channel: bool | None, sock: bool):
    path = tmp_path / "rvmc-p-abc123.sock"
    if sock:
        path.write_text("")

    def catalog():
        if agent_channel is None:
            raise KeyError("no catalog")
        base = SimpleNamespace(hw=SimpleNamespace(agent_channel=agent_channel), os="mac-os-x-tiger")
        return SimpleNamespace(get=lambda _id: base)

    return SimpleNamespace(
        agent_sock_path=lambda _name: path, catalog=catalog, _base_os=lambda _inst: "mac-os-x-tiger"
    )


def test_stale_socket_without_channel_uses_tcp(tmp_path):
    inst = SimpleNamespace(domain_name="rvmc-p-abc123", base_id="osx-tiger")
    assert _uses_vioser(_ctl(tmp_path, False, True), inst) is False


def test_channel_with_socket_uses_vioser(tmp_path):
    inst = SimpleNamespace(domain_name="rvmc-p-abc123", base_id="win10")
    assert _uses_vioser(_ctl(tmp_path, True, True), inst) is True


def test_channel_without_socket_is_not_vioser(tmp_path):
    inst = SimpleNamespace(domain_name="rvmc-p-abc123", base_id="win10")
    assert _uses_vioser(_ctl(tmp_path, True, False), inst) is False


def test_unknown_base_falls_back_to_the_socket(tmp_path):
    inst = SimpleNamespace(domain_name="rvmc-p-abc123", base_id="gone")
    assert _uses_vioser(_ctl(tmp_path, None, True), inst) is True
