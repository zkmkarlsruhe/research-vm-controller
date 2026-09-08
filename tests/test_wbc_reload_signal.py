"""The proxy's live-reload signal has to leave the host.

`wbc-redis-project_<pid>` is a docker-network name: it resolves inside the compose network and
nowhere else. The controller runs on the host, so connecting to it always failed and the reload was
a silent no-op — a config change looked applied and changed nothing until the container restarted.
"""

from types import SimpleNamespace

from rvmc.wbc import WbcProxy


def test_reload_publishes_through_the_container(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: calls.append(cmd) or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    w = WbcProxy.__new__(WbcProxy)
    w.docker = ["docker"]
    w._reload_proxy("demo")

    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:3] == ["docker", "exec", "wbc-redis-project_demo"]
    assert cmd[3:] == ["redis-cli", "publish", "wayback:config_reload", "reload"]


def test_reload_never_raises_when_the_container_is_gone(monkeypatch):
    def boom(cmd, **kw):
        raise OSError("no such container")

    monkeypatch.setattr("subprocess.run", boom)
    w = WbcProxy.__new__(WbcProxy)
    w.docker = ["docker"]
    w._reload_proxy("demo")  # a stopped stack must not fail the config write
