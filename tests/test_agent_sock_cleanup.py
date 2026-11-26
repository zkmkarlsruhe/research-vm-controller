"""Agent socket files are unlinked with the domain's overlay/XML once the domain is off; a running
domain (QEMU still holds the fd) and a neighbour with a longer name keep theirs."""

from __future__ import annotations

import types

from rvmc.controller import ResearchController


def _ctl(tmp_path):
    ctl = types.SimpleNamespace(agent_sock_dir=tmp_path)
    ctl._unlink_agent_socks = ResearchController._unlink_agent_socks.__get__(ctl)
    for name in ("rvmc-p-ab.sock", "rvmc-p-ab.1.sock", "rvmc-p-ab.7.sock", "rvmc-p-abc.sock"):
        (tmp_path / name).write_text("")
    return ctl


def test_stopped_domain_loses_its_lane_sockets_only(tmp_path):
    ctl = _ctl(tmp_path)
    ctl._unlink_agent_socks("rvmc-p-ab", types.SimpleNamespace(is_running=lambda: False))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["rvmc-p-abc.sock"]


def test_running_domain_keeps_its_sockets(tmp_path):
    ctl = _ctl(tmp_path)
    ctl._unlink_agent_socks("rvmc-p-ab", types.SimpleNamespace(is_running=lambda: True))
    assert len(list(tmp_path.iterdir())) == 4


def test_undefined_domain_counts_as_not_running(tmp_path):
    def boom():
        raise RuntimeError("domain not found")

    ctl = _ctl(tmp_path)
    ctl._unlink_agent_socks("rvmc-p-ab", types.SimpleNamespace(is_running=boom))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["rvmc-p-abc.sock"]


def test_legacy_retry_classification_and_agent_reachable_are_gone():
    assert not hasattr(ResearchController, "_READ_TOOLS")
    assert not hasattr(ResearchController, "agent_reachable")
