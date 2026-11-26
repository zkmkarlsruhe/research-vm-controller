"""PUT /instances/{iid}/hardware is member-level: _validate_hw must refuse memory above
host RAM and oversized video RAM, or one form submit can stall the whole host."""

from __future__ import annotations

import pytest

from rvmc.controller import ResearchController


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    return ResearchController()


def test_memory_capped_at_host_ram(ctl):
    ctl._validate_hw({"memory_mb": ctl._host_ram_mb()})
    with pytest.raises(ValueError, match="memory_mb"):
        ctl._validate_hw({"memory_mb": ctl._host_ram_mb() + 1})
    with pytest.raises(ValueError, match="memory_mb"):
        ctl._validate_hw({"memory_mb": 200_000_000})


def test_video_ram_capped(ctl):
    ctl._validate_hw({"video_ram_kib": 262144})
    with pytest.raises(ValueError, match="video_ram_kib"):
        ctl._validate_hw({"video_ram_kib": 262145})
