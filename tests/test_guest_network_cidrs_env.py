"""RVMC_GUEST_NETWORK_CIDRS from the env: comma-separated or JSON array, both parse."""

import pytest

from rvmc.config import RvmcConfig


@pytest.mark.parametrize(
    "raw",
    [
        "10.0.0.0/8, 192.168.122.0/24",
        '["10.0.0.0/8", "192.168.122.0/24"]',
        "10.0.0.0/8,192.168.122.0/24,",
    ],
)
def test_env_value_parses(monkeypatch, raw):
    monkeypatch.setenv("RVMC_GUEST_NETWORK_CIDRS", raw)
    assert RvmcConfig().guest_network_cidrs == ["10.0.0.0/8", "192.168.122.0/24"]


def test_default_without_env(monkeypatch):
    monkeypatch.delenv("RVMC_GUEST_NETWORK_CIDRS", raising=False)
    assert RvmcConfig().guest_network_cidrs == ["192.168.122.0/24"]
