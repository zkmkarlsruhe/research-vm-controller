"""Host settings that have no default in rvmc (they are per-deployment): give every test a
neutral value so code paths that need them run; tests of the unset case override them."""

import pytest


@pytest.fixture(autouse=True)
def _deployment_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_WBC_IMAGE", "registry.example/wayback-cache-proxy:test")
    monkeypatch.setenv("RVMC_TRAEFIK_DYNAMIC_DIR", str(tmp_path / "traefik-dynamic"))
