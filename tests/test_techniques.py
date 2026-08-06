"""Tests for the revival-technique library (rvmc/techniques).

Mirrors artwork-autopsy's catalog tests: a count/fallback lock, a free-text-survives-load regression
guard (catches a silently-dropped field), and a shape test. Plus the two catalog capabilities.
"""

from __future__ import annotations

import pytest

from rvmc.techniques.catalog import get_technique, index_prose, load_techniques, technique_index
from rvmc.techniques.models import Technique

# The seeded technique ids. Update deliberately when the catalog grows (a count-lock, like autopsy's).
SEEDED = {
    "diagnose-wont-run",
    "dead-host-archive-replay",
    "live-endpoint-reshim",
    "raw-socket-transparent-intercept",
    "supply-the-missing-runtime",
    "legacy-file-delivery",
    "drive-the-gui-per-os",
    "freeze-known-good",
    "build-guest-autoheal",
}


def test_catalog_loads_with_fallback():
    techniques, fallback = load_techniques()
    assert len(techniques) == len(SEEDED)
    assert {t.id for t in techniques} == SEEDED
    assert fallback.id == "_fallback"
    assert isinstance(fallback, Technique)


def test_free_text_and_steps_survive_load():
    """Regression guard: every seeded technique must carry non-empty when_to_use, guidance, tools,
    and steps — the failure mode where _build_technique silently drops a field (autopsy hit this)."""
    techniques, _ = load_techniques()
    for t in techniques:
        assert t.when_to_use, f"{t.id}: empty when_to_use"
        assert t.guidance, f"{t.id}: empty guidance"
        assert t.tools, f"{t.id}: no tools listed"
        assert t.steps, f"{t.id}: no steps"
        assert all(isinstance(s, dict) for s in t.steps)


def test_technique_shape_live_endpoint_reshim():
    t = get_technique("live-endpoint-reshim")
    assert t.name and t.problem and t.caveats
    assert "guest_write_file" in t.tools  # the shim is built + delivered into the guest
    assert any(
        "contract" in str(s.get("action", "")) for s in t.steps
    )  # lift-contract step present


def test_tools_reference_real_capabilities():
    """Every tool a technique names must be a real rvmc capability (no dangling references)."""
    from rvmc import capabilities

    real = set(capabilities.REGISTRY)
    techniques, fallback = load_techniques()
    for t in (*techniques, fallback):
        for tool in t.tools:
            assert tool in real, f"{t.id} references unknown capability {tool!r}"


def test_get_technique_unknown_returns_fallback():
    assert get_technique("does-not-exist").id == "_fallback"


def test_malformed_entry_without_id_is_skipped(tmp_path):
    """A technique entry missing `id` must be skipped, not crash the whole catalog load."""
    p = tmp_path / "bad.yaml"
    p.write_text(
        "techniques:\n"
        "  - {id: good, name: Good, when_to_use: use, guidance: go, tools: [x], steps: [{order: 1}]}\n"
        "  - {name: NoId, guidance: broken}\n"  # no id → skipped
        "_fallback: {id: _fallback, name: FB, steps: [{order: 1}]}\n"
    )
    techniques, fallback = load_techniques(str(p))
    assert [t.id for t in techniques] == ["good"]  # bad one dropped, not fatal
    assert fallback.id == "_fallback"


def test_system_prompt_degrades_when_catalog_unavailable(monkeypatch):
    """A missing/corrupt catalog must NOT brick agent startup — fall back to the base playbook."""
    import rvmc.agent as agentmod
    import rvmc.techniques.catalog as cat

    monkeypatch.setattr(
        cat, "index_prose", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    )
    assert agentmod._system_prompt() == agentmod._SYSTEM_PROMPT  # no menu, but it built


def test_index_helpers():
    idx = technique_index()
    assert len(idx) == len(SEEDED)
    assert all({"id", "name", "when_to_use"} <= set(row) for row in idx)
    prose = index_prose()
    assert "live-endpoint-reshim" in prose and prose.startswith("- ")


def test_capabilities_registered_and_callable():
    from rvmc import capabilities

    for name in ("list_revival_techniques", "revival_technique"):
        assert name in capabilities.REGISTRY
        assert capabilities.REGISTRY[name].scope == "catalog"
        assert capabilities.REGISTRY[name].agent is True
    assert len(capabilities.REGISTRY["list_revival_techniques"].fn(None, None, None)) == len(SEEDED)
    recipe = capabilities.REGISTRY["revival_technique"].fn(
        None, None, None, technique_id="dead-host-archive-replay"
    )
    assert recipe["id"] == "dead-host-archive-replay" and recipe["guidance"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
