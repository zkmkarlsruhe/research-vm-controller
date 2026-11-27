from pathlib import Path

import pytest
from pydantic import ValidationError

from rvmc.catalog import load_catalog


def test_loader_defaults_and_preserves_work_metadata(tmp_path):
    path = tmp_path / "catalog.yaml"
    path.write_text("""bases:
- id: clean
  path: clean.qcow2
  os: linux
  hw:
    memory_mb: 512
- id: preserved
  path: /images/work.qcow2
  os: macos-7
  kind: work
  artwork: example-work
""")
    catalog = load_catalog(path)
    golden = catalog.get("clean")
    assert golden.kind == "golden"
    assert golden.artwork is None
    assert golden.hw.memory_mb == 512
    assert golden.resolved_path(tmp_path) == tmp_path / "clean.qcow2"
    work = catalog.get("preserved")
    assert work.kind == "work"
    assert work.artwork == "example-work"
    assert work.resolved_path(tmp_path) == Path("/images/work.qcow2")
    with pytest.raises(KeyError, match="not in catalog"):
        catalog.get("missing")


def test_loader_rejects_unknown_kind(tmp_path):
    path = tmp_path / "catalog.yaml"
    path.write_text("bases: [{id: bad, path: disk, os: linux, kind: typo}]")
    with pytest.raises(ValidationError, match="kind"):
        load_catalog(path)


def test_example_catalog_loads_and_holds_goldens_only():
    # per-artwork bases live in RVMC_WORK_CATALOG_DIR, outside the repository
    catalog = load_catalog(Path(__file__).parents[1] / "bases/catalog.example.yaml")
    assert {b.hw.backend for b in catalog.bases} == {"", "q800", "process"}
    assert any(b.hw.aux_disks for b in catalog.bases)  # the OpenCore family
    assert all(base.kind == "golden" and base.artwork is None for base in catalog.bases)
