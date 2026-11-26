from pathlib import Path

import pytest

from rvmc.catalog import load_catalog, work_catalog_files

MAIN = "bases:\n- {id: clean, path: clean.qcow2, os: linux}\n"


def _setup(tmp_path, **works):
    main = tmp_path / "catalog.yaml"
    main.write_text(MAIN)
    work_dir = tmp_path / "works"
    work_dir.mkdir()
    for name, body in works.items():
        (work_dir / f"{name}.yaml").write_text(body)
    return main, work_dir


def test_work_catalogs_are_appended_in_file_order(tmp_path):
    main, work_dir = _setup(
        tmp_path,
        b="bases:\n- {id: w2, path: /w/b.qcow2, os: macos-7, kind: work, artwork: work-b}\n",
        a="bases:\n- {id: w1, path: /w/a.qcow2, os: amiga, kind: work, artwork: work-a}\n",
    )
    catalog = load_catalog(main, work_dir)
    assert [b.id for b in catalog.bases] == ["clean", "w1", "w2"]
    assert catalog.get("w1").resolved_path(tmp_path) == Path("/w/a.qcow2")
    assert catalog.get("w2").artwork == "work-b"


def test_missing_or_unset_work_dir_loads_only_the_main_catalog(tmp_path):
    main, _ = _setup(tmp_path)
    assert [b.id for b in load_catalog(main, tmp_path / "nope").bases] == ["clean"]
    assert [b.id for b in load_catalog(main, None).bases] == ["clean"]
    assert work_catalog_files(None) == []


def test_duplicate_id_names_both_files(tmp_path):
    main, work_dir = _setup(tmp_path, a="bases:\n- {id: clean, path: /w/x.qcow2, os: linux}\n")
    with pytest.raises(
        ValueError, match=r"'clean' in .*a\.yaml is already defined in .*catalog\.yaml"
    ):
        load_catalog(main, work_dir)


def test_relative_path_in_work_catalog_is_rejected(tmp_path):
    main, work_dir = _setup(tmp_path, a="bases:\n- {id: w1, path: disk.qcow2, os: linux}\n")
    with pytest.raises(ValueError, match="must be absolute"):
        load_catalog(main, work_dir)


def test_controller_picks_up_a_new_work_catalog(monkeypatch, tmp_path):
    from rvmc.controller import ResearchController

    main, work_dir = _setup(tmp_path)
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(main))
    monkeypatch.setenv("RVMC_WORK_CATALOG_DIR", str(work_dir))
    ctl = ResearchController()
    assert [b.id for b in ctl.catalog().bases] == ["clean"]
    (work_dir / "a.yaml").write_text("bases:\n- {id: w1, path: /w/a.qcow2, os: linux}\n")
    assert [b.id for b in ctl.catalog().bases] == ["clean", "w1"]
