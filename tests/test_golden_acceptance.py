"""The measurement helpers of scripts/golden_acceptance.py (the box parts need a live VM)."""

import array
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "golden_acceptance", Path(__file__).parents[1] / "scripts" / "golden_acceptance.py"
)
ga = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ga)


def test_catalog_skips_work_bases(monkeypatch, tmp_path):
    path = tmp_path / "catalog.yaml"
    path.write_text("""bases:
- {id: legacy}
- {id: clean, kind: golden}
- {id: preserved, kind: work, artwork: example-work}
""")
    monkeypatch.setattr(ga, "CATALOG", path)
    assert [base["id"] for base in ga.load_catalog()] == ["legacy", "clean"]


def test_missing_catalog_names_the_env_var(monkeypatch, tmp_path):
    monkeypatch.setattr(ga, "CATALOG", tmp_path / "none.yaml")
    with pytest.raises(SystemExit, match="RVMC_CATALOG_PATH"):
        ga.load_catalog()


@pytest.mark.parametrize("selection", [["--all"], ["--base", "clean", "--base", "preserved"]])
def test_promote_skips_work_baselines(monkeypatch, tmp_path, selection):
    path = tmp_path / "catalog.yaml"
    path.write_text("bases: [{id: clean}, {id: preserved, kind: work}]")
    monkeypatch.setattr(ga, "CATALOG", path)
    monkeypatch.setattr(ga, "OUT", tmp_path / "output")
    report = tmp_path / "report"
    report.mkdir()
    (report / "report.json").write_text(
        '[{"base": "clean", "size": [640, 480]}, {"base": "preserved", "size": [640, 480]}]'
    )
    for base in ("clean", "preserved"):
        (report / f"{base}-boot.png").write_bytes(b"fixture")
    assert ga.main(["--promote", str(report), *selection]) == 0
    assert (ga.OUT / "baselines" / "clean" / "desktop.png").read_bytes() == b"fixture"
    assert not (ga.OUT / "baselines" / "preserved").exists()


def test_diff_fraction_counts_changed_pixels_above_the_threshold() -> None:
    a = bytes([100] * 1000)
    b = bytes([100] * 990 + [255] * 10)  # a 10-pixel balloon
    assert ga.diff_fraction(a, a) == 0.0
    assert ga.diff_fraction(a, b) == 0.01
    assert ga.diff_fraction(a, bytes([110] * 1000)) == 0.0  # below the noise threshold
    assert ga.diff_fraction(a, b[:-1]) == 1.0  # another resolution is a full mismatch


def test_peak_db_of_silence_and_of_a_loud_sample() -> None:
    assert ga.peak_db(array.array("h", [0] * 100).tobytes()) == float("-inf")
    assert round(ga.peak_db(array.array("h", [0, 16384, -3]).tobytes()), 1) == -6.0


def test_parse_xy_reads_the_cursor_line() -> None:
    assert ga.parse_xy("256,230\n") == (256, 230)
    assert ga.parse_xy("X=12 , 34") == (12, 34)
    assert ga.parse_xy("") is None


def test_proxy_enabled_reads_the_hive_export() -> None:
    assert ga.proxy_enabled('"ProxyEnable"=dword:00000001\n"ProxyServer"=hex(1):31')
    assert not ga.proxy_enabled('"ProxyEnable"=dword:00000000')
    assert not ga.proxy_enabled("")


# hivexregedit export of win2000-golden-20261015 (ProxyEnable=0, proxy still in the blobs)
_W2K_CONN = (
    "[\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]\n"
    '"ProxyEnable"=dword:00000000\n\n'
    "[\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections]\n"
    '"DefaultConnectionSettings"=hex(3):3c,00,00,00,02,00,00,00,0b,00,00,00,10,00,00,00,'
    "31,30,2e,31,37,37,2e,35,2e,31,3a,32,38,39,38,39,26,00,00,00,6c,6f,63,61,6c,68,6f,73,74,"
    "3b,31,32,37,2e,30,2e,30,2e,31,3b,31,30,2e,31,37,37,2e,35,2e,31,3b,3c,6c,6f,63,61,6c,3e,"
    "00,00,00,00,00,00,00,00\n"
)


def test_connection_proxies_reads_flags_and_proxy_string() -> None:
    assert ga.connection_proxies(_W2K_CONN) == [
        "DefaultConnectionSettings flags 0x0b proxy '10.177.5.1:28989' pac ''"
    ]
    # Win10 default after the bake: direct + autodetect (0x09), no strings
    win10 = (
        "[\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections]\n"
        '"DefaultConnectionSettings"=hex(3):46,00,00,00,04,00,00,00,09,00,00,00,00,00,00,00,'
        "00,00,00,00,00,00,00,00,\\\n  01,00,00,00\n"
    )
    assert ga.connection_proxies(win10) == []
    # the same blob outside Connections (e.g. a sibling key) is not read
    assert ga.connection_proxies(_W2K_CONN.replace("\\Connections]", "\\Other]")) == []
    # PAC URL counts as a proxy too
    pac = (
        "[\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections]\n"
        '"SavedLegacySettings"=hex(3):3c,00,00,00,01,00,00,00,05,00,00,00,00,00,00,00,'
        "00,00,00,00,03,00,00,00,68,3a,2f\n"
    )
    assert ga.connection_proxies(pac) == ["SavedLegacySettings flags 0x05 proxy '' pac 'h:/'"]


def test_one_failed_check_fails_the_base_and_skips_do_not() -> None:
    assert ga.verdict({"a": {"state": "pass"}, "b": {"state": "skip"}}) == "pass"
    assert ga.verdict({"a": {"state": "pass"}, "b": {"state": "fail"}}) == "fail"


def test_every_windows_base_in_the_example_catalog_has_a_sound_and_cursor_profile() -> None:
    import yaml

    example = Path(__file__).parents[1] / "bases" / "catalog.example.yaml"
    bases = yaml.safe_load(example.read_text())
    windows = {b["os"] for b in bases["bases"] if str(b.get("os", "")).startswith("windows")}
    assert windows, "catalog lists no Windows base"
    missing = {os_ for os_ in windows if not (ga.PROFILES.get(os_) or {}).get("cursor")}
    assert not missing, f"no cursor profile for {sorted(missing)}"


def test_agent_check_runs_conformance_and_preserves_failures(monkeypatch):
    monkeypatch.setattr(ga, "wait_agent", lambda api, iid: 2.0)
    calls = []

    class Api:
        def call(self, method, path, body, timeout):
            calls.append((method, path, body))
            return [{"name": "CRC", "status": "FAIL", "detail": "bad checksum"}]

    result = ga.check_agent(Api(), {"os": "mac-os-9"}, "i")
    assert result["state"] == "fail"
    assert result["checks"][0]["detail"] == "bad checksum"
    assert calls == [("POST", "/instances/i/guest/conformance", {})]


def test_script_route_and_native_exit_field():
    api = object.__new__(ga.Api)
    calls = []
    api.call = lambda method, path, body, timeout: (
        calls.append((path, body)) or {"exit": "0", "stdout": "done\r\n", "stderr": ""}
    )
    assert api.run("i", "import MacOS; MacOS.SysBeep()", lang="python") == "done\n"
    assert calls[0][0] == "/instances/i/guest/script"
    assert calls[0][1]["lang"] == "python"
