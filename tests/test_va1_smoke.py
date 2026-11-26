"""Smoke runs use only controller reads; failures must survive in the report."""

import json
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest

with patch.object(sys, "path", [str(Path(__file__).parents[1] / "scripts"), *sys.path]):
    import va1_smoke as smoke

HELLO = dict.fromkeys(smoke.HELLO_FIELDS, "test") | {
    "version": "1.2.3",
    "protocol": "1.1",
    "max_frame": "2048",
    "boot": "12",
    "tools": "hello,ping,list_processes,screenshot",
    "caps": "",
}
INSTANCE = {"id": "i", "project": "p", "base": "winxp", "state": "running", "work": None}


class Api:
    def __init__(self, *, fault=None, instances=None, alive=True):
        self.calls = []
        self.fault = fault or {}
        self.instances = instances if instances is not None else [INSTANCE]
        self.alive = alive
        self.pings = 0

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        assert method == "GET" and body is None, "smoke must never mutate guests"
        if path in self.fault:
            value = self.fault[path]
            if isinstance(value, Exception):
                raise value
            return deepcopy(value)
        if path == "/instances":
            return self.instances
        if path == "/instances/process/guest?probe=1":
            return {"available": False, "reachable": False, "transport": "none"}
        if path == "/instances/process/work":
            return {"alive": self.alive, "reason": "ok" if self.alive else "warming up"}
        if path.endswith("/guest?probe=1"):
            self.pings += 1
            return {
                "reachable": True,
                "transport": "tcp",
                "info": deepcopy(HELLO),
                "latency_ms": [5, 1, 9, 3, 7][(self.pings - 1) % 5],
            }
        if path.endswith("/guest/processes"):
            return [{"pid": "1", "name": "init"}]
        if path.endswith("/guest/screenshot"):
            return b"\x89PNG\r\n\x1a\nmock paged image"
        pytest.fail(f"unexpected controller call: {path}")


def test_reads_five_pings_hello_processes_and_agent_screenshot():
    api = Api()
    result = smoke.smoke_one(api, INSTANCE)
    assert result["result"] == "pass"
    assert result["ping_ms"] == {"samples": [5, 1, 9, 3, 7], "p50": 5, "max": 9}
    assert result["hello"] == HELLO
    assert result["agent_version"] == "1.2.3" and result["protocol"] == "1.1"
    assert result["tools_count"] == 4 and result["processes"][0]["pid"] == "1"
    assert result["screenshot"]["bytes"] == len(b"\x89PNG\r\n\x1a\nmock paged image")
    assert [path for _, path, _ in api.calls] == ["/instances/i/guest?probe=1"] * 5 + [
        "/instances/i/guest/processes",
        "/instances/i/guest/screenshot",
    ]
    assert "5.0/9.0" in smoke.table([result])


@pytest.mark.parametrize("alive,expected", [(True, "pass"), (False, "fail"), (None, "fail")])
def test_process_work_replaces_agent_checks(alive, expected):
    api = Api(alive=alive)
    result = smoke.smoke_one(api, {**INSTANCE, "id": "process", "work": {"alive": alive}})
    assert result["result"] == expected
    assert result["checks"]["agent"]["state"] == "skip"
    assert result["ping_ms"]["samples"] == []
    assert api.calls == [
        ("GET", "/instances/process/guest?probe=1", None),
        ("GET", "/instances/process/work", None),
    ]


@pytest.mark.parametrize(
    "route,value,check",
    [
        ("guest?probe=1", {"reachable": False, "wire": HELLO}, "hello"),
        ("guest?probe=1", {"reachable": True, "info": {}, "latency_ms": 1}, "hello"),
        ("guest?probe=1", {"reachable": True, "info": HELLO, "latency_ms": -1}, "ping_1"),
        ("guest?probe=1", TimeoutError("timed out"), "ping_1"),
        ("guest/processes", {"error": "unsupported"}, "list_processes"),
        ("guest/processes", TimeoutError("timed out"), "list_processes"),
        ("guest/screenshot", b"", "screenshot"),
        ("guest/screenshot", RuntimeError("bad capture page"), "screenshot"),
    ],
)
def test_failures_do_not_skip_other_reads(route, value, check):
    api = Api(fault={f"/instances/i/{route}": value})
    result = smoke.smoke_one(api, INSTANCE)
    assert result["result"] == "fail"
    assert result["checks"][check]["state"] == "fail"
    assert len(api.calls) == 7


def test_report_continues_after_failed_instance_and_skips_stopped(monkeypatch, tmp_path, capsys):
    api = Api(
        instances=[
            INSTANCE,
            {**INSTANCE, "id": "stopped", "state": "shut off"},
            {**INSTANCE, "id": "other"},
        ],
        fault={"/instances/i/guest/processes": TimeoutError("timeout")},
    )
    monkeypatch.setattr(smoke.golden, "Api", lambda: api)
    monkeypatch.setattr(smoke.golden, "OUT", tmp_path)
    assert smoke.main([]) == 1
    files = list((tmp_path / "smoke").glob("*/report.json"))
    assert len(files) == 1
    report = json.loads(files[0].read_text())
    assert [r["result"] for r in report["results"]] == ["fail", "pass"]
    assert not any("stopped" in path for _, path, _ in api.calls)
    output = capsys.readouterr().out
    assert all(
        label in output
        for label in (
            "instance",
            "project",
            "base",
            "transport",
            "agent version",
            "protocol",
            "ping ms p50/max",
            "tools count",
            "result",
            "report:",
        )
    )
    # Each run gets a distinct directory, even when invoked in the same second.
    assert smoke.main([]) == 1
    assert len(list((tmp_path / "smoke").glob("*/report.json"))) == 2


@pytest.mark.parametrize("fault", [None, {"/instances": ConnectionError("offline")}])
def test_empty_or_failed_discovery_writes_failure(monkeypatch, tmp_path, fault):
    monkeypatch.setattr(smoke.golden, "Api", lambda: Api(instances=[], fault=fault))
    monkeypatch.setattr(smoke.golden, "OUT", tmp_path)
    assert smoke.main([]) == 1
    report = json.loads(next((tmp_path / "smoke").glob("*/report.json")).read_text())
    assert report["result"] == "fail" and report["errors"]


def test_successful_run_returns_zero_and_writes_json(monkeypatch, tmp_path):
    monkeypatch.setattr(smoke.golden, "Api", Api)
    monkeypatch.setattr(smoke.golden, "OUT", tmp_path)
    assert smoke.main([]) == 0
    report = json.loads(next((tmp_path / "smoke").glob("*/report.json")).read_text())
    assert report["result"] == "pass" and not report["errors"]
    assert report["results"][0]["hello"] == HELLO


def test_process_work_error_is_preserved(monkeypatch):
    api = Api(fault={"/instances/process/work": RuntimeError("no work probe")})
    result = smoke.smoke_one(api, {**INSTANCE, "id": "process"})
    assert result["result"] == "fail"
    assert "no work probe" in result["checks"]["work"]["detail"]
