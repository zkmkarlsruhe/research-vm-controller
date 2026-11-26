#!/usr/bin/env python3
"""Read-only post-switch check of every running instance through the rvmc API.

Run on the controller: python3 scripts/va1_smoke.py
Uses golden_acceptance's RVMC_API, RVMC_STATE_DIR and proxy authentication.
Reports land in ~/vmctl/state/acceptance/smoke/<stamp>/report.json.
No guest scripts, conformance writes, lifecycle changes or hypervisor screenshots.
Process instances have no agent; their cached work probe must report alive=True.
Exit 1 on any failed check, discovery failure, or no running instances.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
from datetime import UTC, datetime
from urllib.parse import quote

import golden_acceptance as golden

HELLO_FIELDS = {
    "agent",
    "version",
    "protocol",
    "os",
    "os_version",
    "arch",
    "cs",
    "max_frame",
    "caps",
    "tools",
    "boot",
    "temp",
}


def smoke_one(api: golden.Api, instance: dict) -> dict:
    result: dict = {
        "instance": instance["id"],
        "project": instance["project"],
        "base": instance["base"],
        "transport": None,
        "agent_version": None,
        "protocol": None,
        "tools_count": None,
        "ping_ms": {"samples": [], "p50": None, "max": None},
        "checks": {},
    }
    checks = result["checks"]
    path = f"/instances/{quote(instance['id'], safe='')}"
    process = instance.get("work") is not None
    samples = result["ping_ms"]["samples"]
    statuses = []
    for number in range(5):
        try:
            status = api.call("GET", path + "/guest?probe=1")
            statuses.append(status)
            result["transport"] = status.get("transport")
            if status.get("available") is False and status.get("transport") == "none":
                process = True
                break
            if status.get("reachable") is not True:
                raise ValueError(status.get("detail") or "agent unreachable")
            latency = float(status["latency_ms"])
            if not math.isfinite(latency) or latency < 0:
                raise ValueError("invalid ping latency")
            samples.append(latency)
            checks[f"ping_{number + 1}"] = golden.ok()
        except Exception as exc:
            checks[f"ping_{number + 1}"] = golden.bad(f"{type(exc).__name__}: {exc}")
        if process:
            break
    result["guest_status"] = statuses
    if samples:
        result["ping_ms"].update(p50=statistics.median(samples), max=max(samples))
    if process:
        checks["agent"] = golden.skip("process instance has no guest agent")
        try:
            work = api.call("GET", path + "/work")
            result["work"] = work
            checks["work"] = (golden.ok if work.get("alive") is True else golden.bad)(
                str(work.get("reason", "work probe did not report alive=True"))
            )
        except Exception as exc:
            checks["work"] = golden.bad(f"{type(exc).__name__}: {exc}")
    else:
        try:
            # Only a successful live probe's info is evidence; wire may be a stale cache.
            hello = next(s["info"] for s in reversed(statuses) if s.get("reachable") is True)
            result["hello"] = hello
            missing = HELLO_FIELDS - hello.keys()
            if missing:
                raise ValueError(f"missing hello fields: {', '.join(sorted(missing))}")
            result.update(agent_version=hello["version"], protocol=hello["protocol"])
            tools = set(filter(None, hello["tools"].split(",")))
            result["tools_count"] = len(tools)
            if not hello["version"] or not hello["protocol"].startswith("1."):
                raise ValueError("missing version or unsupported VA1 protocol")
            if int(hello["max_frame"]) <= 0 or not hello["temp"]:
                raise ValueError("invalid max_frame or empty temp")
            if not {"hello", "ping", "list_processes", "screenshot"} <= tools:
                raise ValueError("hello does not advertise required smoke tools")
            checks["hello"] = golden.ok()
        except Exception as exc:
            checks["hello"] = golden.bad(f"{type(exc).__name__}: {exc}")
        try:
            processes = api.call("GET", path + "/guest/processes")
            if not isinstance(processes, list) or any(not isinstance(p, dict) for p in processes):
                raise ValueError("list_processes did not return process rows")
            result["processes"] = processes
            checks["list_processes"] = golden.ok(f"{len(processes)} processes")
        except Exception as exc:
            checks["list_processes"] = golden.bad(f"{type(exc).__name__}: {exc}")
        try:
            # This route holds the capture lock and reassembles/validates VA1 pages server-side.
            shot = api.call("GET", path + "/guest/screenshot")
            if not isinstance(shot, bytes) or not shot.startswith(
                (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")
            ):
                raise ValueError("agent screenshot is not a PNG or JPEG")
            result["screenshot"] = {"bytes": len(shot), "sha256": hashlib.sha256(shot).hexdigest()}
            checks["screenshot"] = golden.ok(f"{len(shot)} bytes; paging handled by controller")
        except Exception as exc:
            checks["screenshot"] = golden.bad(f"{type(exc).__name__}: {exc}")
    result["result"] = golden.verdict(checks)
    return result


def table(results: list[dict]) -> str:
    rows = [
        [
            "instance",
            "project",
            "base",
            "transport",
            "agent version",
            "protocol",
            "ping ms p50/max",
            "tools count",
            "result",
        ]
    ]
    for result in results:
        ping = result["ping_ms"]
        latency = "-" if ping["p50"] is None else f"{ping['p50']:.1f}/{ping['max']:.1f}"
        rows.append(
            [
                str(result[key]) if result[key] is not None else "-"
                for key in ("instance", "project", "base", "transport", "agent_version", "protocol")
            ]
            + [
                latency,
                str(result["tools_count"]) if result["tools_count"] is not None else "-",
                result["result"],
            ]
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join(
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)) for row in rows
    )


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%fZ")
    out = golden.OUT / "smoke" / stamp
    out.mkdir(parents=True, exist_ok=False)
    report: dict = {"stamp": stamp, "api": golden.API, "results": [], "errors": []}
    try:
        api = golden.Api()
        instances = api.call("GET", "/instances")
        for instance in instances:
            if instance["state"] == "running":
                report["results"].append(smoke_one(api, instance))
        if not report["results"]:
            report["errors"].append("no running instances")
    except Exception as exc:
        report["errors"].append(f"{type(exc).__name__}: {exc}")
    failed = bool(report["errors"]) or any(r["result"] == "fail" for r in report["results"])
    report["result"] = "fail" if failed else "pass"
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(table(report["results"]))
    for error in report["errors"]:
        print(error, file=sys.stderr)
    print(f"report: {out / 'report.json'}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
