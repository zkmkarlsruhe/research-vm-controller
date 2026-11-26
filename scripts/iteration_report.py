#!/usr/bin/env python3
"""Document one treatment of an artwork instance; leave the conservation decision empty.

See docs/iteration-report.md for record formats, thresholds and capture requirements.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import os
import re
import struct
import subprocess
import sys
import time
import wave
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import golden_acceptance as golden

TIMES = (0, 30, 60)


def read_record(path: Path) -> dict:
    record = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(record, dict):
        raise ValueError(f"{path}: expected a JSON object")
    behaviour = record.get("behaviour", {})
    if not isinstance(behaviour, dict):
        raise ValueError(f"{path}: behaviour must be an object")
    for field in ("guest", "audio"):
        if not isinstance(behaviour.get(field, {}), dict):
            raise ValueError(f"{path}: behaviour.{field} must be an object")
    if not isinstance(behaviour.get("audio", {}).get("file", "audio-60s.wav"), str):
        raise ValueError(f"{path}: audio file must be a string")
    return record


def validate_identity(reference: dict, other: dict, *, required: bool = True) -> None:
    for key in ("project", "instance"):
        value = reference.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"reference needs a non-empty {key}")
        if (required or key in other) and other.get(key) != value:
            raise ValueError(f"{key} mismatch: reference {value!r}, record {other.get(key)!r}")


def artifact(record_path: Path, name: str) -> Path:
    root = record_path.resolve().parent
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"artifact outside record directory: {name}")
    return path


def audio_levels(path: Path) -> dict:
    """Measure uncompressed integer PCM WAV in dBFS, independently for each channel."""
    with wave.open(str(path), "rb") as wav:
        width, channels, rate = wav.getsampwidth(), wav.getnchannels(), wav.getframerate()
        if wav.getcomptype() != "NONE" or width not in (1, 2, 3, 4):
            raise ValueError("expected 8/16/24/32-bit integer PCM WAV")
        peaks = [0] * channels
        squares = [0] * channels
        frames = 0
        while data := wav.readframes(8192):
            if len(data) % (width * channels):
                raise ValueError("incomplete PCM frame")
            frames += len(data) // (width * channels)
            if width == 3:
                samples = (
                    int.from_bytes(data[i : i + 3], "little", signed=True)
                    for i in range(0, len(data), 3)
                )
            else:
                fmt = {1: "B", 2: "h", 4: "i"}[width]
                samples = (
                    s[0] - (128 if width == 1 else 0) for s in struct.iter_unpack("<" + fmt, data)
                )
            for i, sample in enumerate(samples):
                channel = i % channels
                peaks[channel] = max(peaks[channel], abs(sample))
                squares[channel] += sample * sample
        if not frames or frames != wav.getnframes():
            raise ValueError("empty or truncated WAV")
    full_scale = 1 << (8 * width - 1)

    def db(value: float) -> float:
        return 20 * math.log10(value / full_scale) if value else -math.inf

    return {
        "channels": channels,
        "rate": rate,
        "duration": frames / rate,
        "peak": [db(p) for p in peaks],
        "rms": [db(math.sqrt(s / frames)) for s in squares],
    }


def level_delta(before: float, after: float) -> float:
    # Equal silence is stable; a transition to/from silence is an infinite difference.
    return 0.0 if before == after else abs(after - before)


def compare(
    reference: dict,
    acceptance: dict,
    reference_path: Path,
    acceptance_path: Path,
    *,
    screen_threshold: float = 0.01,
    pixel_threshold: int = 24,
    audio_peak_db: float = 3.0,
    audio_rms_db: float = 3.0,
    audio_duration_s: float = 2.0,
) -> list[dict]:
    rows = []

    def add(criterion: str, state: str, detail: str, threshold: str) -> None:
        rows.append(dict(criterion=criterion, state=state, detail=detail, threshold=threshold))

    before, after = reference.get("behaviour", {}), acceptance.get("behaviour", {})
    for second in TIMES:
        limit = f"share <= {screen_threshold:g}; grey difference > {pixel_threshold} / 255"
        name = f"screen-{second:03d}s.png"
        try:
            for behaviour in (before, after):
                if f"screen_{second}_error" in behaviour:
                    raise ValueError(behaviour[f"screen_{second}_error"])
            a, size_a = golden.gray(artifact(reference_path, name).read_bytes())
            b, size_b = golden.gray(artifact(acceptance_path, name).read_bytes())
            if not a or not b:
                raise ValueError("empty decoded image")
            share = golden.diff_fraction(a, b, pixel_threshold)
            state = "PASS" if size_a == size_b and share <= screen_threshold else "FAIL"
            add(f"Screen {second} s", state, f"{share:.6%} changed; {size_a} / {size_b}", limit)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            add(f"Screen {second} s", "REVIEW", f"Evidence unavailable: {exc}", limit)

    try:
        levels = []
        for record_path, behaviour in ((reference_path, before), (acceptance_path, after)):
            audio = behaviour.get("audio", {})
            # reference.py uses timeout(1) to end parecord, hence a successful capture has rc 124.
            if audio.get("rc", 0) not in (0, 124) or audio.get("error"):
                raise ValueError(f"audio capture failed: {audio}")
            levels.append(audio_levels(artifact(record_path, audio.get("file", "audio-60s.wav"))))
        a_levels, b_levels = levels
        same_layout = (a_levels["channels"], a_levels["rate"]) == (
            b_levels["channels"],
            b_levels["rate"],
        )
        add(
            "Audio format",
            "PASS" if same_layout else "FAIL",
            f"{a_levels['channels']} ch / {a_levels['rate']} Hz; "
            f"{b_levels['channels']} ch / {b_levels['rate']} Hz",
            "same channels and sample rate",
        )
        duration_delta = abs(a_levels["duration"] - b_levels["duration"])
        add(
            "Audio duration",
            "PASS" if duration_delta <= audio_duration_s else "FAIL",
            f"{a_levels['duration']:.3f} s / {b_levels['duration']:.3f} s",
            f"absolute difference <= {audio_duration_s:g} s",
        )
        for channel in range(max(a_levels["channels"], b_levels["channels"])):
            for metric, db_limit in (("peak", audio_peak_db), ("rms", audio_rms_db)):
                threshold = f"absolute difference <= {db_limit:g} dB"
                if channel >= min(a_levels["channels"], b_levels["channels"]):
                    add(f"Audio ch {channel + 1} {metric}", "REVIEW", "Channel missing", threshold)
                    continue
                old, new = a_levels[metric][channel], b_levels[metric][channel]
                delta = level_delta(old, new)
                add(
                    f"Audio ch {channel + 1} {metric}",
                    "PASS" if delta <= db_limit else "FAIL",
                    f"{old:.3f} / {new:.3f} dBFS; difference {delta:.3f} dB",
                    threshold,
                )
    except (OSError, ValueError, EOFError, wave.Error) as exc:
        add(
            "Audio",
            "REVIEW",
            f"Evidence unavailable: {exc}",
            f"peak <= {audio_peak_db:g} dB; RMS <= {audio_rms_db:g} dB; duration <= {audio_duration_s:g} s",
        )

    old_guest, new_guest = before.get("guest", {}), after.get("guest", {})
    old_reachable, new_reachable = old_guest.get("reachable"), new_guest.get("reachable")
    state = "REVIEW"
    if "guest_error" not in before and "guest_error" not in after:
        if old_reachable is True and new_reachable is False:
            state = "FAIL"
        elif old_reachable is True and new_reachable is True:
            old_state, new_state = old_guest.get("state"), new_guest.get("state")
            if old_state == "ok" and new_state == "slow":
                state = "FAIL"
            elif old_state == new_state and new_state in (None, "ok"):
                state = "PASS"
    add(
        "Agent state",
        state,
        f"reachable {old_reachable} / {new_reachable}; "
        f"state {old_guest.get('state')} / {new_guest.get('state')}; "
        f"probe errors {before.get('guest_error', '')} / {after.get('guest_error', '')}",
        "both reachable; unchanged healthy state (other transitions require review)",
    )
    old_vm, new_vm = old_guest.get("vm"), new_guest.get("vm")
    vm_state = "REVIEW"
    if "guest_error" in before or "guest_error" in after:
        vm_state = "REVIEW"
    elif old_vm == new_vm == "running":
        vm_state = "PASS"
    elif old_vm == "running" and new_vm is not None and new_vm != "running":
        vm_state = "FAIL"
    add("Guest VM", vm_state, f"{old_vm} / {new_vm}", "both running")
    return rows


def capture(api: golden.Api, reference: dict, out: Path) -> Path:
    """Capture the running instance without changing its power state or guest files."""
    iid = reference["instance"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", iid):
        raise ValueError("instance id must contain only letters, digits, underscores or hyphens")
    out.mkdir(parents=True, exist_ok=False)
    behaviour: dict = {}
    record = {
        "project": reference["project"],
        "instance": iid,
        "date": datetime.now(UTC).isoformat(),
        "started": time.time(),
        "behaviour": behaviour,
    }
    try:
        behaviour["guest"] = api.call("GET", f"/instances/{iid}/guest?probe=1", timeout=60)
    except Exception as exc:
        behaviour["guest_error"] = str(exc)
    start = time.monotonic()
    for second in TIMES:
        time.sleep(max(0, start + second - time.monotonic()))
        try:
            shot = api.call("GET", f"/instances/{iid}/screenshot")
            (out / f"screen-{second:03d}s.png").write_bytes(shot)
        except Exception as exc:
            behaviour[f"screen_{second}_error"] = str(exc)
    audio: dict = {"file": "audio-60s.wav"}
    behaviour["audio"] = audio
    try:
        result = subprocess.run(
            [
                "ffmpeg",
                "-nostdin",
                "-v",
                "error",
                "-n",
                "-f",
                "pulse",
                "-i",
                f"rvmc-{iid}.monitor",
                "-t",
                "60",
                "-ar",
                "48000",
                "-ac",
                "2",
                "-c:a",
                "pcm_s16le",
                str(out / "audio-60s.wav"),
            ],
            capture_output=True,
            text=True,
            timeout=75,
            check=False,
        )
        audio.update(rc=result.returncode, err=result.stderr[-1000:])
    except (OSError, subprocess.SubprocessError) as exc:
        audio["error"] = str(exc)
    record["finished"] = time.time()
    path = out / "acceptance.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return path


def cell(value: object) -> str:
    return html.escape(str(value)).replace("|", "&#124;").replace("\n", "<br>")


def json_block(value: object) -> str:
    return "\n".join(
        "    " + line for line in json.dumps(value, indent=2, ensure_ascii=False).splitlines()
    )


def report_md(
    reference: dict,
    treatment: dict,
    acceptance: dict,
    rows: list[dict],
    sources: dict[str, Path],
    output: Path,
) -> str:
    lines = [
        "# Iteration report",
        "",
        "## Work and instance",
        "",
        f"- Work: {cell(treatment.get('work', reference.get('work', reference['project'])))}",
        f"- Project: {cell(reference['project'])}",
        f"- Instance: {cell(reference['instance'])}",
        "",
        "## Reference",
        "",
        f"- Date: {cell(reference.get('date', 'not recorded'))}",
        "- Disk hashes below are recorded values, not a fresh verification of disk contents.",
        "",
    ]
    for label, path in sources.items():
        link = quote(os.path.relpath(path.resolve(), output.resolve().parent), safe="/")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"- {label}: [{cell(path.name)}]({link}); SHA256 `{digest}`")
    lines += [
        "",
        "### Disks, backing chains and compare results",
        "",
        json_block(reference.get("disks", [])),
        "",
        "### Stop / start results",
        "",
        json_block({key: reference.get(key) for key in ("stop", "start", "agent_after_s")}),
        "",
        "## Treatment",
        "",
        f"- Reason: {cell(treatment.get('reason', ''))}",
        f"- Decided by: {cell(treatment.get('decided_by', ''))}",
        "",
        "### Changes",
        "",
    ]
    for index, change in enumerate(treatment.get("changes", []), 1):
        if isinstance(change, str):
            lines.append(f"- {cell(change)}")
        else:
            lines += [f"- Change {index}:", ""]
            lines += ["    " + line for line in json_block(change).splitlines()]
            lines.append("")
    lines += [
        "",
        "### Complete treatment record",
        "",
        json_block(treatment),
        "",
        "## Comparison",
        "",
        f"Acceptance date: {cell(acceptance.get('date', 'not recorded'))}.",
        "",
        "PASS/FAIL are measurement results only. REVIEW means missing evidence or a change requiring interpretation.",
        "Values are reference / acceptance. Screens and level statistics do not prove artistic equivalence.",
        "",
        "| Criterion | Result | Measurement | Threshold |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(cell(row[k]) for k in ("criterion", "state", "detail", "threshold"))
            + " |"
        )
    lines += ["", "### Capture evidence", ""]
    for label, record in (("Reference", reference), ("Acceptance", acceptance)):
        path = sources[label]
        behaviour = record.get("behaviour", {})
        names = [
            *(f"screen-{s:03d}s.png" for s in TIMES),
            behaviour.get("audio", {}).get("file", "audio-60s.wav"),
        ]
        for name in names:
            try:
                evidence = artifact(path, name)
                if evidence.is_file():
                    link = quote(os.path.relpath(evidence, output.resolve().parent), safe="/")
                    lines.append(f"- {label}: [{cell(name)}]({link})")
            except ValueError:
                pass  # The comparison records unsafe/missing evidence as REVIEW.
        lines += ["", f"{label} guest / capture metadata:", "", json_block(behaviour), ""]
    lines += ["## Open questions", ""]
    for field in ("reason", "decided_by", "changes"):
        if not treatment.get(field):
            lines.append(f"- Treatment field missing: {field}.")
    for row in rows:
        if row["state"] != "PASS":
            lines.append(f"- {cell(row['criterion'])} ({row['state']}): {cell(row['detail'])}")
    for question in treatment.get("open_questions", []):
        lines.append(f"- {cell(question)}")
    lines += [
        "- Conservator's questions:",
        "",
        "## Decision (conservator)",
        "",
        "- Decision:",
        "- Rationale:",
        "- Conditions / further treatment:",
        "- Conservator:",
        "- Date:",
        "- Signature:",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--treatment", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--acceptance", type=Path, help="existing acceptance/reference-format JSON")
    group.add_argument(
        "--capture", type=Path, metavar="NEW_DIR", help="capture the running reference instance"
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="new Markdown file; never overwritten"
    )
    parser.add_argument("--screen-threshold", type=float, default=0.01)
    parser.add_argument("--pixel-threshold", type=int, default=24)
    parser.add_argument("--audio-peak-db", type=float, default=3.0)
    parser.add_argument("--audio-rms-db", type=float, default=3.0)
    parser.add_argument("--audio-duration-s", type=float, default=2.0)
    args = parser.parse_args(argv)
    thresholds = {
        key: getattr(args, key)
        for key in (
            "screen_threshold",
            "pixel_threshold",
            "audio_peak_db",
            "audio_rms_db",
            "audio_duration_s",
        )
    }
    if any(not math.isfinite(v) or v < 0 for v in thresholds.values()):
        parser.error("thresholds must be finite and non-negative")
    if args.screen_threshold > 1 or args.pixel_threshold > 255:
        parser.error("screen threshold must be <= 1 and pixel threshold <= 255")
    try:
        reference, treatment = read_record(args.reference), read_record(args.treatment)
        validate_identity(reference, treatment, required=False)
        for field in ("changes", "open_questions"):
            if not isinstance(treatment.get(field, []), list):
                raise ValueError(f"treatment {field} must be a list")
        if args.output.exists():
            raise ValueError(f"output already exists: {args.output}")
        acceptance_path = args.acceptance
        if args.capture:
            acceptance_path = capture(golden.Api(), reference, args.capture)
        acceptance = read_record(acceptance_path)
        validate_identity(reference, acceptance)
        rows = compare(reference, acceptance, args.reference, acceptance_path, **thresholds)
        sources = {
            "Reference": args.reference,
            "Treatment": args.treatment,
            "Acceptance": acceptance_path,
        }
        markdown = report_md(reference, treatment, acceptance, rows, sources, args.output)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(markdown)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Report: {args.output}")
    return 1 if any(row["state"] == "FAIL" for row in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
