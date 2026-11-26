"""Synthetic conservation records; real PNG decoding and integer PCM WAV measurements."""

import json
import math
import struct
import subprocess
import sys
import wave
import zlib
from pathlib import Path
from unittest.mock import patch

import pytest

with patch.object(sys, "path", [str(Path(__file__).parents[1] / "scripts"), *sys.path]):
    import iteration_report as report


def png(path, pixels=None, width=10, height=10):
    pixels = pixels if pixels is not None else [100] * (width * height)

    def chunk(kind, data):
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    scanlines = b"".join(b"\0" + bytes(pixels[y * width : (y + 1) * width]) for y in range(height))
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(scanlines))
        + chunk(b"IEND", b"")
    )


def wav(path, samples=(8192, 16384), width=2, rate=8000, frames=8000):
    with wave.open(str(path), "wb") as stream:
        stream.setparams((len(samples), width, rate, 0, "NONE", "not compressed"))
        frame = b"".join(
            (sample + (128 if width == 1 else 0)).to_bytes(width, "little", signed=width != 1)
            for sample in samples
        )
        stream.writeframes(frame * frames)


@pytest.fixture
def records(tmp_path):
    paths = []
    for name in ("reference", "acceptance"):
        directory = tmp_path / name
        directory.mkdir()
        record = {
            "project": "artwork",
            "instance": "i123",
            "date": "2026-11-26",
            "behaviour": {
                "guest": {"reachable": True, "state": "ok", "vm": "running"},
                "audio": {"file": "audio-60s.wav", "rc": 124 if name == "reference" else 0},
            },
            "disks": [
                {
                    "overlay": "disk.qcow2",
                    "sha256_overlay": "a" * 64,
                    "sha256_flat": "b" * 64,
                    "sha256_backing": "c" * 64,
                    "compare_rc": 0,
                    "compare": "Images are identical.",
                    "chain": [{"file": "old.qcow2", "format": "qcow2", "snapshots": ["before"]}],
                }
            ],
            "stop": {"ok": True},
            "start": {"ok": True},
            "agent_after_s": 5.0,
        }
        path = directory / f"{name}.json"
        path.write_text(json.dumps(record))
        paths.append(path)
        for second in report.TIMES:
            png(directory / f"screen-{second:03d}s.png")
        wav(directory / "audio-60s.wav")
    return paths


def compare(paths, **kwargs):
    return {
        row["criterion"]: row
        for row in report.compare(*(report.read_record(p) for p in paths), *paths, **kwargs)
    }


def test_identical_records_pass_with_timeout_audio_rc(records):
    rows = compare(records)
    assert len(rows) == 11
    assert {row["state"] for row in rows.values()} == {"PASS"}


def test_screens_match_time_points_and_thresholds_include_boundary(records):
    png(records[1].parent / "screen-030s.png", [255] + [100] * 99)
    assert compare(records)["Screen 30 s"]["state"] == "PASS"
    rows = compare(records, screen_threshold=0.009)
    assert rows["Screen 30 s"]["state"] == "FAIL"
    assert rows["Screen 0 s"]["state"] == rows["Screen 60 s"]["state"] == "PASS"
    assert compare(records, pixel_threshold=155)["Screen 30 s"]["state"] == "PASS"


def test_dimensions_fail_even_with_same_pixel_count_and_permissive_threshold(records):
    png(records[1].parent / "screen-000s.png", width=20, height=5)
    assert compare(records, screen_threshold=1)["Screen 0 s"]["state"] == "FAIL"


def test_missing_and_corrupt_evidence_require_review(records):
    (records[0].parent / "screen-030s.png").unlink()
    (records[1].parent / "screen-060s.png").write_bytes(b"not png")
    (records[1].parent / "audio-60s.wav").write_bytes(b"not wav")
    rows = compare(records)
    assert rows["Screen 0 s"]["state"] == "PASS"
    assert rows["Screen 30 s"]["state"] == rows["Screen 60 s"]["state"] == "REVIEW"
    assert rows["Audio"]["state"] == "REVIEW"


def test_audio_metrics_are_per_channel_and_detect_swaps(records):
    wav(records[1].parent / "audio-60s.wav", samples=(16384, 8192))
    rows = compare(records)
    for channel in (1, 2):
        for metric in ("peak", "rms"):
            assert rows[f"Audio ch {channel} {metric}"]["state"] == "FAIL"
    assert compare(records, audio_peak_db=7, audio_rms_db=7)["Audio ch 1 rms"]["state"] == "PASS"


@pytest.mark.parametrize("width", [1, 2, 3, 4])
def test_pcm_widths_silence_and_signed_full_scale(tmp_path, width):
    path = tmp_path / "test.wav"
    wav(path, samples=(0, -(1 << (width * 8 - 1))), width=width)
    levels = report.audio_levels(path)
    assert levels["peak"] == levels["rms"] == [-math.inf, 0.0]
    assert report.level_delta(-math.inf, -math.inf) == 0
    assert report.level_delta(-math.inf, -20) == math.inf


def test_audio_format_duration_and_missing_channel(records):
    wav(records[1].parent / "audio-60s.wav", samples=(8192,), rate=4000, frames=16000)
    rows = compare(records)
    assert rows["Audio format"]["state"] == rows["Audio duration"]["state"] == "FAIL"
    assert rows["Audio ch 2 peak"]["state"] == "REVIEW"


@pytest.mark.parametrize("frames", [0, 8000])
def test_empty_and_truncated_audio_rejected(tmp_path, frames):
    path = tmp_path / "test.wav"
    wav(path, frames=frames)
    if frames:
        path.write_bytes(path.read_bytes()[:-4])
    with pytest.raises(ValueError, match="empty or truncated"):
        report.audio_levels(path)


@pytest.mark.parametrize(
    ("old", "new", "state"),
    [
        ({"reachable": True, "state": "ok"}, {"reachable": False}, "FAIL"),
        ({"reachable": True, "state": "ok"}, {"reachable": True, "state": "slow"}, "FAIL"),
        ({"reachable": False}, {"reachable": True}, "REVIEW"),
        ({"reachable": False}, {"reachable": False}, "REVIEW"),
        ({}, {}, "REVIEW"),
    ],
)
def test_agent_regressions_and_unknown_states(records, monkeypatch, old, new, state):
    monkeypatch.setattr(report.golden, "gray", lambda _: (b"a", (1, 1)))
    for path, guest in zip(records, (old, new), strict=True):
        record = report.read_record(path)
        record["behaviour"]["guest"] = guest
        path.write_text(json.dumps(record))
    assert compare(records)["Agent state"]["state"] == state


def test_recorded_capture_errors_override_existing_files(records, monkeypatch):
    monkeypatch.setattr(report.golden, "gray", lambda _: (b"a", (1, 1)))
    record = report.read_record(records[1])
    record["behaviour"].update(screen_0_error="capture failed", guest_error="probe failed")
    record["behaviour"]["audio"]["rc"] = 1
    records[1].write_text(json.dumps(record))
    rows = compare(records)
    for criterion in ("Screen 0 s", "Audio", "Agent state"):
        assert rows[criterion]["state"] == "REVIEW"


def test_report_keeps_provenance_changes_questions_and_blank_decision(records, tmp_path):
    treatment = tmp_path / "treatment.json"
    treatment.write_text(
        json.dumps(
            {
                "work": "Work | title",
                "reason": "Restore startup",
                "decided_by": "Conservator",
                "changes": [
                    {"agent_files": [{"path": "guest.py", "sha256": "d" * 64}]},
                    {"autostart": {"before": "old", "after": "new"}},
                    {"firewall": "guest port enabled"},
                    {"rebase": {"old_backing": "old.qcow2", "new_backing": "new.qcow2"}},
                ],
                "open_questions": ["Is the timing acceptable?"],
                "decision": "must not prefill decision",
            }
        )
    )
    output = tmp_path / "reports" / "iteration.md"
    args = [
        "--reference",
        str(records[0]),
        "--treatment",
        str(treatment),
        "--acceptance",
        str(records[1]),
        "--output",
        str(output),
    ]
    assert report.main(args) == 0
    md = output.read_text()
    for value in (
        "Work &#124; title",
        "Restore startup",
        "Conservator",
        "a" * 64,
        "b" * 64,
        "c" * 64,
        "d" * 64,
        "Images are identical",
        "snapshots",
        "autostart",
        "firewall",
        "old.qcow2",
        "new.qcow2",
        "Is the timing acceptable?",
        "agent_after_s",
        "SHA256",
    ):
        assert value in md
    assert "../reference/screen-030s.png" in md
    assert md.split("## Decision (conservator)")[1] == (
        "\n\n- Decision:\n- Rationale:\n- Conditions / further treatment:\n"
        "- Conservator:\n- Date:\n- Signature:\n"
    )
    with pytest.raises(SystemExit) as error:
        report.main(args)
    assert error.value.code == 2
    assert output.read_text() == md


def test_capture_uses_existing_instance_and_preserves_failures(tmp_path, monkeypatch):
    calls = []
    elapsed = [0.0]
    monkeypatch.setattr(report.time, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(
        report.time, "sleep", lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
    )

    class Api:
        def call(self, method, path, **kwargs):
            calls.append((method, path, elapsed[0]))
            if "guest" in path:
                return {"reachable": True}
            if elapsed[0] == 30:
                raise OSError("screenshot failed")
            return b"synthetic screenshot"

    def record_audio(command, **kwargs):
        assert command[command.index("-i") + 1] == "rvmc-i123.monitor"
        assert command[command.index("-t") + 1] == "60"
        raise subprocess.TimeoutExpired(command, 75)

    monkeypatch.setattr(report.subprocess, "run", record_audio)
    path = report.capture(Api(), {"instance": "i123", "project": "artwork"}, tmp_path / "capture")
    record = report.read_record(path)
    assert record["behaviour"]["screen_30_error"] == "screenshot failed"
    assert "error" in record["behaviour"]["audio"]
    assert [call[2] for call in calls] == [0, 0, 30, 60]
    assert {call[0] for call in calls} == {"GET"}
    assert (path.parent / "screen-060s.png").exists()
    with pytest.raises(FileExistsError):
        report.capture(Api(), record, path.parent)


def test_identity_and_artifact_boundaries(records, tmp_path):
    reference = report.read_record(records[0])
    with pytest.raises(ValueError, match="instance mismatch"):
        report.validate_identity(reference, {"project": "artwork", "instance": "wrong"})
    with pytest.raises(ValueError, match="project mismatch"):
        report.validate_identity(reference, {"project": "wrong"}, required=False)
    for name in ("../../outside.wav", str(tmp_path / "outside.wav")):
        with pytest.raises(ValueError, match="outside record directory"):
            report.artifact(records[0], name)
    (records[0].parent / "link.wav").symlink_to(tmp_path / "outside.wav")
    with pytest.raises(ValueError, match="outside record directory"):
        report.artifact(records[0], "link.wav")


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--screen-threshold", "1.1"),
        ("--pixel-threshold", "256"),
        ("--audio-peak-db", "nan"),
        ("--audio-rms-db", "inf"),
        ("--audio-duration-s", "-1"),
    ],
)
def test_invalid_thresholds_fail_before_capture(tmp_path, option, value):
    with pytest.raises(SystemExit) as error:
        report.main(
            [
                "--reference",
                "missing.json",
                "--treatment",
                "missing.json",
                "--capture",
                str(tmp_path / "capture"),
                "--output",
                str(tmp_path / "out.md"),
                option,
                value,
            ]
        )
    assert error.value.code == 2
    assert not (tmp_path / "capture").exists()


def test_rms_uses_mean_square_instead_of_peak(tmp_path):
    path = tmp_path / "varying.wav"
    with wave.open(str(path), "wb") as stream:
        stream.setparams((2, 2, 8000, 0, "NONE", "not compressed"))
        stream.writeframes(struct.pack("<hhhh", 0, 0, 16384, -32768))
    levels = report.audio_levels(path)
    assert levels["peak"] == pytest.approx([-6.0205999, 0])
    assert levels["rms"] == pytest.approx([-9.0308999, -3.0102999])


def test_capture_cli_success_and_failure_exit_codes(records, tmp_path, monkeypatch):
    reference = report.read_record(records[0])
    treatment = tmp_path / "treatment.json"
    treatment.write_text("{}")
    monkeypatch.setattr(report.time, "sleep", lambda _: None)
    real_run = report.subprocess.run

    class Api:
        def call(self, method, path, **kwargs):
            assert method == "GET"
            if "guest" in path:
                return reference["behaviour"]["guest"]
            return (records[0].parent / "screen-000s.png").read_bytes()

    def record_audio(command, **kwargs):
        if "pulse" in command:
            wav(Path(command[-1]))
            return subprocess.CompletedProcess(command, 0, "", "")
        return real_run(command, **kwargs)

    monkeypatch.setattr(report.golden, "Api", Api)
    monkeypatch.setattr(report.subprocess, "run", record_audio)
    output = tmp_path / "capture-report.md"
    capture_dir = tmp_path / "capture"
    args = ["--reference", str(records[0]), "--treatment", str(treatment)]
    assert report.main([*args, "--capture", str(capture_dir), "--output", str(output)]) == 0
    assert "Treatment field missing: decided_by" in output.read_text()
    assert report.read_record(capture_dir / "acceptance.json")["instance"] == "i123"
    png(capture_dir / "screen-030s.png", [255] * 100)
    failed_output = tmp_path / "failure.md"
    assert (
        report.main(
            [
                *args,
                "--acceptance",
                str(capture_dir / "acceptance.json"),
                "--output",
                str(failed_output),
            ]
        )
        == 1
    )
    assert "Screen 30 s (FAIL)" in failed_output.read_text()


@pytest.mark.parametrize(
    "bad_record",
    [[], {"behaviour": []}, {"behaviour": {"guest": None}}, {"behaviour": {"audio": {"file": 12}}}],
)
def test_invalid_record_shapes_rejected(tmp_path, bad_record):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad_record))
    with pytest.raises(ValueError):
        report.read_record(path)
