# Iteration report

`scripts/iteration_report.py` documents one treatment of one artwork instance. It reads
the retained reference, a treatment record and the acceptance capture, then writes a
Markdown report. The conservator's decision fields remain empty, regardless of measurements.

```sh
python3 scripts/iteration_report.py \
  --reference drives/PROJECT/reference/DATE/INSTANCE/reference.json \
  --treatment treatment.json \
  --acceptance acceptance/acceptance.json \
  --output iteration.md
```

The reference and acceptance JSON objects must identify the same `project` and `instance`.
Each record uses `date` and `behaviour.guest`, with PNG files named `screen-000s.png`,
`screen-030s.png`, `screen-060s.png` beside the JSON. `behaviour.audio.file` names a WAV
relative to that directory (default `audio-60s.wav`). Paths outside that directory,
including symlinks escaping it, cannot be used. No API connection is needed for existing records.
PNG decoding uses the existing `golden_acceptance.gray` helper and requires `ffmpeg` and
`ffprobe`. WAV analysis uses the standard library and supports integer PCM at 8/16/24/32 bits.

The reference section retains disk backing chains, internal snapshot names, recorded SHA256
values for overlay/flat/backing, `compare_rc` and compare output, stop/start results and agent
recovery time. Disk hashes are quoted from the record; the report does not reread entire disks
to verify them. SHA256 values of all three input JSON files identify the report's sources.
Capture files are linked relative to the Markdown report; keep those directories with it.

## Treatment record

```json
{
  "project": "project-id",
  "instance": "instance-id",
  "work": "Artwork title / inventory number",
  "reason": "Restore the documented startup behaviour",
  "decided_by": "Name / role / decision reference",
  "changes": [
    {
      "agent_files": [{"path": "C:/agent/guest.py", "sha256": "actual file digest"}]
    },
    {"autostart": {"before": "old entry", "after": "new entry"}},
    {"firewall": {"before": "old rule", "after": "new rule"}},
    {"rebase": {"old_backing": "old.qcow2", "new_backing": "new.qcow2"}}
  ],
  "open_questions": ["Does the observed timing preserve the intended behaviour?"]
}
```

`changes` is a list of strings or objects. Preserve actual file hashes and before/after
values there. Additional fields are retained in the complete treatment record, including
per-change reasons and decision attribution. Project/instance are optional in treatment
records, but must match when supplied. Missing reason, decision attribution or changes
appear under open questions; the script never invents them.

## Capture after treatment

Replace `--acceptance` with `--capture NEW_DIRECTORY` to capture the reference instance
while it is already running. This reuses `golden_acceptance.Api` and its authentication
(`RVMC_API`, `RVMC_ACCEPT_USER`, proxy secret from the local user service).
The capture probes guest status, takes screenshots at 0/30/60 seconds, then records
60 seconds of stereo 48 kHz s16le audio from `rvmc-INSTANCE.monitor` using ffmpeg/PulseAudio.
This follows the reference capture's ordering: audio starts after the screen sequence.
The reference's `timeout parecord` may record about 62 seconds; use the duration tolerance
to account for this when appropriate. The REST API supplies screenshots and guest status;
audio requires running on the controller host with its existing PulseAudio monitor.
The script does not enable audio capture, start/stop the instance, or change guest files.
Capture errors remain in `acceptance.json` and produce REVIEW rows in the report.

Both the capture directory and report file must be new. Existing evidence and completed
decision forms are never overwritten. A capture interrupted before completion may leave
partial files; use a new directory for the next attempt.

## Criteria and thresholds

| Parameter | Default | Meaning |
|---|---|---|
| `--screen-threshold` | `0.01` | Maximum fraction of changed pixels at each matching time point |
| `--pixel-threshold` | `24` | A pixel differs when its absolute grey difference exceeds this value (0–255) |
| `--audio-peak-db` | `3` | Maximum absolute peak difference per channel in dB |
| `--audio-rms-db` | `3` | Maximum absolute RMS difference per channel in dB |
| `--audio-duration-s` | `2` | Maximum absolute recording-duration difference in seconds |

All limits are inclusive and must be finite and non-negative. Screen fractions cannot
exceed 1. Screen dimensions must match even with a permissive fraction threshold.
Audio channel count and sample rate must match; levels are not averaged across channels.
Silence is `-inf` dBFS: silence against silence has zero difference, while silence against
a non-silent channel has infinite difference. Empty, truncated or unreadable recordings
require REVIEW. Reference audio return code 124 is accepted because `timeout` stops
`parecord`; other nonzero return codes require REVIEW.

Agent state passes when both captures report reachable and unchanged healthy state.
Loss of reachability or a transition from `ok` to `slow` fails. Missing status, unavailable
agents, recovery from unreachable and other state transitions require REVIEW. Volatile
heartbeat timestamps are retained but do not cause failures. Guest VM state passes when
both captures report `running`; a transition away from running fails.

FAIL means a measured threshold violation. REVIEW means missing/unusable evidence or an
interpretation that needs a person. PASS only describes these measurements; image and audio
statistics cannot establish artistic equivalence. The report keeps every FAIL/REVIEW in
open questions and leaves the final decision to the conservator.

Exit status: 0 for a written report without FAIL (REVIEW may remain), 1 for a written report
with FAIL, 2 for invalid arguments/records or an unwritable output. These are technical
statuses, never conservation decisions.
