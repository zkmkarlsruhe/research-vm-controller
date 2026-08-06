"""Regression: VideoRecorder must clear its active state when the capture loop
ends on its own (max_duration / BrokenPipe / ffmpeg death), not only via stop().

Previously only stop() cleared _active, so a recording that self-terminated left
is_recording()/get_status() reporting "recording" forever and start() raising
"already in progress". The loop's finally now resets _active/_proc/_thread.
"""

import io
import time

from rvmc.media_capture import VideoRecorder


class _FakeProc:
    returncode = 0

    def __init__(self):
        self.stdin = io.BytesIO()

    def communicate(self, timeout=None):
        return (b"", b"")


def test_capture_loop_clears_active_on_max_duration(tmp_path):
    rec = VideoRecorder(shot=lambda screen: b"", capture_dir=tmp_path, max_duration=0)
    # simulate a started recording without spawning real ffmpeg
    rec._proc = _FakeProc()
    rec._active = True
    rec._started_at = time.time()
    rec._stop_event.clear()

    # max_duration=0 -> deadline already passed -> loop breaks immediately -> finally
    rec._capture_loop()

    assert rec.is_recording() is False
    assert rec.get_status()["recording"] is False
    assert rec._proc is None
    assert rec._thread is None
