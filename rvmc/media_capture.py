"""VM media capture + streaming for born-digital-art conservation.

Three capabilities, all driven off the host (no in-guest agent required):

  1. Screenshots  — save the host-side `virsh screenshot` PNG to the project's
     capture dir (+ optional periodic capture on a timer).
  2. Screen recording — poll `virsh screenshot` at `fps` and pipe the PNG stream
     into ffmpeg's image2pipe demuxer -> webm/mp4. This is a direct port of the
     proven exhibition-controller `VideoRecorder` (host-controller/vm_controller/
     vm_manager.py): the box has no ffmpeg VNC demuxer and `virsh screenshot` is
     known-good + non-intrusive (it does NOT occupy the single live-viewer slot),
     so the screenshot->image2pipe route is the reliable one on this stack.
  3. Audio streaming — capture the VM's audio from a host-readable source (a
     QEMU `-audiodev` backend, see audio_source/audio_format) and encode Opus in
     an Ogg stream that the browser plays via MediaSource / Web Audio. See
     AudioStreamer + the audio notes in docs/.

State layout (under <state_dir>):
    captures/<pid>/<ts>.png            (screenshots — shares the dir capture.py
                                        uses for pcaps; filenames don't collide)
    recordings/<pid>/recording-<ts>.<ext>

All three keep their own per-instance singletons in MediaManager so the API/MCP
layer can start/stop + list without holding hypervisor state itself.
"""

from __future__ import annotations

import builtins
import contextlib
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path


def ffmpeg_path() -> str | None:
    return shutil.which("ffmpeg")


# --- screenshots ------------------------------------------------------------
class ScreenshotStore:
    """Saves PNG screenshots per project + lists/downloads them. Optionally runs
    a periodic-capture timer (one per instance). ``dir_for(pid)`` resolves the
    project's screenshots dir (the drive's work/captures/screenshots, research/68)."""

    def __init__(self, dir_for: Callable[[str], Path]) -> None:
        self._dir_for = dir_for
        self._timers: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._intervals: dict[str, float] = {}
        # Per-iid lock: makes the is_periodic() guard + the thread/timer registration
        # in start_periodic (and the teardown in stop_periodic) atomic, so two
        # concurrent starts can't both pass the guard and orphan the first thread.
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def _iid_lock(self, iid: str) -> threading.Lock:
        with self._locks_guard:
            lk = self._locks.get(iid)
            if lk is None:
                lk = threading.Lock()
                self._locks[iid] = lk
            return lk

    def _pdir(self, pid: str) -> Path:
        d = Path(self._dir_for(pid))
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save(self, pid: str, png: bytes) -> dict:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
        path = self._pdir(pid) / f"{ts}.png"
        path.write_bytes(png)
        st = path.stat()
        return {"name": path.name, "size_bytes": st.st_size, "modified": st.st_mtime}

    def list(self, pid: str) -> builtins.list[dict]:
        d = Path(self._dir_for(pid))
        if not d.exists():
            return []
        files = sorted(d.glob("*.png"), key=lambda p: p.stat().st_mtime, reverse=True)
        return [
            {"name": p.name, "size_bytes": p.stat().st_size, "modified": p.stat().st_mtime}
            for p in files
        ]

    def path(self, pid: str, name: str) -> Path | None:
        if "/" in name or "\\" in name or ".." in name:
            return None
        d = Path(self._dir_for(pid))
        p = (d / name).resolve()
        try:
            p.relative_to(d.resolve())
        except ValueError:
            return None
        return p if p.exists() else None

    def delete(self, pid: str, name: str) -> bool:
        p = self.path(pid, name)
        if p is None:
            return False
        p.unlink()
        return True

    # --- periodic capture ---------------------------------------------------
    def is_periodic(self, iid: str) -> bool:
        t = self._threads.get(iid)
        return t is not None and t.is_alive()

    def periodic_status(self, iid: str) -> dict:
        return {"active": self.is_periodic(iid), "interval": self._intervals.get(iid)}

    def start_periodic(
        self, iid: str, pid: str, shot: Callable[[], bytes], interval: float
    ) -> dict:
        interval = max(2.0, float(interval))
        with self._iid_lock(iid):
            if self.is_periodic(iid):
                raise RuntimeError("periodic capture already running")
            stop = threading.Event()
            self._timers[iid] = stop
            self._intervals[iid] = interval

            def _loop():
                while not stop.is_set():
                    with contextlib.suppress(Exception):
                        self.save(pid, shot())
                    stop.wait(interval)

            t = threading.Thread(target=_loop, daemon=True)
            self._threads[iid] = t
            t.start()
            return self.periodic_status(iid)

    def stop_periodic(self, iid: str) -> dict:
        with self._iid_lock(iid):
            ev = self._timers.get(iid)
            if ev:
                ev.set()
            t = self._threads.get(iid)
            if t:
                t.join(timeout=5)
            self._threads.pop(iid, None)
            self._timers.pop(iid, None)
            self._intervals.pop(iid, None)
            return {"active": False, "interval": None}


# --- screen recording (ported from exhibition VideoRecorder) ----------------
class VideoRecorder:
    """Records one VM display head to webm/mp4 by polling `virsh screenshot` and
    piping the PNG stream into ffmpeg image2pipe. One instance == one VM's
    recorder (singleton per VM). Direct port of the exhibition controller's
    VideoRecorder, generalised for webm + an optional host audio source."""

    def __init__(
        self,
        shot: Callable[[int], bytes],
        capture_dir: str | Path,
        fps: int = 10,
        max_duration: int = 1800,
        fmt: str = "webm",
        audio_source: str | None = None,
        audio_format: str = "pulse",
    ) -> None:
        self._shot = shot
        self.capture_dir = Path(capture_dir)
        self.fps = fps
        self.max_duration = max_duration
        self.fmt = fmt if fmt in ("webm", "mp4") else "webm"
        self.audio_source = audio_source
        self.audio_format = audio_format

        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._active = False
        self._started_at: float | None = None
        self._current_file: Path | None = None
        self._last_error: str | None = None
        self._screen = 0

    def is_recording(self) -> bool:
        with self._lock:
            return self._active

    def get_status(self) -> dict:
        with self._lock:
            return self._status_locked()

    def _status_locked(self) -> dict:
        """Build the status dict assuming self._lock is already held. Callers that are
        already inside the lock (start/stop) MUST use this — get_status re-acquires the
        non-reentrant lock and would deadlock."""
        elapsed = (time.time() - self._started_at) if (self._active and self._started_at) else None
        return {
            "recording": self._active,
            "file": self._current_file.name if self._current_file else None,
            "elapsed_seconds": round(elapsed, 1) if elapsed is not None else None,
            "max_duration": self.max_duration,
            "fps": self.fps,
            "format": self.fmt,
            "audio": bool(self.audio_source),
            "last_error": self._last_error,
        }

    def start(self, screen: int = 0) -> dict:
        if not ffmpeg_path():
            raise RuntimeError("ffmpeg not found on host (apt install ffmpeg)")
        with self._lock:
            if self._active:
                raise RuntimeError("a recording is already in progress")
            self._screen = screen
            self.capture_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            self._current_file = self.capture_dir / f"recording-{ts}.{self.fmt}"
            self._last_error = None
            self._stop_event.clear()
            cmd = self._build_ffmpeg_cmd(self._current_file)
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self._active = True
            self._started_at = time.time()
            self._thread = threading.Thread(target=self._capture_loop, daemon=True)
            self._thread.start()
        return self.get_status()

    def stop(self) -> dict:
        with self._lock:
            if not self._active:
                return self._status_locked()
            self._stop_event.set()
        thread = self._thread
        if thread:
            thread.join(timeout=20)
        with self._lock:
            self._active = False
            return self._status_locked()

    def _build_ffmpeg_cmd(self, out_path: Path) -> list:
        cmd = [
            "ffmpeg",
            "-hide_banner",
            "-loglevel",
            "warning",
            "-y",
            "-f",
            "image2pipe",
            "-framerate",
            str(self.fps),
            "-i",
            "-",
        ]
        have_audio = bool(self.audio_source)
        if have_audio:
            assert self.audio_source is not None  # implied by have_audio
            cmd += ["-f", self.audio_format, "-i", self.audio_source]
        if self.fmt == "webm":
            cmd += [
                "-c:v",
                "libvpx-vp9",
                "-b:v",
                "0",
                "-crf",
                "32",
                "-pix_fmt",
                "yuv420p",
                "-r",
                str(self.fps),
            ]
            if have_audio:
                cmd += ["-c:a", "libopus", "-b:a", "96k", "-shortest"]
        else:  # mp4
            cmd += [
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-pix_fmt",
                "yuv420p",
                "-r",
                str(self.fps),
            ]
            if have_audio:
                cmd += ["-c:a", "aac", "-b:a", "128k", "-shortest"]
        cmd += [str(out_path)]
        return cmd

    def _capture_loop(self):
        interval = 1.0 / self.fps
        deadline = time.time() + self.max_duration
        proc = self._proc
        try:
            while not self._stop_event.is_set():
                if time.time() >= deadline:
                    break
                frame_start = time.time()
                try:
                    png = self._shot(self._screen)
                    if proc and proc.stdin:
                        proc.stdin.write(png)
                except (BrokenPipeError, ValueError):
                    break
                except Exception as e:
                    self._last_error = str(e)
                sleep_for = interval - (time.time() - frame_start)
                if sleep_for > 0:
                    self._stop_event.wait(sleep_for)
        finally:
            self._finalize_proc()
            # The loop can end on its own (max_duration / BrokenPipe / ffmpeg death),
            # not just via stop(). Clear the active state here so is_recording() /
            # get_status() stop reporting "recording" forever and start() works again.
            with self._lock:
                self._active = False
                self._proc = None
                self._thread = None

    def _finalize_proc(self):
        proc = self._proc
        if not proc:
            return
        try:
            _, stderr = proc.communicate(timeout=20)
            if proc.returncode not in (0, None) and stderr:
                tail = stderr.decode(errors="replace").strip().splitlines()[-3:]
                if tail:
                    self._last_error = " | ".join(tail)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        except ValueError:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


class RecordingStore:
    """Per-project recordings dir: list + resolve-for-download. ``dir_for(pid)``
    resolves the project's recordings dir (work/captures/recordings, research/68)."""

    def __init__(self, dir_for: Callable[[str], Path]) -> None:
        self._dir_for = dir_for

    def pdir(self, pid: str) -> Path:
        d = Path(self._dir_for(pid))
        d.mkdir(parents=True, exist_ok=True)
        return d

    def list(self, pid: str) -> builtins.list[dict]:
        d = Path(self._dir_for(pid))
        if not d.exists():
            return []
        files = sorted(
            [p for p in d.glob("recording-*") if p.is_file()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return [
            {"name": p.name, "size_bytes": p.stat().st_size, "modified": p.stat().st_mtime}
            for p in files
        ]

    def path(self, pid: str, name: str) -> Path | None:
        if "/" in name or "\\" in name or ".." in name:
            return None
        d = Path(self._dir_for(pid))
        p = (d / name).resolve()
        try:
            p.relative_to(d.resolve())
        except ValueError:
            return None
        return p if p.exists() else None

    def delete(self, pid: str, name: str) -> bool:
        p = self.path(pid, name)
        if p is None:
            return False
        p.unlink()
        return True


# --- audio streaming --------------------------------------------------------
class AudioStreamer:
    """Encodes a host-readable VM audio source to a live WebM/Opus byte stream for
    the browser. The source is whatever the VM's QEMU `-audiodev` backend exposes
    to the host (see resolve_audio_source): a PipeWire/Pulse monitor sink, or a
    raw-PCM FIFO the `-audiodev pa`/`wav` writes to.

    One ffmpeg process per instance; reads run on a daemon thread and fan out to
    any number of subscriber queues (the websocket handlers). Stops when the last
    subscriber leaves.
    """

    def __init__(self, iid: str, source: str, source_format: str) -> None:
        self.iid = iid
        self.source = source
        self.source_format = source_format  # ffmpeg -f value: pulse|pipewire|s16le|...
        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._subs: set = set()
        self._lock = threading.Lock()
        self._last_error: str | None = None

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _build_cmd(self) -> list:
        cmd = ["ffmpeg", "-hide_banner", "-loglevel", "warning"]
        # input
        if self.source_format in ("s16le", "f32le"):
            cmd += ["-f", self.source_format, "-ar", "48000", "-ac", "2", "-i", self.source]
        else:
            cmd += ["-f", self.source_format, "-i", self.source]
        # Opus in a WebM stream, written to stdout. The browser plays this via
        # MediaSource, which supports the WebM container (audio/webm; codecs=opus)
        # but NOT Ogg — so we mux to WebM, not Ogg. Low latency: lowdelay Opus +
        # 20ms frames, and tiny WebM clusters (-cluster_time_limit / size_limit)
        # so a playable cluster is emitted promptly instead of buffering seconds.
        cmd += [
            "-c:a",
            "libopus",
            "-b:a",
            "96k",
            "-ar",
            "48000",
            "-ac",
            "2",
            "-application",
            "lowdelay",
            "-frame_duration",
            "20",
            "-f",
            "webm",
            "-cluster_time_limit",
            "100",
            "-cluster_size_limit",
            "8192",
            "-flush_packets",
            "1",
            "-",
        ]
        return cmd

    def _ensure_proc(self) -> None:
        if self.is_running():
            return
        if not ffmpeg_path():
            raise RuntimeError("ffmpeg not found on host (apt install ffmpeg)")
        # stderr to a file, never an unread PIPE: a long-running stream's warnings would
        # fill the 64 KiB pipe buffer and freeze ffmpeg (and the browser audio) for good.
        self._err = tempfile.TemporaryFile()  # noqa: SIM115 — lives as long as ffmpeg
        self._proc = subprocess.Popen(
            self._build_cmd(),
            stdout=subprocess.PIPE,
            stderr=self._err,
            bufsize=0,
        )
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        proc = self._proc
        assert proc and proc.stdout
        try:
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                with self._lock:
                    subs = list(self._subs)
                for q in subs:
                    with contextlib.suppress(Exception):
                        q.put_nowait(chunk)
        finally:
            err_f = getattr(self, "_err", None)
            if err_f is not None and proc.wait() not in (0, None):
                err_f.seek(0)
                lines = err_f.read().decode(errors="replace").strip().splitlines()
                self._last_error = lines[-1] if lines else None

    def subscribe(self, q) -> None:
        with self._lock:
            self._subs.add(q)
        self._ensure_proc()

    def unsubscribe(self, q) -> None:
        with self._lock:
            self._subs.discard(q)
            empty = not self._subs
        if empty:
            self.stop()

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
