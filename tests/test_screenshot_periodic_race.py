"""Regression: ScreenshotStore.start_periodic must be race-free.

Two concurrent screenshot_periodic_start calls used to both pass the is_periodic()
guard before either registered its thread, so the second overwrote _threads/_timers
and orphaned the first thread + its stop Event (it kept writing PNGs until process
exit). A per-iid lock now makes guard + registration atomic.
"""

import threading

from rvmc.media_capture import ScreenshotStore


def test_start_periodic_concurrent_starts_only_one_wins(tmp_path):
    store = ScreenshotStore(lambda pid: tmp_path / pid)
    n = 16
    barrier = threading.Barrier(n)
    results: list[str] = []
    results_lock = threading.Lock()

    def worker():
        barrier.wait()  # release all threads at once to maximise contention
        try:
            store.start_periodic("iid", "pid", lambda: b"", 2.0)
            outcome = "ok"
        except RuntimeError:
            outcome = "busy"
        with results_lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    # exactly one start may win; the rest see "already running"
    assert results.count("ok") == 1, results
    assert results.count("busy") == n - 1
    # the single registered thread and its stop Event are consistent (no orphan)
    assert store.is_periodic("iid")
    assert set(store._threads) == {"iid"}
    assert set(store._timers) == {"iid"}

    store.stop_periodic("iid")
    assert not store.is_periodic("iid")
