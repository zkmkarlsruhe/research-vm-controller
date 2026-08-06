"""Sanity tests for the multi-lane guest-channel POOL routing (research/56).

Verifies the host-side pool picker in rvmc.guest_bridge:
  - control tools pin to lane .0, drive tools to lane .1
  - heavy / unknown tools spread round-robin across the worker pool (.2..N-1)
  - N concurrent heavy calls land on N DISTINCT worker lanes (no head-of-line pileup)
  - AGENT_LANES=1 collapses everything back onto lane .0 (single-channel back-compat)
"""

import threading

import pytest

from rvmc import guest_bridge as gb


def _reset_cursors():
    with gb._POOL_GUARD:
        gb._POOL_CURSORS.clear()


def test_control_and_drive_pinned():
    assert gb.lane_for_tool("system_info", base_sock="/s/vm.sock", lanes=8) == gb.LANE_CONTROL
    assert gb.lane_for_tool("list_processes", base_sock="/s/vm.sock", lanes=8) == gb.LANE_CONTROL
    assert gb.lane_for_tool("screenshot", base_sock="/s/vm.sock", lanes=8) == gb.LANE_DRIVE
    assert gb.lane_for_tool("send_keys", base_sock="/s/vm.sock", lanes=8) == gb.LANE_DRIVE


def test_heavy_and_unknown_go_to_worker_pool():
    _reset_cursors()
    for tool in ("run_shell", "reg_read", "totally_unknown_tool"):
        lane = gb.lane_for_tool(tool, base_sock="/s/vm.sock", lanes=8)
        assert lane >= gb.WORKER_BASE, f"{tool} should hit the worker pool, got lane {lane}"
        assert lane < 8


def test_file_transfer_pinned_to_control_lane():
    # Large read_file replies wedge a vioser worker lane; the whole chunked-transfer
    # family is pinned to .0, which carries big replies cleanly (see FILE_TOOLS).
    for tool in ("read_file", "write_file", "delete_file"):
        assert gb.lane_for_tool(tool, base_sock="/s/vm.sock", lanes=8) == gb.LANE_CONTROL


def test_pool_spreads_n_concurrent_heavy_calls_over_distinct_lanes():
    """Fire N (= worker-pool size) heavy calls concurrently; each must get a distinct
    worker lane — i.e. the picker actually round-robins instead of stacking one lane."""
    _reset_cursors()
    lanes = 8
    n_workers = lanes - gb.WORKER_BASE  # 6 worker lanes for an 8-lane pool
    base = "/s/vm.sock"
    results = []
    rlock = threading.Lock()
    barrier = threading.Barrier(n_workers)

    def worker():
        barrier.wait()  # maximise contention on the shared cursor
        lane = gb.lane_for_tool("run_shell", base_sock=base, lanes=lanes)
        with rlock:
            results.append(lane)

    threads = [threading.Thread(target=worker) for _ in range(n_workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == n_workers
    # All distinct AND exactly the full worker range — proves an even, lossless spread.
    assert sorted(results) == list(range(gb.WORKER_BASE, lanes)), results
    assert len(set(results)) == n_workers, f"lanes collided: {results}"


def test_round_robin_wraps_past_pool_size():
    """More heavy calls than worker lanes wrap around (LRU), still no two consecutive
    on the same lane until the pool is exhausted."""
    _reset_cursors()
    lanes = 4  # workers = .2, .3
    base = "/s/vm.sock"
    seq = [gb.lane_for_tool("python", base_sock=base, lanes=lanes) for _ in range(6)]
    assert seq == [2, 3, 2, 3, 2, 3], seq


def test_per_vm_cursors_independent():
    _reset_cursors()
    lanes = 4
    a = [gb.lane_for_tool("run_shell", base_sock="/s/a.sock", lanes=lanes) for _ in range(2)]
    b = [gb.lane_for_tool("run_shell", base_sock="/s/b.sock", lanes=lanes) for _ in range(2)]
    # Each VM rotates from its own start, not a shared global counter.
    assert a == [2, 3] and b == [2, 3]


def test_single_lane_collapses_to_zero():
    """AGENT_LANES=1 -> no worker pool: every category resolves to lane .0 so an old
    single-channel golden keeps working."""
    _reset_cursors()
    for tool in ("system_info", "screenshot", "run_shell", "unknown"):
        assert gb.lane_for_tool(tool, base_sock="/s/vm.sock", lanes=1) == 0


def test_lane_sock_path_naming():
    assert str(gb.lane_sock_path("/s/vm.sock", 0)) == "/s/vm.sock"
    assert str(gb.lane_sock_path("/s/vm.sock", 1)) == "/s/vm.1.sock"
    assert str(gb.lane_sock_path("/s/vm.sock", 7)) == "/s/vm.7.sock"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
