"""Host poll-queue store (P3 §4.10): enqueue/await on the host side, next/put_result on the
guest side, and a full guest-poll round-trip.
"""

from __future__ import annotations

import threading

from rvmc.poll_queue import PollQueue


def test_enqueue_next_result_roundtrip():
    q = PollQueue()
    req_id = q.enqueue("dom", "system_info", {})
    cmd = q.next("dom")
    assert cmd["req_id"] == req_id and cmd["name"] == "system_info"
    assert q.put_result("dom", req_id, {"ok": True}) is True
    assert q.await_result("dom", req_id, timeout=1) == {"ok": True}


def test_next_empty_returns_none():
    assert PollQueue().next("dom") is None


def test_put_result_unknown_req_is_false():
    assert PollQueue().put_result("dom", "nope", {}) is False


def test_await_times_out_without_result():
    q = PollQueue()
    req_id = q.enqueue("dom", "x", {})
    assert q.await_result("dom", req_id, timeout=0.1) is None


def test_client_req_id_carried():
    q = PollQueue()
    q.enqueue("dom", "reg_write", {"k": "v"}, client_req_id="c1")
    cmd = q.next("dom")
    assert cmd["client_req_id"] == "c1" and cmd["arguments"] == {"k": "v"}


def test_call_blocks_until_guest_posts_result():
    q = PollQueue()

    def _guest():
        # simulate the guest poll loop: pull the command, post a result
        for _ in range(50):
            cmd = q.next("dom")
            if cmd is not None:
                q.put_result("dom", cmd["req_id"], {"echo": cmd["name"]})
                return
            threading.Event().wait(0.02)

    t = threading.Thread(target=_guest, daemon=True)
    t.start()
    res = q.call("dom", "ping", {}, timeout=3)
    assert res == {"echo": "ping"}
    t.join(timeout=1)


def test_domains_are_isolated():
    q = PollQueue()
    q.enqueue("a", "x", {})
    assert q.next("b") is None  # domain b's queue is empty
    assert q.depth("a") == 1
