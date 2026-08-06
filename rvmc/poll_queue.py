"""Host side of the guest HTTP outbound-poll rung (P3 §4.10).

The in-guest agent (or its observer), when it can only reach the host OUTBOUND, runs a poll
loop: ``GET /agent/<domain>/next?token=T`` for a pending command → executes it → ``POST
/agent/<domain>/result``. This module is the host queue those routes drive: a per-domain
pending deque + a results map with an await primitive, so the controller can ``enqueue`` a
command and block for its result exactly like a synchronous guest_call — the transport just
happens to be guest-initiated. Always-available: survives a wedged vioser driver and an
inbound-blocked guest (the guest dials out).

Auth is enforced at the route layer (the token must match the instance's poll token); the
queue itself is transport-neutral. In-memory + best-effort — a command not picked up before
its await deadline simply times out (the caller falls back to another transport).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field


@dataclass
class _Pending:
    req_id: str
    name: str
    arguments: dict
    client_req_id: str | None = None
    # Monotonic deadline after which this command must NOT be handed to the guest: the
    # host already gave up awaiting it (and likely recovered via a QMP reset / ready-snapshot
    # revert), so executing it now would run a stale mutation against reverted state.
    deadline: float | None = None


@dataclass
class _DomainQueue:
    pending: deque[_Pending] = field(default_factory=deque)
    results: dict[str, dict] = field(default_factory=dict)
    events: dict[str, threading.Event] = field(default_factory=dict)


class PollQueue:
    """Per-domain command queues for the guest poll rung. Thread-safe."""

    def __init__(self) -> None:
        self._q: dict[str, _DomainQueue] = {}
        self._lock = threading.Lock()

    def _dq(self, domain: str) -> _DomainQueue:
        with self._lock:
            return self._q.setdefault(domain, _DomainQueue())

    # --- host-side: enqueue a command + await its result ---------------------
    def enqueue(
        self,
        domain: str,
        name: str,
        arguments: dict,
        *,
        client_req_id: str | None = None,
        ttl: float | None = None,
    ) -> str:
        """Queue a command for the guest to pull; return its req_id. ``ttl`` (seconds) sets
        the deadline past which ``next()`` will skip+drop it instead of handing it out."""
        req_id = uuid.uuid4().hex
        dq = self._dq(domain)
        ev = threading.Event()
        deadline = (time.monotonic() + ttl) if (ttl and ttl > 0) else None
        with self._lock:
            dq.events[req_id] = ev
            dq.pending.append(
                _Pending(req_id, name, dict(arguments or {}), client_req_id, deadline)
            )
        return req_id

    def await_result(self, domain: str, req_id: str, timeout: float) -> dict | None:
        """Block until the guest POSTs a result for req_id, or timeout. None on timeout."""
        dq = self._dq(domain)
        ev = dq.events.get(req_id)
        if ev is None:
            return None
        if not ev.wait(timeout):
            with self._lock:
                dq.events.pop(req_id, None)  # give up; drop the waiter
                dq.results.pop(req_id, None)  # + any result stored after we gave up (no GC leak)
            return None
        with self._lock:
            dq.events.pop(req_id, None)
            return dq.results.pop(req_id, None)

    def call(
        self,
        domain: str,
        name: str,
        arguments: dict,
        *,
        timeout: float = 30.0,
        client_req_id: str | None = None,
    ) -> dict | None:
        """enqueue + await — a synchronous guest_call over the poll transport. ``client_req_id``
        rides to the guest so its dedup LRU makes a re-issued mutation safe across the rung."""
        req_id = self.enqueue(domain, name, arguments, client_req_id=client_req_id, ttl=timeout)
        return self.await_result(domain, req_id, timeout)

    # --- guest-side (driven by the routes) -----------------------------------
    def next(self, domain: str) -> dict | None:
        """Pop the next pending command for the guest, or None (route → 204). Skips + drops
        any command whose deadline has passed: the host already timed out its await and may
        have recovered the guest (reset / ready-snapshot revert), so an expired mutation must
        never be executed against the post-recovery state."""
        dq = self._dq(domain)
        now = time.monotonic()
        with self._lock:
            p = None
            while dq.pending:
                cand = dq.pending.popleft()
                if cand.deadline is not None and now >= cand.deadline:
                    dq.events.pop(cand.req_id, None)
                    dq.results.pop(cand.req_id, None)
                    continue  # expired — drop it and its waiter/result, look at the next
                p = cand
                break
            if p is None:
                return None
        out = {"req_id": p.req_id, "name": p.name, "arguments": p.arguments}
        if p.client_req_id is not None:
            out["client_req_id"] = p.client_req_id
        return out

    def purge(self, domain: str) -> int:
        """Drop every pending command (+ waiter/result) for a domain and wake any awaiting
        callers with None. Called on a VM lifecycle transition (stop/restart/revert/delete)
        so a command enqueued before the transition can never be pulled and executed against
        the post-transition state. Returns the number of pending commands dropped."""
        with self._lock:
            dq = self._q.get(domain)
            if dq is None:
                return 0
            n = len(dq.pending)
            dq.pending.clear()
            for ev in dq.events.values():
                ev.set()  # unblock await_result waiters; their result is gone → they get None
            dq.events.clear()
            dq.results.clear()
        return n

    def put_result(self, domain: str, req_id: str, result: dict) -> bool:
        """Store a guest-posted result + wake the waiter. False if no such req_id awaits."""
        dq = self._dq(domain)
        with self._lock:
            ev = dq.events.get(req_id)
            if ev is None:
                return False
            dq.results[req_id] = result
            ev.set()
        return True

    def depth(self, domain: str) -> int:
        return len(self._dq(domain).pending)
