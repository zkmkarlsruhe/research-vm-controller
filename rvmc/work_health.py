"""Cached process-memory probe results, refreshed only by the heartbeat loop."""

from __future__ import annotations

import threading
import time
from copy import deepcopy

from vmctl_core.backends import ProcessBackend


class WorkHealth:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._backends: dict[str, ProcessBackend] = {}
        self._details: dict[str, dict] = {}

    def poll(self, instance_id: str, backend: ProcessBackend) -> None:
        with self._lock:
            # Probe baselines belong to the backend; recreating it would warm up forever.
            backend = self._backends.setdefault(instance_id, backend)
        try:
            backend.guest_ping()
            detail = backend.guest_tasks()
        except Exception as exc:
            detail = {"alive": None, "reason": "probe failed", "error": str(exc)}
        detail = {
            "alive": None,
            "reason": detail.get("status", "not checked"),
            "counter": None,
            "missing": [],
            **detail,
            "checked_at": time.time(),
        }
        with self._lock:
            # A stop/delete during the probe must not restore the discarded result.
            if self._backends.get(instance_id) is backend:
                self._details[instance_id] = deepcopy(detail)

    def view(self, instance_id: str, *, running: bool = True) -> dict:
        with self._lock:
            detail = self._details.get(instance_id)
            if detail is not None and (running or detail.get("status") == "stopped"):
                return deepcopy(detail)
        return {
            "alive": None if running else False,
            "reason": "not checked" if running else "stopped",
            "counter": None,
            "missing": [],
            "checked_at": None,
        }

    def forget(self, instance_id: str) -> None:
        with self._lock:
            self._backends.pop(instance_id, None)
            self._details.pop(instance_id, None)
