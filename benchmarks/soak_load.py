"""Pace and account for the desktop soak's synthetic loopback traffic."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import BoundedSemaphore, Lock
from time import perf_counter_ns
from typing import Protocol

from .run import LATENCY_WORKERS, MAX_PENDING, NS, TARGETS, request


_MAX_SLOTS = TARGETS["soak_hours"] * 3600 * TARGETS["soak_requests_per_second"]


@dataclass(frozen=True, slots=True)
class LoadResult:
    planned: int
    offered: int
    admitted: int
    completed: int
    client_errors: dict[str, int]
    elapsed_seconds: float
    _successes: bytes

    def was_successful(self, index: int) -> bool:
        if not 0 <= index < self.planned:
            return False
        byte, bit = divmod(index, 8)
        return bool(self._successes[byte] & (1 << bit))


class Cancellation(Protocol):
    def is_set(self) -> bool: ...
    def wait(self, timeout: float) -> bool: ...


def run_load(
    proxy_port: int, origin_port: int, *, duration_seconds: int, rate: int, started_ns: int, cancel: Cancellation,
) -> LoadResult:
    """Use the supervisor's perf-counter origin to schedule loopback requests.

    Each offered slot has one successful fixture response or one classified loss.
    Cancellation leaves future slots unoffered and lets in-flight requests finish.
    """
    if type(duration_seconds) is not int or type(rate) is not int or duration_seconds < 1 or rate < 1:
        raise ValueError("Soak duration and rate must be positive integers.")
    planned = duration_seconds * rate
    if planned > _MAX_SLOTS:
        raise ValueError(f"Soak workload exceeds the limit of {_MAX_SLOTS} slots.")

    pending = BoundedSemaphore(MAX_PENDING)
    successes = bytearray((planned + 7) // 8)
    completion_lock = Lock()
    worker_errors: Counter[str] = Counter()
    scheduling_errors: Counter[str] = Counter()
    deadline = started_ns + duration_seconds * NS
    offered = admitted = completed = 0

    def issue(index: int, scheduled_ns: int, next_ns: int) -> None:
        nonlocal completed
        try:
            if cancel.is_set():
                error = "client cancelled"
            elif perf_counter_ns() >= next_ns:
                error = "worker missed slot"
            else:
                try:
                    error = request(proxy_port, origin_port, True, f"/bench/soak/{index}", scheduled_ns).error
                except Exception as exception:
                    # The executor's futures are not retained, so account for unexpected driver failures here.
                    error = f"request driver {type(exception).__name__}"
            with completion_lock:
                if error is None:
                    byte, bit = divmod(index, 8)
                    successes[byte] |= 1 << bit
                    completed += 1
                else:
                    worker_errors[error] += 1
        finally:
            pending.release()

    def slot_start(index: int) -> int:
        return started_ns + (index * NS + rate - 1) // rate

    with ThreadPoolExecutor(max_workers=LATENCY_WORKERS) as pool:
        while offered < planned and not cancel.is_set():
            now = perf_counter_ns()
            delay = slot_start(offered) - now
            if delay > 0:
                cancel.wait(delay / NS)
                continue

            current = min(planned, (now - started_ns) * rate // NS)
            if current > offered:
                scheduling_errors["schedule missed slot"] += current - offered
                offered = current
            if offered == planned or cancel.is_set():
                break

            if pending.acquire(blocking=False):
                pool.submit(issue, offered, slot_start(offered), slot_start(offered + 1))
                admitted += 1
            else:
                scheduling_errors["client admission limit"] += 1
            offered += 1

        remaining = deadline - perf_counter_ns()
        if offered == planned and remaining > 0:
            cancel.wait(remaining / NS)

    elapsed = max(0, perf_counter_ns() - started_ns) / NS
    errors = dict(sorted((scheduling_errors + worker_errors).items()))
    return LoadResult(planned, offered, admitted, completed, errors, elapsed, bytes(successes))
