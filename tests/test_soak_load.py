"""Verify open-loop accounting without real time or a network listener."""

from threading import Event
import unittest
from unittest.mock import patch

from benchmarks.run import MAX_PENDING, NS, Result, TARGETS
from benchmarks.soak_load import run_load


class Clock:
    def __init__(self, now: int = 0):
        self.now = now
        self.cancel = Event()

    def is_set(self) -> bool:
        return self.cancel.is_set()

    def wait(self, delay: float) -> None:
        self.now += round(delay * NS)


class InlinePool:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def submit(self, run, *args):
        run(*args)


class DeferredPool(InlinePool):
    def __init__(self):
        self.jobs = []

    def submit(self, run, *args):
        self.jobs.append((run, args))

    def __exit__(self, *_args):
        for run, args in self.jobs:
            run(*args)


class SoakLoadTests(unittest.TestCase):
    def test_paces_after_host_pause_and_accounts_only_due_slots(self):
        clock = Clock(now=350_000_000)
        observed = []

        def capture(proxy, origin, proxied, path, scheduled):
            self.assertEqual((proxy, origin, proxied), (8123, 8124, True))
            observed.append((path, scheduled, clock.now))
            if path.endswith("/3"):
                clock.now += 250_000_000
            return Result(path, 0, None)

        with (
            patch("benchmarks.soak_load.perf_counter_ns", side_effect=lambda: clock.now),
            patch("benchmarks.soak_load.ThreadPoolExecutor", return_value=InlinePool()),
            patch("benchmarks.soak_load.request", side_effect=capture),
        ):
            result = run_load(8123, 8124, duration_seconds=1, rate=10, started_ns=0, cancel=clock)

        self.assertEqual(observed, [
            ("/bench/soak/3", 300_000_000, 350_000_000), ("/bench/soak/6", 600_000_000, 600_000_000),
            ("/bench/soak/7", 700_000_000, 700_000_000), ("/bench/soak/8", 800_000_000, 800_000_000),
            ("/bench/soak/9", 900_000_000, 900_000_000),
        ])
        self.assertEqual((result.planned, result.offered, result.admitted, result.completed, result.elapsed_seconds),
                         (10, 10, 5, 5, 1))
        self.assertEqual(result.client_errors, {"schedule missed slot": 5})
        self.assertEqual([index for index in range(10) if result.was_successful(index)], [3, 6, 7, 8, 9])
        self.assertFalse(result.was_successful(-1))
        self.assertFalse(result.was_successful(10))

    def test_pending_limit_and_worker_expiry_do_not_send_a_backlog(self):
        clock, pool = Clock(), DeferredPool()
        with (
            patch("benchmarks.soak_load.perf_counter_ns", side_effect=lambda: clock.now),
            patch("benchmarks.soak_load.ThreadPoolExecutor", return_value=pool),
            patch("benchmarks.soak_load.request") as request,
        ):
            result = run_load(8123, 8124, duration_seconds=1, rate=MAX_PENDING + 2, started_ns=0, cancel=clock)

        request.assert_not_called()
        self.assertEqual(len(pool.jobs), MAX_PENDING)
        self.assertEqual((result.offered, result.admitted, result.completed), (MAX_PENDING + 2, MAX_PENDING, 0))
        self.assertEqual(result.client_errors, {"client admission limit": 2, "worker missed slot": MAX_PENDING})

    def test_fractional_slots_and_driver_errors_are_classified(self):
        clock, observed = Clock(), []

        def capture(_proxy, _origin, _proxied, path, scheduled):
            observed.append(scheduled)
            if path.endswith("/1"):
                raise ValueError("synthetic driver failure")
            return Result(path, 0, "fixture mismatch" if path.endswith("/2") else None)

        with (
            patch("benchmarks.soak_load.perf_counter_ns", side_effect=lambda: clock.now),
            patch("benchmarks.soak_load.ThreadPoolExecutor", return_value=InlinePool()),
            patch("benchmarks.soak_load.request", side_effect=capture),
        ):
            result = run_load(8123, 8124, duration_seconds=1, rate=3, started_ns=10, cancel=clock)

        self.assertEqual(observed, [10, 333_333_344, 666_666_677])
        self.assertEqual((result.offered, result.admitted, result.completed), (3, 3, 1))
        self.assertEqual(result.client_errors, {"fixture mismatch": 1, "request driver ValueError": 1})
        self.assertTrue(result.was_successful(0))
        self.assertFalse(result.was_successful(1))

    def test_cancellation_leaves_future_slots_unoffered_and_drains_queued_work(self):
        clock, pool = Clock(), DeferredPool()

        def wait(_delay):
            clock.cancel.set()

        with (
            patch("benchmarks.soak_load.perf_counter_ns", side_effect=lambda: clock.now),
            patch("benchmarks.soak_load.ThreadPoolExecutor", return_value=pool),
            patch("benchmarks.soak_load.request") as request,
            patch.object(clock, "wait", side_effect=wait),
        ):
            result = run_load(8123, 8124, duration_seconds=10, rate=3, started_ns=0, cancel=clock)

        request.assert_not_called()
        self.assertEqual((result.planned, result.offered, result.admitted, result.completed), (30, 1, 1, 0))
        self.assertEqual(result.client_errors, {"client cancelled": 1})

    def test_release_plan_uses_one_bit_per_slot(self):
        cancel = Event()
        cancel.set()
        duration = TARGETS["soak_hours"] * 3600
        rate = TARGETS["soak_requests_per_second"]
        result = run_load(8123, 8124, duration_seconds=duration, rate=rate, started_ns=0, cancel=cancel)
        self.assertEqual(result.planned, duration * rate)
        self.assertEqual(len(result._successes), (result.planned + 7) // 8)
        self.assertEqual((result.offered, result.admitted, result.completed, result.client_errors), (0, 0, 0, {}))
        with self.assertRaises(ValueError):
            run_load(8123, 8124, duration_seconds=duration + 1, rate=rate, started_ns=0, cancel=cancel)
