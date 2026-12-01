"""Measure resident memory and saved synthetic HTTP exchanges in the desktop app."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import partial
import hashlib
import json
from pathlib import Path
import platform
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import time

from .run import LATENCY_RESPONSE, MIB, NS, Origin, REQUEST, TARGETS, environment, percentile, process_rss_kib
from .soak_desktop import DesktopCapture
from .soak_load import run_load
from .soak_records import reconcile


_RELEASE_SECONDS = TARGETS["soak_hours"] * 3600
_RATE = TARGETS["soak_requests_per_second"]
_SOAK_FILES = tuple(Path(__file__).with_name(name) for name in (
    "run.py", "soak.py", "soak_desktop.py", "soak_load.py", "soak_records.py",
))


class _Cancellation:
    def __init__(self) -> None:
        self.interrupted = False
        self._event = threading.Event()

    def is_set(self) -> bool:
        return self.interrupted or self._event.is_set()

    def set(self) -> None:
        self._event.set()

    def wait(self, timeout: float) -> bool:
        # The load driver waits at most one 10 ms slot. sleep uses a high-resolution timer on Windows.
        if not self.is_set():
            time.sleep(timeout)
        return self.is_set()


@contextmanager
def _resident_memory(pid: int):
    if platform.system() != "Windows":
        yield partial(process_rss_kib, pid)
        return

    import ctypes
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("page_faults", wintypes.DWORD),
            ("peak_working_set", ctypes.c_size_t),
            ("working_set", ctypes.c_size_t),
            ("peak_paged_pool", ctypes.c_size_t),
            ("paged_pool", ctypes.c_size_t),
            ("peak_nonpaged_pool", ctypes.c_size_t),
            ("nonpaged_pool", ctypes.c_size_t),
            ("pagefile", ctypes.c_size_t),
            ("peak_pagefile", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel.OpenProcess
    open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_process.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL
    get_memory = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    get_memory.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD)
    get_memory.restype = wintypes.BOOL
    query_limited_information = 0x1000
    handle = open_process(query_limited_information, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())

    def working_set_kib() -> int | None:
        counters = ProcessMemoryCounters()
        counters.size = ctypes.sizeof(counters)
        if get_memory(handle, ctypes.byref(counters), counters.size):
            return counters.working_set // 1024
        return None

    try:
        yield working_set_kib
    finally:
        close_handle(handle)


def _sample_memory(desktop: DesktopCapture, started_ns: int, duration_seconds: int, scratch: Path,
                   done: threading.Event, cancel: _Cancellation, samples: list, interruptions: list[str]) -> None:
    try:
        with _resident_memory(desktop.pid) as resident_kib:
            slot = 0
            last_reported_minute = 0
            while slot < duration_seconds:
                delay = started_ns + slot * NS - time.perf_counter_ns()
                if done.wait(max(0, delay) / NS):
                    return
                if not desktop.is_alive():
                    interruptions.append("desktop process exited")
                    cancel.set()
                    return
                measured_ns = time.perf_counter_ns() - started_ns
                slot = max(slot, measured_ns // NS)
                if slot >= duration_seconds:
                    return
                value = resident_kib()
                samples.append((slot, measured_ns, value))
                if slot // 60 > last_reported_minute:
                    last_reported_minute = slot // 60
                    free = shutil.disk_usage(scratch).free
                    print(f"{last_reported_minute} min · app RSS {value} KiB · {free // MIB} MiB free",
                          file=sys.stderr, flush=True)
                    if free < MIB * 256:
                        interruptions.append("scratch volume nearly full")
                        cancel.set()
                        return
                slot += 1
    except OSError:
        interruptions.append("RSS sampler unavailable")
        cancel.set()


def _memory_report(samples: list, duration_seconds: int) -> dict:
    def interval(first: int, last: int) -> dict:
        values = sorted(value for slot, _, value in samples if first <= slot < last and value is not None)
        return {
            "expected_samples": last - first, "observed_samples": len(values),
            "missing_samples": last - first - len(values), "p95_kib": percentile(values, 95),
        }

    full = interval(0, duration_seconds)
    hour_two = interval(3600, 7200) if duration_seconds >= 7200 else None
    hour_eight = interval(25200, 28800) if duration_seconds >= 28800 else None
    growth = None
    if hour_two and hour_eight and hour_two["p95_kib"] is not None and hour_eight["p95_kib"] is not None:
        growth = hour_eight["p95_kib"] - hour_two["p95_kib"]
    return {
        "scope": "mapped desktop, including its capture engine and writer",
        "source": {"Windows": "process working set", "Darwin": "ps RSS"}.get(platform.system(), "ProcFS VmRSS"),
        "samples": [
            {"slot": slot, "elapsed_ns": elapsed, "resident_kib": value}
            for slot, elapsed, value in samples
        ],
        "run": full,
        "max_kib": max((value for _, _, value in samples if value is not None), default=None),
        "hour_two": hour_two,
        "hour_eight": hour_eight,
        "hour_two_to_eight_growth_kib": growth,
    }


def _release_criteria(report: dict) -> dict:
    criteria = dict(total_rss_p95=None, rss_growth=None, request_and_capture_completeness=None)
    if report["settings"]["profile"] != "release":
        return criteria
    load, memory, stored, capture = (report[key] for key in ("load", "memory", "persistence", "capture"))
    if report["interruptions"] or report["interrupted"] or load is None:
        return criteria
    full = memory["run"]
    if full["observed_samples"] == full["expected_samples"]:
        criteria["total_rss_p95"] = full["p95_kib"] <= TARGETS["soak_max_p95_rss_mib"] * 1024
    hours = (memory["hour_two"], memory["hour_eight"])
    if all(hour and hour["observed_samples"] == hour["expected_samples"] for hour in hours):
        criteria["rss_growth"] = memory["hour_two_to_eight_growth_kib"] <= TARGETS["soak_max_growth_mib"] * 1024
    if stored is not None and capture is not None:
        planned = report["settings"]["duration_seconds"] * report["settings"]["requests_per_second"]
        criteria["request_and_capture_completeness"] = (
            load["offered"] == load["completed"] == stored["persisted_measured_rows"] == capture["saved"] == planned
            and not load["client_errors"]
            and not any(stored[key] for key in (
                "persisted_duplicates", "successful_unpersisted", "persisted_without_success", "unrecognized_rows",
            ))
            and not any(capture[key] for key in ("failed", "skipped", "writer_failed", "write_failures"))
        )
    return criteria


def soak(scratch: Path, profile: str, duration_seconds: int, engine: str, cancel: _Cancellation) -> dict:
    report = {
        "schema_version": 1,
        "settings": {
            "profile": profile, "duration_seconds": duration_seconds, "requests_per_second": _RATE,
            "http_engine": engine, "request_bytes": len(REQUEST), "response_bytes": len(LATENCY_RESPONSE),
            "reuse_connections": False, "preview_policy": "production",
        },
        "environment": environment(scratch, engine),
        "harness_sha256": {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in _SOAK_FILES},
        "load": None, "memory": None, "persistence": None, "capture": None,
        "interruptions": [],
    }
    load = None
    samples: list[tuple[int, int, int | None]] = []
    interrupts = report["interruptions"]
    with tempfile.TemporaryDirectory(prefix="wiresift-desktop-soak-", dir=scratch) as temporary, Origin() as origin:
        directory = Path(temporary)
        path = directory / "fixture.wiresift"
        stage = "desktop startup"
        try:
            with DesktopCapture(path, origin.server_port, engine) as desktop:
                stage = "load and measurement"
                report["started_utc"] = datetime.now(timezone.utc).isoformat()
                print(f"Desktop ready, PID {desktop.pid} · {duration_seconds} s at {_RATE} requests/s",
                      file=sys.stderr, flush=True)
                started_ns = time.perf_counter_ns()
                done = threading.Event()
                sampler = threading.Thread(
                    target=_sample_memory,
                    args=(desktop, started_ns, duration_seconds, directory, done, cancel, samples, interrupts),
                    name="desktop soak RSS sampler",
                )
                sampler.start()
                try:
                    load = run_load(desktop.port, origin.server_port, duration_seconds=duration_seconds,
                                    rate=_RATE, started_ns=started_ns, cancel=cancel)
                finally:
                    report["load_ended_utc"] = datetime.now(timezone.utc).isoformat()
                    done.set()
                    sampler.join()
                stage = "capture drain"
                report["capture"] = desktop.finish()
        except (OSError, EOFError, RuntimeError) as error:
            interrupts.append(f"{stage}: {type(error).__name__}")
        if load is not None:
            report["load"] = {
                "offered": load.offered, "admitted": load.admitted, "completed": load.completed,
                "client_errors": load.client_errors, "elapsed_seconds": load.elapsed_seconds,
            }
            try:
                report["persistence"] = reconcile(
                    path, planned=load.planned, was_successful=load.was_successful,
                    completed=load.completed, origin_port=origin.server_port,
                )
                report["project_bytes"] = path.stat().st_size
            except (OSError, sqlite3.Error) as error:
                interrupts.append(f"reconciliation: {type(error).__name__}")
    report["memory"] = _memory_report(samples, duration_seconds)
    report["interrupted"] = cancel.is_set()
    report["release_criteria"] = _release_criteria(report)
    return report


def _exit_status(report: dict) -> int:
    if report["interruptions"]:
        return 1
    if report["interrupted"]:
        return 130
    if report["settings"]["profile"] == "release" and not all(
        value is True for value in report["release_criteria"].values()
    ):
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("pilot", "release"), default="pilot")
    parser.add_argument("--pilot-seconds", type=int, default=20, help="Short harness check, from 1 to 600 seconds")
    parser.add_argument("--http-engine", choices=("python", "rust"), default="rust")
    parser.add_argument("--scratch", type=Path, default=Path(tempfile.gettempdir()),
                        help="Directory for a disposable synthetic project")
    args = parser.parse_args()
    if not 1 <= args.pilot_seconds <= 600:
        parser.error("--pilot-seconds must be between 1 and 600")
    if not args.scratch.is_dir():
        parser.error("--scratch must be an existing directory")
    seconds = _RELEASE_SECONDS if args.profile == "release" else args.pilot_seconds
    payload_bytes = seconds * _RATE * (len(REQUEST) + len(LATENCY_RESPONSE))
    if shutil.disk_usage(args.scratch).free < payload_bytes:
        parser.error(f"--scratch needs at least {(payload_bytes + MIB - 1) // MIB:,} MiB for the fixture bodies")
    cancel = _Cancellation()

    def cancel_run(_signum, _frame):
        # A Python signal handler can run while the main thread holds an Event lock.
        cancel.interrupted = True

    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, cancel_run)
    report = soak(args.scratch, args.profile, seconds, args.http_engine, cancel)
    print(json.dumps(report, indent=2, sort_keys=True))
    return _exit_status(report)


if __name__ == "__main__":
    raise SystemExit(main())
