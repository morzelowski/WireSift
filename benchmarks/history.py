"""Measure desktop history search on an owned synthetic project during capture."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, perf_counter_ns, sleep
from unittest.mock import patch

from benchmarks.run import HOST, Origin, environment, latency_bounds
from benchmarks.soak_load import LoadResult, run_load
from wiresift.model import Exchange
from wiresift.project import Project


_FIXTURE = "desktop-history-v1"
_PROFILES = {"smoke": (2_000, 3), "million": (1_000_000, 20)}
_CAPTURE_RATE = 100
_TARGETS = (("fixture-selected-a", 1, 503), ("fixture-selected-b", 2, 502))


def seed_project(project_file: Path, count: int) -> None:
    def exchange(row: int) -> Exchange:
        if row <= len(_TARGETS):
            target, _, status = _TARGETS[row - 1]
        else:
            target, status = f"ordinary/{row}", 503 if row % 19 == 0 else 200
        return Exchange(1_700_000_000_000_000_000 + row, 0, "GET",
                        f"http://{HOST}/benchmark/{target}", status, (), (), b"", b"", 0, 0)

    with closing(Project(project_file)) as project:
        for start in range(1, count + 1, 2_000):
            project.append_http_batch([exchange(row) for row in range(start, min(start + 2_000, count + 1))])


def _until(root, condition, message: str, *, timeout: float = 12) -> None:
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        root.update()
        if condition():
            return
        sleep(0.002)
    raise TimeoutError(message)


def _sample(root, app, target: tuple[str, int, int]) -> dict:
    query, exchange_id, status = target
    entry, history = app._search_entry, app.history
    started = perf_counter_ns()
    entry.delete(0, "end")
    entry.insert(0, query)
    root.update_idletasks()
    entry_ms = (perf_counter_ns() - started) / 1e6
    row_id = str(exchange_id)
    _until(root, lambda: history.get_children() == (row_id,), "Expected search result did not appear")
    root.update_idletasks()
    result_ms = (perf_counter_ns() - started) / 1e6
    if int(history.set(row_id, "status")) != status:
        raise RuntimeError("The result does not match the fixture status")
    entry.focus_set()
    entry.event_generate("<Return>")
    _until(root, lambda: history.selection() == (row_id,), "Search result could not be selected")
    return {"exchange_id": exchange_id, "status": status, "entry_ms": entry_ms, "result_ms": result_ms,
            "selection_ms": (perf_counter_ns() - started) / 1e6}


def _series(root, app, repetitions: int, offset: int) -> dict:
    samples = [_sample(root, app, _TARGETS[index % len(_TARGETS)])
               for index in range(offset, offset + repetitions + 1)]
    return {
        "first_query": samples[0], "warm_queries": samples[1:],
        "warm_result_ms": latency_bounds([sample["result_ms"] for sample in samples[1:]]),
        "warm_entry_ms": latency_bounds([sample["entry_ms"] for sample in samples[1:]]),
        "warm_selection_ms": latency_bounds([sample["selection_ms"] for sample in samples[1:]]),
    }


def _verify_load(project_file: Path, seed_count: int, origin_port: int, load: LoadResult) -> dict:
    prefix = f"http://{HOST}:{origin_port}/bench/soak/"
    seen = set()
    duplicates = invalid = 0
    with closing(Project(project_file, create=False, read_only=True)) as project:
        for (url,) in project._db.execute("SELECT url FROM exchanges WHERE id > ?", (seed_count,)):
            index = url[len(prefix):] if url.startswith(prefix) else ""
            request_id = int(index) if index.isdecimal() else -1
            if not load.was_successful(request_id):
                invalid += 1
            elif request_id in seen:
                duplicates += 1
            else:
                seen.add(request_id)
    return {
        "requests_per_second": _CAPTURE_RATE, "offered": load.offered, "client_completed": load.completed,
        "client_errors": load.client_errors, "persisted_successful": len(seen), "missing": load.completed - len(seen),
        "duplicate": duplicates, "without_successful_response": invalid,
    }


def measure_desktop(project_file: Path, seed_count: int, repetitions: int, engine: str) -> dict:
    import tkinter as tk

    from wiresift.ui import WireSiftApp

    def callback_failed(_kind, error, _traceback):
        raise error

    preferences = project_file.parent / "preferences" / "preferences.json"
    with (
        patch("wiresift.l10n.configuration_path", return_value=preferences),
        patch("wiresift.ui.configuration_path", return_value=preferences),
        Origin() as origin,
        ThreadPoolExecutor(max_workers=1) as driver,
    ):
        root = tk.Tk(className="WireSift")
        app = WireSiftApp(root, project_file, http_engine=engine)
        root.report_callback_exception = callback_failed
        stopped = Event()
        try:
            _until(root, root.winfo_viewable, "Desktop window did not appear")
            root.focus_force()
            app.origin.set(f"http://{HOST}:{origin.server_port}")
            app.start_button.invoke()
            _until(root, lambda: app.bound_port is not None, "Failed to start loopback capture")
            session = app._session
            load = driver.submit(run_load, app.bound_port, origin.server_port,
                                 duration_seconds=120, rate=_CAPTURE_RATE, started_ns=perf_counter_ns(), cancel=stopped)
            _until(root, lambda: app._status.saved >= 10, "Capture did not persist its first fixture requests")
            keyword = _series(root, app, repetitions, 0)
            app._status_filter.current(5)
            app._status_filter.event_generate("<<ComboboxSelected>>")
            server_errors = _series(root, app, repetitions, repetitions + 1)
            if app._session is not session or load.done():
                raise RuntimeError("Capture did not span the search measurements")
            stopped.set()
            _until(root, load.done, "Synthetic capture load did not drain")
            if app._status.writer_failed:
                raise RuntimeError("The project writer reported a failure")
            app.start_button.invoke()
            _until(root, lambda: app._session is None, "The project writer did not stop")
        finally:
            stopped.set()
            if root.winfo_exists():
                app.close()
                _until(root, lambda: not root.tk.call("info", "commands", "."), "Desktop window did not close")

        retention = _verify_load(project_file, seed_count, origin.server_port, load.result())
    return {"keyword": keyword, "keyword_in_5xx": server_errors, "capture": retention}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=_PROFILES, default="smoke")
    parser.add_argument("--http-engine", choices=("python", "rust"), default="rust")
    parser.add_argument("--scratch", type=Path, help="directory for the disposable SQLite project")
    options = parser.parse_args()
    rows, repeats = _PROFILES[options.profile]
    with TemporaryDirectory(prefix="wiresift-history-benchmark-", dir=options.scratch) as temporary:
        folder = Path(temporary).resolve()
        project_file = folder / "Synthetic benchmark project.wiresift"
        seed_project(project_file, rows)
        report = {
            "schema_version": 1, "fixture": _FIXTURE, "desktop": "tk", "seed_rows": rows,
            "http_engine": options.http_engine, "environment": environment(folder, options.http_engine),
            "history_harness_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "measurement": measure_desktop(project_file, rows, repeats, options.http_engine),
        }
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
