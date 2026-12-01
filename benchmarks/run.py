"""Repeatable local HTTP benchmark for WireSift. Run with python -m benchmarks.run."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import multiprocessing
import os
import platform
import sqlite3
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from dataclasses import asdict, dataclass
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from wiresift.capture import CaptureSession
from wiresift.project import Project
from wiresift.proxy import PREVIEW_LIMIT, WORKER_LIMIT

HOST = "127.0.0.1"
REQUEST = b"a" * 1024
LATENCY_RESPONSE = b"l" * (16 * 1024)
THROUGHPUT_RESPONSE = b"t" * (64 * 1024)
REQUEST_TIMEOUT = 3
LATENCY_WORKERS = 32
MAX_PENDING = 64
THROUGHPUT_CLIENTS = 32
MIB = 1024**2
NS = 10**9
PERCENTILES = (50, 95, 99)
FIXTURE_VERSION = "http-loopback-v1"
SCHEMA_VERSION = 1

# Release thresholds registered in docs/research.md before measurement.
TARGETS = {
    "added_latency_ms": {"p50": 1, "p95": 3, "p99": 8},
    "latency_requests_per_second": 250,
    "latency_warmup_seconds": 60,
    "latency_measured_seconds": 300,
    "latency_connection_reuse": True,
    "throughput_percent_of_direct": 80,
    "throughput_concurrent_clients": THROUGHPUT_CLIENTS,
    "soak_hours": 8,
    "soak_requests_per_second": 100,
    "soak_max_p95_rss_mib": 384,
    "soak_max_growth_mib": 32,
    "soak_missing_exchanges": 0,
}


@dataclass(frozen=True)
class Profile:
    repetitions: int
    latency_warmup: int
    latency_duration: int
    throughput_warmup: int
    throughput_duration: int
    memory_warmup: int
    memory_duration: int


PROFILES = {
    "smoke": Profile(1, 1, 1, 1, 1, 1, 2),
    "baseline": Profile(3, 2, 8, 1, 5, 2, 20),
    "extended": Profile(3, 60, 300, 10, 30, 2, 20),
}


class Origin(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True

    def __init__(self):
        super().__init__((HOST, 0), OriginHandler)
        self.thread = threading.Thread(target=self.serve_forever)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_error):
        self.shutdown()
        self.thread.join()
        self.server_close()


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if self.headers.get("Content-Length") != str(len(REQUEST)) or self.rfile.read(len(REQUEST)) != REQUEST:
            self.send_error(400)
            return
        response = response_for(self.path)
        self.send_response_only(200)
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Connection", "close")
        self.send_header("X-WireSift-Fixture-Id", self.headers["X-WireSift-Fixture-Id"])
        self.end_headers()
        self.wfile.write(response)
        self.close_connection = True

    def log_message(self, *_arguments):
        pass


def response_for(path: str) -> bytes:
    return THROUGHPUT_RESPONSE if path.startswith("/bench/throughput/") else LATENCY_RESPONSE


@dataclass(frozen=True)
class Result:
    path: str
    rtt_ns: int
    error: str | None


def request(client_port: int, origin_port: int, proxied: bool, path: str, scheduled_ns: int) -> Result:
    entry = path.rsplit("/", 1)[-1]
    expected = response_for(path)
    url = f"http://{HOST}:{origin_port}{path}" if proxied else path
    headers = {"Connection": "close", "X-WireSift-Fixture-Id": entry}
    client = HTTPConnection(HOST, client_port, timeout=REQUEST_TIMEOUT)
    try:
        client.request("POST", url, REQUEST, headers)
        with client.getresponse() as response:
            payload = response.read(len(expected) + 1)
            if response.status != 200:
                error = f"HTTP {response.status}"
            elif response.getheader("X-WireSift-Fixture-Id") != entry or payload != expected:
                error = "fixture mismatch"
            else:
                error = None
    except (OSError, HTTPException) as exception:
        error = type(exception).__name__
        if isinstance(exception, OSError) and exception.errno in errno.errorcode:
            error = f"{error} ({errno.errorcode[exception.errno]})"
    finally:
        client.close()
    return Result(path, time.perf_counter_ns() - scheduled_ns, error)


def open_loop(client_port: int, origin_port: int, proxied: bool, prefix: str, duration: int, rate: int):
    pending = threading.BoundedSemaphore(MAX_PENDING)
    results: list[Result] = []

    def issue(path: str, when_ns: int):
        try:
            results.append(request(client_port, origin_port, proxied, path, when_ns))
        finally:
            pending.release()

    with ThreadPoolExecutor(max_workers=LATENCY_WORKERS) as pool:
        start = time.perf_counter_ns()
        for index in range(duration * rate):
            when_ns = start + index * NS // rate
            delay_ns = when_ns - time.perf_counter_ns()
            if delay_ns > 0:
                time.sleep(delay_ns / NS)
            path = f"{prefix}/{index}"
            if pending.acquire(blocking=False):
                pool.submit(issue, path, when_ns)
            else:
                results.append(Result(path, 0, "client admission limit"))
        remaining = start + duration * NS - time.perf_counter_ns()
        if remaining > 0:
            time.sleep(remaining / NS)
    return results, (time.perf_counter_ns() - start) / NS


def saturated(client_port: int, origin_port: int, proxied: bool, prefix: str, duration: int):
    start = time.perf_counter_ns()
    deadline = start + duration * NS

    def worker(client_id: int):
        results = []
        when_ns = time.perf_counter_ns()
        sequence = 0
        while when_ns < deadline:
            path = f"{prefix}/{client_id}-{sequence}"
            results.append(request(client_port, origin_port, proxied, path, when_ns))
            sequence += 1
            when_ns = time.perf_counter_ns()
        return results

    with ThreadPoolExecutor(max_workers=THROUGHPUT_CLIENTS) as pool:
        results = [result for rows in pool.map(worker, range(THROUGHPUT_CLIENTS)) for result in rows]
    return results, (time.perf_counter_ns() - start) / NS


def run_capture(path: Path, origin_port: int, engine: str, channel):
    project = Project(path)
    project.close()
    session = CaptureSession(path, f"http://{HOST}:{origin_port}", http_engine=engine)
    channel.send(session.start())
    try:
        channel.recv()
    finally:
        session.stop()
        while not session.stopped:
            time.sleep(0.01)
        channel.send(asdict(session.status))
        channel.close()


class Capture:
    def __init__(self, path: Path, origin_port: int, engine: str):
        self.path = path
        context = multiprocessing.get_context("spawn")
        self.channel, self.child_channel = context.Pipe()
        self.child = context.Process(target=run_capture, args=(path, origin_port, engine, self.child_channel))
        self.port = 0
        self.status = {}

    def __enter__(self):
        self.child.start()
        self.child_channel.close()
        try:
            self.port = self.receive()
        except BaseException:
            self.child.terminate()
            self.child.join()
            self.channel.close()
            raise
        return self

    def receive(self):
        if not self.channel.poll(15):
            raise TimeoutError("The capture process did not respond.")
        return self.channel.recv()

    def __exit__(self, *_error):
        try:
            self.channel.send("stop")
            self.status = self.receive()
            self.child.join(timeout=5)
            if self.child.exitcode != 0:
                raise RuntimeError(f"Capture process exit code: {self.child.exitcode}")
        finally:
            if self.child.is_alive():
                self.child.terminate()
                self.child.join()
            self.channel.close()


def process_rss_kib(pid: int) -> int | None:
    if platform.system() == "Darwin":
        rss = system_command("ps", "-o", "rss=", "-p", str(pid))
        return int(rss) if rss and rss.isdecimal() else None
    try:
        with Path(f"/proc/{pid}/status").open() as status:
            for line in status:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def percentile(sorted_samples, percentage: int):
    if not sorted_samples:
        return None
    return sorted_samples[(len(sorted_samples) * percentage + 99) // 100 - 1]


def latency_bounds(samples):
    ordered = sorted(samples)
    return {f"p{p}": percentile(ordered, p) for p in PERCENTILES}


def latency_histogram(samples):
    ceiling_ms = (0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024)
    ordered = sorted(samples)
    offset = 0
    buckets = {}
    for ceiling in ceiling_ms:
        start = offset
        while offset < len(ordered) and ordered[offset] < ceiling * 10**6:
            offset += 1
        buckets[f"<{ceiling:g}"] = offset - start
    buckets[">=1024"] = len(ordered) - offset
    return buckets


def summarize(results: list[Result], elapsed: float):
    errors = Counter(item.error for item in results if item.error is not None)
    successes = {item.path for item in results if item.error is None}
    latencies = [item.rtt_ns for item in results if item.error is None]
    payload = sum(len(response_for(path)) for path in successes)
    summary = {
        "elapsed_seconds": elapsed,
        "offered": len(results),
        "completed": len(successes),
        "client_errors": dict(sorted(errors.items())),
        "payload_bytes": payload,
        "payload_mib_per_second": payload / MIB / elapsed,
        "latency_ns": latency_bounds(latencies),
        "latency_histogram_ms": latency_histogram(latencies),
    }
    return summary, successes


def capture_summary(capture: Capture, successes: set[str], prefix: str):
    with closing(sqlite3.connect(capture.path)) as database:
        rows = database.execute("SELECT url FROM exchanges")
        paths = Counter(urlsplit(url).path for (url,) in rows)
    measured = {path: count for path, count in paths.items() if path.startswith(prefix + "/")}
    return {
        "session_including_warmup": capture.status,
        "persisted_measured_rows": sum(measured.values()),
        "persisted_duplicates": sum(count - 1 for count in measured.values()),
        "successful_unpersisted": len(successes.difference(measured)),
        "persisted_without_success": len(measured.keys() - successes),
        "project_bytes": capture.path.stat().st_size,
    }


def measure(kind: str, origin_port: int, proxy: Capture | None, profile: Profile):
    if kind == "throughput":
        warmup = profile.throughput_warmup
        duration = profile.throughput_duration
        operation = saturated
    else:
        warmup = profile.memory_warmup if kind == "memory" else profile.latency_warmup
        duration = profile.memory_duration if kind == "memory" else profile.latency_duration
        rate = TARGETS["soak_requests_per_second" if kind == "memory" else "latency_requests_per_second"]

        def operation(client_port, origin_port, proxied, prefix, duration):
            return open_loop(client_port, origin_port, proxied, prefix, duration, rate)

    proxy_port = proxy.port if proxy is not None else origin_port
    proxied = proxy is not None
    prefix = f"/bench/{kind}/measured"
    warm_results, warm_elapsed = operation(proxy_port, origin_port, proxied, f"/bench/{kind}/warmup", warmup)
    warm_summary, _ = summarize(warm_results, warm_elapsed)
    samples = []
    stopped_sampling = threading.Event()

    def sample():
        while not stopped_sampling.is_set():
            value = process_rss_kib(proxy.child.pid)
            if value is not None:
                samples.append(value)
            stopped_sampling.wait(1)

    sampler = threading.Thread(target=sample) if kind == "memory" else None
    if sampler is not None:
        sampler.start()
    try:
        results, elapsed = operation(proxy_port, origin_port, proxied, prefix, duration)
    finally:
        if sampler is not None:
            stopped_sampling.set()
            sampler.join()
    summary, successes = summarize(results, elapsed)
    summary["warmup"] = warm_summary
    if kind == "memory":
        summary["capture_process_rss_kib"] = {
            "samples": samples,
            "p95": percentile(sorted(samples), 95),
            "maximum": max(samples, default=None),
        }
    return prefix, summary, successes


def compare(direct, proxy):
    overhead_ms = {}
    for percentile_name in direct["latency_ns"]:
        direct_sample = direct["latency_ns"][percentile_name]
        proxy_sample = proxy["latency_ns"][percentile_name]
        if direct_sample is not None and proxy_sample is not None:
            overhead_ms[percentile_name] = (proxy_sample - direct_sample) / 10**6
    direct_rate = direct["payload_mib_per_second"]
    return {
        "added_latency_ms": overhead_ms,
        "throughput_percent_of_direct": proxy["payload_mib_per_second"] / direct_rate * 100 if direct_rate else None,
    }


def run_trial(kind: str, origin_port: int, mode: str, profile: Profile, directory: Path, engine: str):
    with TemporaryDirectory(prefix="wiresift-bench-", dir=directory) as temporary:
        fixture = Capture(Path(temporary) / "fixture.wiresift", origin_port, engine) if mode == "proxy" else nullcontext()
        with fixture as capture:
            prefix, summary, successes = measure(kind, origin_port, capture, profile)
        if capture is not None:
            summary["persistence"] = capture_summary(capture, successes, prefix)
        summary["mode"] = mode
    return summary


def system_command(*command: str):
    try:
        return subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL, timeout=5).strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def environment(directory: Path, engine: str):
    def proc_value(file: str, field: str):
        try:
            with Path(file).open() as details:
                for line in details:
                    key, _, value = line.partition(":")
                    if key.strip() == field:
                        return value.strip()
        except OSError:
            return None
        return None

    if platform.system() == "Linux":
        filesystem = system_command("findmnt", "-n", "-o", "FSTYPE", "--target", str(directory))
        filesystem = filesystem or system_command("stat", "-f", "-c", "%T", str(directory))
    elif platform.system() == "Darwin":
        filesystem = system_command("stat", "-f", "%T", str(directory))
    else:
        filesystem = None
    digests = {}
    for path in sorted(Path("wiresift").glob("*.py")):
        digests[path.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if engine == "rust":
        native_spec = find_spec("wiresift._native_capture")
        if native_spec is None or native_spec.origin is None:
            raise RuntimeError("Build the native extension before benchmarking the Rust engine.")
        native_module = Path(native_spec.origin)
        digests[f"wiresift/{native_module.name}"] = hashlib.sha256(native_module.read_bytes()).hexdigest()
    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "cpu": proc_value("/proc/cpuinfo", "model name") or platform.processor() or None,
        "logical_cpu_count": os.cpu_count(),
        "host_memory": proc_value("/proc/meminfo", "MemTotal"),
        "filesystem": filesystem,
        "git_commit": system_command("git", "rev-parse", "HEAD"),
        "product_tree_status": system_command("git", "status", "--porcelain", "--", "wiresift", "engine"),
        "product_file_sha256": digests,
        "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "clock": str(time.get_clock_info("perf_counter")),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="baseline")
    parser.add_argument("--http-engine", choices=("python", "rust"), default="python")
    parser.add_argument("--scratch", type=Path, default=Path.cwd(), help="Directory for disposable synthetic projects")
    args = parser.parse_args()
    settings = PROFILES[args.profile]
    report = {
        "schema_version": SCHEMA_VERSION,
        "fixture_version": FIXTURE_VERSION,
        "profile": args.profile,
        "http_engine": args.http_engine,
        "settings": asdict(settings),
        "targets": TARGETS,
        "environment": environment(args.scratch, args.http_engine),
        "fixture": {
            "host": HOST,
            "http_version": "HTTP/1.1",
            "reuse_connections": False,
            "request_bytes": len(REQUEST),
            "latency_response_bytes": len(LATENCY_RESPONSE),
            "throughput_response_bytes": len(THROUGHPUT_RESPONSE),
            "latency_workers": LATENCY_WORKERS,
            "max_pending_requests": MAX_PENDING,
            "proxy_worker_limit": WORKER_LIMIT,
            "preview_limit_bytes": PREVIEW_LIMIT,
            "request_timeout_seconds": REQUEST_TIMEOUT,
        },
        "results": {},
    }
    with Origin() as origin:
        for kind in ("latency", "throughput"):
            trials = []
            for index in range(settings.repetitions):
                modes = ("direct", "proxy") if index % 2 == 0 else ("proxy", "direct")
                trial = {
                    mode: run_trial(kind, origin.server_port, mode, settings, args.scratch, args.http_engine)
                    for mode in modes
                }
                trial["order"] = modes
                trial["comparison"] = compare(trial["direct"], trial["proxy"])
                trials.append(trial)
            report["results"][kind] = trials
        report["results"]["memory"] = run_trial("memory", origin.server_port, "proxy", settings, args.scratch, args.http_engine)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
