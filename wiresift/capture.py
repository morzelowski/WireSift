"""Background writer and lifecycle for an HTTP capture session."""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .model import Exchange, RelayConnection
from .native_proxy import NativeProxy
from .project import PROJECT_ERRORS, Project
from .proxy import Proxy
from .relay import Relay

HTTP_BATCH_LIMIT = 32
HTTP_BATCH_WAIT = 0.003


@dataclass(frozen=True)
class CaptureStatus:
    saved: int = 0
    skipped: int = 0
    failed: int = 0
    writer_failed: bool = False
    listener_drops: int = 0
    queue_drops: int = 0
    tls_failed: int = 0
    write_failures: int = 0


class CaptureSession:
    def __init__(
        self, path: Path, target: str, *, relay: bool = False,
        ca_file: Path | None = None, password: str | None = None, http_engine: str = "python",
    ):
        self._path = path
        self._password = password
        self._pending: queue.Queue[Exchange | RelayConnection] = queue.Queue(maxsize=128)
        if relay:
            self._listener = Relay(target, self._record)
        elif http_engine == "rust":
            self._listener = NativeProxy(target, self._record, ca_file=ca_file)
        else:
            self._listener = Proxy(target, self._record, ca_file=ca_file)
        self._finished = threading.Event()
        self._drained = threading.Event()
        self._lock = threading.Lock()
        self._saved = 0
        self._queue_drops = 0
        self._failed = 0
        self._writer_failed = False
        self._stopping = False

    def start(self) -> int:
        port = self._listener.start()
        try:
            threading.Thread(target=self._write, name="project-writer").start()
        except RuntimeError as error:
            self._listener.stop()
            raise OSError("Unable to start the project writer.") from error
        return port

    def stop(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        threading.Thread(target=self._stop_proxy, name="proxy-stop").start()

    @property
    def stopped(self) -> bool:
        return self._drained.is_set()

    @property
    def status(self) -> CaptureStatus:
        with self._lock:
            listener = self._listener
            if isinstance(listener, NativeProxy):
                listener_drops, failed, tls_failed, event_drops = listener.counts
            else:
                listener_drops, failed = listener.dropped_connections, listener.failed_connections
                tls_failed = listener.tls_failed_connections if isinstance(listener, Proxy) else 0
                event_drops = 0
            queue_drops = self._queue_drops + event_drops
            return CaptureStatus(
                saved=self._saved,
                skipped=queue_drops + listener_drops,
                failed=self._failed + failed,
                writer_failed=self._writer_failed,
                listener_drops=listener_drops,
                queue_drops=queue_drops,
                tls_failed=tls_failed,
                write_failures=self._failed,
            )

    def _record(self, exchange: Exchange | RelayConnection) -> None:
        try:
            self._pending.put_nowait(exchange)
        except queue.Full:
            with self._lock:
                self._queue_drops += 1

    def _stop_proxy(self) -> None:
        try:
            self._listener.stop()
        finally:
            self._finished.set()

    def _http_batch(self, first: Exchange) -> list[Exchange]:
        batch = [first]
        deadline = time.monotonic() + HTTP_BATCH_WAIT
        for _ in range(HTTP_BATCH_LIMIT - 1):
            try:
                exchange = self._pending.get_nowait()
            except queue.Empty:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._finished.is_set():
                    break
                try:
                    exchange = self._pending.get(timeout=remaining)
                except queue.Empty:
                    break
            assert isinstance(exchange, Exchange)
            batch.append(exchange)
        return batch

    def _write(self) -> None:
        project = None
        try:
            try:
                project = Project(self._path, create=False, password=self._password)
            except PROJECT_ERRORS:
                with self._lock:
                    self._writer_failed = True
            finally:
                self._password = None
            while not self._finished.is_set() or not self._pending.empty():
                try:
                    exchange = self._pending.get(timeout=0.1)
                except queue.Empty:
                    continue
                batch = self._http_batch(exchange) if isinstance(exchange, Exchange) else None
                count = len(batch) if batch is not None else 1
                if project is None:
                    with self._lock:
                        self._failed += count
                    continue
                try:
                    if isinstance(exchange, RelayConnection):
                        project.append_relay(exchange)
                    else:
                        assert batch is not None
                        project.append_http_batch(batch)
                except PROJECT_ERRORS:
                    with self._lock:
                        self._failed += count
                        self._writer_failed = True
                else:
                    with self._lock:
                        self._saved += count
        finally:
            try:
                if project is not None:
                    project.close()
            finally:
                self._drained.set()
