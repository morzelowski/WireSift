"""Background writer and lifecycle for an HTTP capture session."""

from __future__ import annotations

import queue
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from .model import Exchange, RelayConnection
from .project import Project
from .proxy import Proxy
from .relay import Relay


@dataclass(frozen=True)
class CaptureStatus:
    saved: int = 0
    skipped: int = 0
    failed: int = 0
    writer_failed: bool = False


class CaptureSession:
    def __init__(self, path: Path, target: str, *, relay: bool = False):
        self._path = path
        self._pending: queue.Queue[Exchange | RelayConnection] = queue.Queue(maxsize=128)
        self._listener = Relay(target, self._record) if relay else Proxy(target, self._record)
        self._finished = threading.Event()
        self._drained = threading.Event()
        self._lock = threading.Lock()
        self._saved = 0
        self._skipped = 0
        self._failed = 0
        self._writer_failed = False
        self._stopping = False

    def start(self) -> int:
        port = self._listener.start()
        threading.Thread(target=self._write, name="project-writer").start()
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
            return CaptureStatus(
                saved=self._saved,
                skipped=self._skipped + self._listener.dropped_connections,
                failed=self._failed + self._listener.failed_connections,
                writer_failed=self._writer_failed,
            )

    def _record(self, exchange: Exchange | RelayConnection) -> None:
        try:
            self._pending.put_nowait(exchange)
        except queue.Full:
            with self._lock:
                self._skipped += 1

    def _stop_proxy(self) -> None:
        try:
            self._listener.stop()
        finally:
            self._finished.set()

    def _write(self) -> None:
        project = None
        try:
            try:
                project = Project(self._path, create=False)
            except (OSError, sqlite3.Error, ValueError):
                with self._lock:
                    self._writer_failed = True
            while not self._finished.is_set() or not self._pending.empty():
                try:
                    exchange = self._pending.get(timeout=0.1)
                except queue.Empty:
                    continue
                try:
                    if project is None:
                        with self._lock:
                            self._failed += 1
                        continue
                    if isinstance(exchange, RelayConnection):
                        project.append_relay(exchange)
                    else:
                        project.append(exchange)
                except (OSError, sqlite3.Error, ValueError):
                    with self._lock:
                        self._failed += 1
                        self._writer_failed = True
                else:
                    with self._lock:
                        self._saved += 1
        finally:
            try:
                if project is not None:
                    project.close()
            finally:
                self._drained.set()
