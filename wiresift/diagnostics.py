"""Bounded local diagnostics with a fixed, payload-free record format."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from . import l10n
from .report_file import write_report

if TYPE_CHECKING:
    from .capture import CaptureStatus

APPLICATION_ID = 0x5753444C
SCHEMA_VERSION = 1
PAGE_BYTES = 4096
MAX_PAGES = 256
MAX_EVENTS = 1024
_SEVERITIES = frozenset({"info", "warning", "error"})
_DETAIL_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_DETAIL_REASON = re.compile(r"[a-z][a-z0-9_]{0,255}\Z")
_DETAIL_HOST = re.compile(r"[A-Za-z0-9.:[\]-]{1,255}\Z")


class Event(StrEnum):
    """Diagnostic codes with a stable severity and module for each event."""

    def __new__(cls, code: str, severity: str, module: str):
        event = str.__new__(cls, code)
        event._value_ = code
        event._severity = severity
        event._module = module
        return event

    @property
    def severity(self) -> str:
        return self._severity

    @property
    def module(self) -> str:
        return self._module

    PROXY_STARTED = ("proxy_started", "info", "proxy")
    PROXY_BIND_FAILED = ("proxy_bind_failed", "error", "proxy")
    PROXY_CONFIG_INVALID = ("proxy_config_invalid", "warning", "proxy")
    PROXY_NETWORK_FAILED = ("proxy_network_failed", "warning", "proxy")
    TLS_VERIFICATION_FAILED = ("tls_verification_failed", "warning", "tls")
    WRITER_FAILED = ("writer_failed", "error", "storage")
    RELAY_STARTED = ("relay_started", "info", "relay")
    RELAY_BIND_FAILED = ("relay_bind_failed", "error", "relay")
    RELAY_CONFIG_INVALID = ("relay_config_invalid", "warning", "relay")
    RELAY_NETWORK_FAILED = ("relay_network_failed", "warning", "relay")
    LISTENER_DROPPED = ("listener_dropped", "warning", "capture")
    QUEUE_DROPPED = ("queue_dropped", "warning", "capture")
    DIAGNOSTIC_DETAILS_DROPPED = ("diagnostic_details_dropped", "warning", "capture")
    CAPTURE_STOPPED = ("capture_stopped", "info", "capture")


def diagnostics_path() -> Path:
    try:
        return l10n.configuration_path().with_name("diagnostics.sqlite3")
    except RuntimeError as error:
        raise OSError("Could not locate the diagnostics store") from error


def capture_event_counts(status: CaptureStatus, *, relay: bool = False) -> tuple[tuple[Event, int], ...]:
    return (
        (Event.TLS_VERIFICATION_FAILED, status.tls_failed),
        (Event.WRITER_FAILED, max(status.write_failures, int(status.writer_failed))),
        (Event.RELAY_NETWORK_FAILED if relay else Event.PROXY_NETWORK_FAILED,
         max(0, status.failed - status.tls_failed - status.write_failures)),
        (Event.LISTENER_DROPPED, status.listener_drops),
        (Event.QUEUE_DROPPED, status.queue_drops),
    )


def _utc_text(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _check_value(event: Event, session: str | None, count: int) -> None:
    if type(event) is not Event:
        raise ValueError("Invalid diagnostics event.")
    if session is not None:
        if type(session) is not str or len(session) != 36:
            raise ValueError("Invalid diagnostics session.")
        try:
            canonical = str(UUID(session))
        except ValueError:
            raise ValueError("Invalid diagnostics session.") from None
        if session != canonical:
            raise ValueError("Invalid diagnostics session.")
    if type(count) is not int or not 1 <= count <= 2**63 - 1:
        raise ValueError("Invalid diagnostics count.")


@dataclass(frozen=True)
class DiagnosticDetail:
    """Bounded failure context without URLs, headers, payloads, or raw OS errors."""

    code: str | None = None
    stage: str | None = None
    host: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if not any((self.code, self.stage, self.host, self.reason)):
            raise ValueError("Empty diagnostics detail.")
        if any(value is not None and (type(value) is not str or pattern.fullmatch(value) is None)
               for value, pattern in ((self.code, _DETAIL_CODE), (self.stage, _DETAIL_CODE),
                                      (self.host, _DETAIL_HOST), (self.reason, _DETAIL_REASON))):
            raise ValueError("Invalid diagnostics detail.")


@dataclass(frozen=True)
class DiagnosticRecord:
    """A fixed-schema observation safe to render in the report preview."""

    time_utc: str
    event: Event
    session: str | None = None
    count: int = 1
    detail: DiagnosticDetail | None = None

    def __post_init__(self) -> None:
        _check_value(self.event, self.session, self.count)
        if self.detail is not None and type(self.detail) is not DiagnosticDetail:
            raise ValueError("Invalid diagnostics detail.")
        if type(self.time_utc) is not str or len(self.time_utc) != 24 or not self.time_utc.endswith("Z"):
            raise ValueError("Invalid diagnostics timestamp.")
        try:
            canonical = _utc_text(datetime.fromisoformat(self.time_utc))
        except ValueError:
            raise ValueError("Invalid diagnostics timestamp.") from None
        if self.time_utc != canonical:
            raise ValueError("Invalid diagnostics timestamp.")

    @property
    def severity(self) -> str:
        return self.event.severity

    @property
    def module(self) -> str:
        return self.event.module


def _prepare_path(path: Path) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
    _check_path(path)


def _check_path(path: Path) -> None:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Diagnostics storage requires a regular file.")
    if os.name == "posix" and (metadata.st_uid != os.getuid() or metadata.st_mode & 0o077):
        raise PermissionError("Diagnostics storage must be private to the current user.")
    if metadata.st_size > PAGE_BYTES * MAX_PAGES:
        raise ValueError("The diagnostics store exceeds its size limit.")


class DiagnosticLog:
    """Rolling support log separate from capture history and project files."""

    def __init__(self, path: Path, *, read_only: bool = False, timeout: float = 1.0) -> None:
        path = path.absolute()
        if read_only:
            _check_path(path)
        else:
            _prepare_path(path)
        self._lock = threading.Lock()
        mode = "ro" if read_only else "rw"
        self._db = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, timeout=timeout, check_same_thread=False)
        try:
            self._db.execute("PRAGMA trusted_schema = OFF")
            if read_only:
                self._validate_store()
            else:
                self._db.execute("PRAGMA synchronous = FULL")
                self._db.execute(f"PRAGMA page_size = {PAGE_BYTES}")
                self._open_store(path)
        except BaseException:
            self._db.close()
            raise

    def _open_store(self, path: Path) -> None:
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            application = self._db.execute("PRAGMA application_id").fetchone()[0]
            if application == 0 and path.stat().st_size == 0:
                # The empty file also represents an interrupted or concurrent first open.
                self._db.execute("""
                    CREATE TABLE diagnostic_events (
                        id INTEGER PRIMARY KEY,
                        time_utc TEXT NOT NULL,
                        event TEXT NOT NULL,
                        session TEXT,
                        count INTEGER NOT NULL CHECK (count >= 1)
                    )
                """)
                self._db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._validate_store()
            max_pages = self._db.execute(f"PRAGMA max_page_count = {MAX_PAGES}").fetchone()[0]
            if max_pages != MAX_PAGES:
                raise ValueError("The diagnostics store exceeds its size limit.")

    def _validate_store(self) -> None:
        application = self._db.execute("PRAGMA application_id").fetchone()[0]
        if application != APPLICATION_ID:
            raise ValueError("The file is not a WireSift diagnostics store.")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        page_size = self._db.execute("PRAGMA page_size").fetchone()[0]
        journal_mode = self._db.execute("PRAGMA journal_mode").fetchone()[0]
        if version != SCHEMA_VERSION or page_size != PAGE_BYTES or journal_mode != "delete":
            raise ValueError("The diagnostics storage format is unsupported.")
        self._db.execute("SELECT id, time_utc, event, session, count FROM diagnostic_events LIMIT 0")

    def record(self, event: Event, *, session: str | None = None, count: int = 1) -> None:
        _check_value(event, session, count)
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                "INSERT INTO diagnostic_events (time_utc, event, session, count) VALUES (?, ?, ?, ?)",
                (_utc_text(datetime.now(timezone.utc)), event.value, session, count),
            )
            self._db.execute("""
                DELETE FROM diagnostic_events WHERE id <= (
                    SELECT id FROM diagnostic_events ORDER BY id DESC LIMIT 1 OFFSET ?
                )
            """, (MAX_EVENTS,))

    def recent(self, *, severity: str | None = None, limit: int = 100) -> list[DiagnosticRecord]:
        if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
            raise ValueError("Invalid diagnostics limit.")
        if severity is not None and (type(severity) is not str or severity not in _SEVERITIES):
            raise ValueError("Invalid diagnostics severity.")

        fields = "SELECT time_utc, event, session, count FROM diagnostic_events"
        if severity is None:
            predicate, parameters = "", ()
        else:
            codes = tuple(event.value for event in Event if event.severity == severity)
            placeholders = ", ".join("?" for _ in codes)
            predicate, parameters = f" WHERE event IN ({placeholders})", codes
        with self._lock:
            rows = self._db.execute(f"{fields}{predicate} ORDER BY id DESC LIMIT ?", (*parameters, limit)).fetchall()
        return [DiagnosticRecord(time_utc, Event(code), session, count) for time_utc, code, session, count in rows]

    def close(self) -> None:
        with self._lock:
            self._db.close()


def export_diagnostics(path: Path, records: Iterable[DiagnosticRecord]) -> None:
    """Atomically export a bounded selection using only the diagnostic schema."""
    events = []
    for record in records:
        if type(record) is not DiagnosticRecord or len(events) >= MAX_EVENTS:
            raise ValueError("Invalid diagnostics selection.")
        events.append({
            "time_utc": record.time_utc,
            "severity": record.severity,
            "module": record.module,
            "event": record.event.value,
            "session": record.session,
            "count": record.count,
        })

    document = json.dumps({"format": "wiresift-diagnostics", "version": 1, "events": events}, indent=2)
    write_report(path, document + "\n", replace_existing=True)
