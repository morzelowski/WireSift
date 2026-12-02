"""Exercise the local diagnostics store and restricted report export."""

import json
import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from wiresift.desktop_project import main as desktop_project_main
from wiresift.diagnostics import DiagnosticLog, Event, MAX_PAGES, export_diagnostics


class DiagnosticsTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="wiresift-diagnostics-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "données"
        self.path = self.directory / "diagnostics.sqlite3"

    def test_round_trip_severity_and_deterministic_export(self):
        session = str(uuid4())
        with closing(DiagnosticLog(self.path)) as log:
            log.record(Event.PROXY_STARTED, session=session)
            log.record(Event.WRITER_FAILED, session=session, count=2)
            log.record(Event.CAPTURE_STOPPED, session=session)
        with closing(DiagnosticLog(self.path)) as log:
            records = log.recent(severity="error", limit=1)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].event, Event.WRITER_FAILED)
            self.assertEqual(records[0].session, session)
            self.assertEqual(records[0].count, 2)
            self.assertEqual(
                [record.event for record in log.recent(limit=2)],
                [Event.CAPTURE_STOPPED, Event.WRITER_FAILED],
            )
            self.assertEqual(log.recent(severity="warning"), [])

        report = self.directory / "rapport-测试.json"
        export_diagnostics(report, records)
        self.assertEqual(json.loads(report.read_bytes()), {
            "format": "wiresift-diagnostics",
            "version": 1,
            "events": [{
                "time_utc": records[0].time_utc,
                "severity": "error",
                "module": "storage",
                "event": "writer_failed",
                "session": session,
                "count": 2,
            }],
        })
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)

    def desktop_diagnostics(self, command: bytes, *options: str, configuration_error: Exception | None = None) -> dict:
        input_pipe = SimpleNamespace(buffer=BytesIO(command))
        output_pipe = SimpleNamespace(buffer=BytesIO())
        with patch("wiresift.l10n.configuration_path", return_value=self.path.with_name("preferences.json"),
                   side_effect=configuration_error), \
                patch("wiresift.desktop_project.sys.stdin", input_pipe), \
                patch("wiresift.desktop_project.sys.stdout", output_pipe), \
                patch("wiresift.desktop_project.sys.argv", ["WireSift", "--desktop-diagnostics", *options]):
            desktop_project_main()
        frame = output_pipe.buffer.getvalue()
        self.assertTrue(frame.endswith(b"\n"))
        return json.loads(frame)

    def test_desktop_view_reads_the_fixed_store_without_mutating_it(self):
        command = b'{"action":"diagnostics"}'
        self.assertEqual(self.desktop_diagnostics(command), {"ok": True, "events": []})
        self.assertFalse(self.directory.exists())
        session = str(uuid4())
        with closing(DiagnosticLog(self.path)) as log:
            log.record(Event.PROXY_STARTED, session=session)
            log.record(Event.WRITER_FAILED, count=2**63 - 1)
            records = log.recent()
        content = self.path.read_bytes()
        self.assertEqual(self.desktop_diagnostics(command), {"ok": True, "events": [{
            "timeUtc": records[0].time_utc, "event": "writer_failed", "module": "storage",
            "severity": "error", "session": None, "count": "9223372036854775807",
        }, {
            "timeUtc": records[1].time_utc, "event": "proxy_started", "module": "proxy",
            "severity": "info", "session": session, "count": "1",
        }]})
        self.assertEqual(self.path.read_bytes(), content)
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_desktop_view_reports_unavailable_when_home_cannot_be_resolved(self):
        self.assertEqual(self.desktop_diagnostics(b'{"action":"diagnostics"}', configuration_error=RuntimeError()),
                         {"ok": False, "error": "diagnostics_unavailable"})
        self.assertFalse(self.directory.exists())

    def test_desktop_view_rejects_modified_wire_commands_and_unrelated_files(self):
        command = b'{"action":"diagnostics"}'
        for value in (
            b'{"action":"diagnostics","path":"/unapproved"}', b'[["action","diagnostics"]]',
            b'{"action":"diagnostics","action":"diagnostics"}', b'{"action":true}', b'\xff',
            command + b" " * 8192,
        ):
            self.assertEqual(self.desktop_diagnostics(value), {"ok": False, "error": "invalid_request"})
        self.assertEqual(self.desktop_diagnostics(command, str(self.path)), {"ok": False, "error": "invalid_request"})
        self.directory.mkdir(mode=0o700)
        descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            file.write(b"Unrelated local file")
        self.assertEqual(self.desktop_diagnostics(command), {"ok": False, "error": "diagnostics_unavailable"})
        self.assertEqual(self.path.read_bytes(), b"Unrelated local file")

    def test_rollover_preserves_only_recent_rows(self):
        with patch("wiresift.diagnostics.MAX_EVENTS", 3), closing(DiagnosticLog(self.path)) as log:
            for count in range(1, 21):
                log.record(Event.QUEUE_DROPPED, count=count)
            self.assertEqual([record.count for record in log.recent(limit=3)], [20, 19, 18])
            with closing(sqlite3.connect(self.path)) as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM diagnostic_events").fetchone()[0], 3)
                self.assertLessEqual(database.execute("PRAGMA page_count").fetchone()[0], MAX_PAGES)

    def test_independent_connections_use_one_store_and_commit_without_loss(self):
        start = Barrier(4)

        def record(counts):
            start.wait(timeout=5)
            with closing(DiagnosticLog(self.path)) as log:
                for count in counts:
                    log.record(Event.LISTENER_DROPPED, count=count)

        with ThreadPoolExecutor(max_workers=4) as threads:
            for _ in threads.map(record, (range(first, first + 4) for first in (1, 5, 9, 13))):
                pass
        with closing(DiagnosticLog(self.path)) as log:
            self.assertEqual(sorted(record.count for record in log.recent()), list(range(1, 17)))

    def test_invalid_fields_never_enter_storage(self):
        marker = "Bearer synthetic-secret-测试"
        with closing(DiagnosticLog(self.path)) as log:
            with self.assertRaises(ValueError):
                log.record(marker)
            with self.assertRaises(ValueError):
                log.record(Event.PROXY_STARTED, session=marker)
            with self.assertRaises(ValueError):
                log.record(Event.PROXY_STARTED, count=True)
            with self.assertRaises(ValueError):
                log.record(Event.PROXY_STARTED, count=2**63)
            with self.assertRaises(ValueError):
                log.recent(severity=marker)
            with self.assertRaises(ValueError):
                log.recent(limit=0)
            self.assertEqual(log.recent(), [])
        self.assertNotIn(marker.encode(), self.path.read_bytes())

    def test_existing_unrelated_sqlite_file_is_preserved(self):
        self.directory.mkdir(mode=0o700)
        self.path.touch(mode=0o600)
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("CREATE TABLE unrelated (value TEXT)")
            database.execute("INSERT INTO unrelated VALUES ('keep')")
        original = self.path.read_bytes()
        with self.assertRaises(ValueError):
            DiagnosticLog(self.path)
        self.assertEqual(self.path.read_bytes(), original)

    def test_store_rejects_directory_or_symbolic_link(self):
        self.path.mkdir(parents=True)
        with self.assertRaises((OSError, ValueError)):
            DiagnosticLog(self.path)
        self.path.rmdir()
        source = self.directory / "other.sqlite3"
        source.touch(mode=0o600)
        if os.name == "posix":
            self.path.symlink_to(source)
            with self.assertRaises(ValueError):
                DiagnosticLog(self.path)
            self.assertEqual(source.read_bytes(), b"")

    def test_invalid_export_and_replace_failure_preserve_previous_report(self):
        with closing(DiagnosticLog(self.path)) as log:
            log.record(Event.TLS_VERIFICATION_FAILED)
            records = log.recent()
        report = self.directory / "existing.json"
        report.write_bytes(b"original")
        with self.assertRaises(ValueError):
            export_diagnostics(report, [*records, {"secret": "synthetic"}])
        self.assertEqual(report.read_bytes(), b"original")

        with patch.object(Path, "replace", side_effect=OSError("simulated replace failure")), self.assertRaises(OSError):
            export_diagnostics(report, records)
        self.assertEqual(report.read_bytes(), b"original")
        self.assertEqual(list(self.directory.glob(".wiresift-report-*")), [])
