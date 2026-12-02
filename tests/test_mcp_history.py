"""Exercise the MCP read path with disposable synthetic project data."""

import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift import project_cipher
from wiresift.mcp_history import MAX_RESULTS, ProjectHistoryReader
from wiresift.model import Annotation
from wiresift.project import APPLICATION_ID, Project, ProjectChangedError, ProjectFormatError, ProjectUnlockError


class ProjectHistoryReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        work = TemporaryDirectory(prefix="wiresift-mcp-history-")
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "Zażółć #100%.wiresift"

    def test_search_filters_and_projects_only_approved_metadata(self) -> None:
        marker = "synthetic private evidence"
        preset_name = "synthetic preset name"
        preset_query = "synthetic private search text"
        exchange = replace(
            EXCHANGE, url=f"https://example.invalid/{marker}?token={marker}",
            request_headers=(("Authorization", marker),), response_headers=(("Set-Cookie", marker),),
            response_preview=marker.encode(),
        )
        with closing(Project(self.path)) as writer:
            identifier = writer.append(exchange)
            writer.save_annotation(identifier, Annotation(marker, True))
            writer.save_history_filter(preset_name, preset_query, status_class=2, bookmarked_only=True)
            writer.append(replace(exchange, method=marker))
            writer.append(replace(exchange, method="post"))
            writer.append(replace(exchange, method="GET", status=404))
            invalid_metadata = writer.append(exchange)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE exchanges SET duration_ns = ? WHERE id = ?", (marker, invalid_metadata))

        with closing(ProjectHistoryReader(self.path)) as reader:
            self.assertEqual(len(reader.search()["rows"]), 2)
            result = reader.search(method="POST", status=203)
            self.assertEqual(result, {
                "rows": [{
                    "id": identifier, "method": "POST", "status": 203, "duration_ns": EXCHANGE.duration_ns,
                    "request_bytes": EXCHANGE.request_bytes, "response_bytes": EXCHANGE.response_bytes,
                }],
                "next_before_id": None,
            })
            output = json.dumps(reader.search())
            for private_value in (marker, preset_name, preset_query):
                self.assertNotIn(private_value, output)

    def test_limits_scan_and_pagination_to_the_original_id_window(self) -> None:
        with closing(Project(self.path)) as writer:
            writer.append(replace(EXCHANGE, status=404))
            writer.append_http_batch([EXCHANGE] * 10_000)
            with closing(ProjectHistoryReader(self.path)) as reader:
                newest = writer.append(EXCHANGE)
                first = reader.search()
                self.assertEqual(len(first["rows"]), MAX_RESULTS)
                self.assertEqual(first["rows"][0]["id"], newest - 1)
                cursor = first["next_before_id"]
                self.assertEqual(cursor, first["rows"][-1]["id"])
                self.assertEqual(reader.search(before_id=cursor, limit=1)["rows"][0]["id"], cursor - 1)
                boundary = reader.search(before_id=3, limit=1)
                self.assertEqual(boundary["rows"][0]["id"], 2)
                self.assertIsNone(boundary["next_before_id"])
                for filters in ({"before_id": 2}, {"status": 404}):
                    self.assertEqual(reader.search(**filters), {"rows": [], "next_before_id": None})
                with patch("wiresift.mcp_history.monotonic", side_effect=[0, 1]):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "interrupted"):
                        reader.search(status=404)
                self.assertEqual(reader.search(limit=1)["rows"][0]["id"], newest - 1)

    def test_rejects_bad_filters(self) -> None:
        Project(self.path).close()
        with closing(ProjectHistoryReader(self.path)) as reader:
            for arguments in (
                {"method": "unknown"}, {"status": "203"}, {"status": 600}, {"before_id": -1},
                {"before_id": 2**63}, {"limit": 0}, {"limit": True}, {"limit": MAX_RESULTS + 1},
            ):
                with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                    reader.search(**arguments)

    def _check_closed_snapshot(self, password: str | None) -> None:
        with closing(Project(self.path, password=password)) as writer:
            record = writer.append(EXCHANGE)
        original = self.path.read_bytes()
        with closing(ProjectHistoryReader(self.path, password=password, prefer_closed_snapshot=True)) as reader:
            self.assertEqual([row["id"] for row in reader.search()["rows"]], [record])
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

        with closing(ProjectHistoryReader(self.path, password=password, prefer_closed_snapshot=True)) as reader:
            with closing(Project(self.path, create=False, password=password)) as active:
                active.append(EXCHANGE)
                with self.assertRaises(ProjectChangedError):
                    reader.search()
            with self.assertRaises(ProjectChangedError):
                reader.search()

    def test_closed_plain_snapshot_never_creates_sidecars(self) -> None:
        self._check_closed_snapshot(None)

    def test_closed_encrypted_snapshot_never_creates_sidecars(self) -> None:
        if project_cipher._sqlcipher is None:
            self.skipTest("optional SQLCipher runtime unavailable")
        self.path = self.path.with_suffix(".wiresiftx")
        self._check_closed_snapshot("MCP synthetic snapshot fixture żółć")

    def test_preferred_snapshot_reads_committed_wal_instead_of_ignoring_it(self) -> None:
        with closing(Project(self.path)) as writer:
            record = writer.append(EXCHANGE)
            wal = self.path.with_name(self.path.name + "-wal")
            self.assertGreater(wal.stat().st_size, 0)
            with closing(ProjectHistoryReader(self.path, prefer_closed_snapshot=True)) as reader:
                self.assertEqual([row["id"] for row in reader.search()["rows"]], [record])

    def test_opens_v1_without_migrating_or_writing(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(f"""
                CREATE TABLE exchanges (
                    id INTEGER PRIMARY KEY, started_ns INTEGER NOT NULL, duration_ns INTEGER NOT NULL,
                    method TEXT NOT NULL, url TEXT NOT NULL, status INTEGER NOT NULL,
                    request_headers TEXT NOT NULL, response_headers TEXT NOT NULL,
                    request_preview BLOB NOT NULL, response_preview BLOB NOT NULL,
                    request_bytes INTEGER NOT NULL, response_bytes INTEGER NOT NULL
                );
                PRAGMA application_id = {APPLICATION_ID};
                PRAGMA user_version = 1;
                INSERT INTO exchanges VALUES (42, 1, 2, 'GET', 'http://example.invalid/synthetic',
                                               204, '[]', '[]', x'', x'', 0, 0);
            """)
        original = self.path.read_bytes()
        with closing(ProjectHistoryReader(self.path)) as reader:
            self.assertEqual(reader.search()["rows"][0]["id"], 42)
            self.assertEqual(reader._db.execute("PRAGMA query_only").fetchone(), (1,))
            reader._db.execute("PRAGMA query_only = OFF")
            with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                reader._db.execute("PRAGMA user_version = 2")
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_rejects_noncanonical_history_columns_and_primary_keys(self) -> None:
        for key, duration in (
            ("INTEGER PRIMARY KEY", "INTEGER GENERATED ALWAYS AS (length(url))"),
            ("INTEGER PRIMARY KEY DESC", "INTEGER"),
        ):
            with self.subTest(key=key, duration=duration), closing(sqlite3.connect(self.path)) as db:
                db.executescript(f"""
                    DROP TABLE IF EXISTS exchanges;
                    CREATE TABLE exchanges (
                        id {key}, method TEXT, status INTEGER, url TEXT, duration_ns {duration},
                        request_bytes INTEGER, response_bytes INTEGER
                    );
                    PRAGMA application_id = {APPLICATION_ID};
                    PRAGMA user_version = 1;
                """)
                with self.assertRaises(ProjectFormatError):
                    ProjectHistoryReader(self.path)

    def test_rechecks_schema_for_each_page(self) -> None:
        with closing(Project(self.path)) as writer:
            writer.append(EXCHANGE)
        with closing(ProjectHistoryReader(self.path)) as reader:
            self.assertEqual(len(reader.search()["rows"]), 1)
            with closing(sqlite3.connect(self.path)) as writer, writer:
                writer.execute("ALTER TABLE exchanges RENAME COLUMN duration_ns TO old_duration_ns")
                writer.execute("ALTER TABLE exchanges ADD COLUMN duration_ns INTEGER AS (length(url))")
            with self.assertRaises(ProjectFormatError):
                reader.search()

    def test_missing_and_unrelated_paths_are_rejected(self) -> None:
        with self.assertRaises(sqlite3.OperationalError):
            ProjectHistoryReader(self.path)
        self.assertFalse(self.path.exists())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE elsewhere (value TEXT)")
        with self.assertRaises(ProjectFormatError):
            ProjectHistoryReader(self.path)

    def test_encrypted_wal_is_readable_with_the_right_passphrase(self) -> None:
        if project_cipher._sqlcipher is None:
            self.skipTest("optional SQLCipher runtime unavailable")
        self.path = self.path.with_suffix(".wiresiftx")
        password = "MCP synthetic fixture żółć'\n"
        with closing(Project(self.path, password=password)) as writer:
            oldest = writer.append(EXCHANGE)
            wal = self.path.with_name(self.path.name + "-wal")
            self.assertGreater(wal.stat().st_size, 0)
            with self.assertRaises(ProjectUnlockError):
                ProjectHistoryReader(self.path, password="synthetic incorrect passphrase")
            with closing(ProjectHistoryReader(self.path, password=password, prefer_closed_snapshot=True)) as reader:
                self.assertEqual([row["id"] for row in reader.search()["rows"]], [oldest])
                newest = writer.append(EXCHANGE)
                self.assertEqual([row["id"] for row in reader.search()["rows"]], [oldest])
            with closing(ProjectHistoryReader(self.path, password=password)) as reader:
                self.assertEqual([row["id"] for row in reader.search()["rows"]], [newest, oldest])
