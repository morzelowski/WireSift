import json
import os
import sqlite3
import stat
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from threading import Barrier
from unittest.mock import patch

from wiresift.model import Exchange, RelayConnection
from wiresift.project import APPLICATION_ID, SCHEMA_VERSION, Project, ProjectFormatError


EXCHANGE = Exchange(
    started_ns=1_775_000_000_000_000_000,
    duration_ns=510_000,
    method="POST",
    url="http://127.0.0.1:8000/zażółć?q=100%25",
    status=203,
    request_headers=(("Content-Type", "application/octet-stream"), ("X-Local", "Żółć")),
    response_headers=(("Set-Cookie", "sample=a"), ("Set-Cookie", "sample=b")),
    request_preview=b"\x00\xff",
    response_preview=b"partial\n",
    request_bytes=2,
    response_bytes=95,
)

RELAY = RelayConnection(
    started_ns=1_775_000_000_000_000_000,
    duration_ns=510_000,
    client_endpoint="127.0.0.1:61000",
    upstream_endpoint="[::1]:8000",
    client_preview=b"\x00\xff",
    upstream_preview=b"\xa4\x00",
    client_bytes=2,
    upstream_bytes=95,
    client_eof=True,
    upstream_eof=False,
    outcome="timeout",
)


class ProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "Zażółć #100%.wiresift"

    def test_round_trip_and_literal_search(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append(EXCHANGE)
            second = project.append(replace(EXCHANGE, url="http://127.0.0.1:8000/other"))

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get(first), EXCHANGE)
            self.assertEqual(reopened.history("ZAŻÓŁĆ")[0].id, first)
            self.assertEqual(reopened.history("%25")[0].id, first)
            self.assertEqual([row.id for row in reopened.history("203")], [second, first])
            self.assertEqual(reopened.history("POST", limit=1)[0].id, second)
            self.assertEqual(reopened.history(before_id=second)[0].id, first)
            self.assertEqual(reopened.history("missing"), [])
            self.assertIsNone(reopened.get(0))

    def test_open_never_creates_a_missing_file(self) -> None:
        with self.assertRaises(sqlite3.OperationalError):
            Project(self.path, create=False)
        self.assertFalse(self.path.exists())

    def test_rejects_an_unrelated_sqlite_file_without_rewriting_it(self) -> None:
        with closing(sqlite3.connect(self.path)) as unrelated, unrelated:
            unrelated.execute("CREATE TABLE elsewhere (value TEXT)")
            unrelated.execute("INSERT INTO elsewhere VALUES ('synthetic')")
        original = self.path.read_bytes()

        with self.assertRaises(ProjectFormatError):
            Project(self.path)

        self.assertEqual(self.path.read_bytes(), original)

    def test_rejects_newer_project_version(self) -> None:
        Project(self.path).close()
        with closing(sqlite3.connect(self.path)) as other, other:
            other.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

        with self.assertRaises(ProjectFormatError):
            Project(self.path)

    def test_rolls_back_invalid_append_and_can_continue(self) -> None:
        with closing(Project(self.path)) as project:
            with self.assertRaises(sqlite3.IntegrityError):
                project.append(replace(EXCHANGE, response_bytes=0))
            self.assertEqual(project.history(), [])
            self.assertEqual(project.get(project.append(EXCHANGE)), EXCHANGE)

    def test_write_commits_while_another_connection_reads(self) -> None:
        with closing(Project(self.path)) as writer, closing(sqlite3.connect(self.path)) as reader:
            writer.append(EXCHANGE)
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 1)
            writer.append(EXCHANGE)
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 1)
            reader.commit()
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 2)

    def test_round_trip_binary_relay_and_page_metadata(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append_relay(RELAY)
            second = project.append_relay(replace(RELAY, upstream_endpoint="127.0.0.1:8080"))

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get_relay(first), RELAY)
            self.assertIsNone(reopened.get_relay(0))
            self.assertEqual([row.id for row in reopened.relay_history("TIMEOUT")], [second, first])
            self.assertEqual(reopened.relay_history("[::1]", limit=1)[0].id, first)
            earlier = reopened.relay_history(before_id=second)[0]
            self.assertEqual(earlier.id, first)
            self.assertEqual(earlier.upstream_bytes, RELAY.upstream_bytes)
            self.assertIs(earlier.client_eof, True)
            self.assertIs(earlier.upstream_eof, False)

    def test_parallel_open_migrates_v1_and_preserves_http_data(self) -> None:
        self._write_v1_project()
        both_saw_v1 = Barrier(2)
        migrate = Project._migrate_from_v1

        def wait_before_migrating(project: Project) -> None:
            both_saw_v1.wait(timeout=5)
            migrate(project)

        def open_project() -> None:
            with closing(Project(self.path, create=False)) as project:
                self.assertEqual(project.get(42), EXCHANGE)
                self.assertEqual(project.relay_history(), [])

        with patch.object(Project, "_migrate_from_v1", wait_before_migrating):
            with ThreadPoolExecutor(max_workers=2) as pool:
                readers = [pool.submit(open_project) for _ in range(2)]
                for reader in readers:
                    reader.result(timeout=8)

        with closing(sqlite3.connect(self.path)) as migrated:
            self.assertEqual(migrated.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(migrated.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get_relay(project.append_relay(RELAY)), RELAY)

    def test_failed_migration_rolls_back_schema_change(self) -> None:
        self._write_v1_project()
        create_relay_table = Project._create_relay_table

        def fail_after_schema_change(project: Project) -> None:
            create_relay_table(project)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(Project, "_create_relay_table", fail_after_schema_change):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)

        with closing(sqlite3.connect(self.path)) as previous:
            self.assertEqual(previous.execute("PRAGMA user_version").fetchone()[0], 1)
            relay_table = previous.execute(
                "SELECT name FROM sqlite_master WHERE name = 'relay_connections'"
            ).fetchone()
            self.assertIsNone(relay_table)

        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get(42), EXCHANGE)

    def test_sqlite_full_leaves_existing_records_intact(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append_relay(RELAY)
            max_pages = project._db.execute("PRAGMA max_page_count").fetchone()[0]
            used_pages = project._db.execute("PRAGMA page_count").fetchone()[0]
            page_size = project._db.execute("PRAGMA page_size").fetchone()[0]
            project._db.execute(f"PRAGMA max_page_count = {used_pages}")
            oversized = replace(RELAY, client_preview=bytes(page_size * 2), client_bytes=page_size * 2)

            with self.assertRaises(sqlite3.OperationalError) as failure:
                project.append_relay(oversized)

            self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertEqual([row.id for row in project.relay_history()], [first])
            self.assertEqual(project.get_relay(first), RELAY)
            project._db.execute(f"PRAGMA max_page_count = {max_pages}")
            self.assertEqual(project.get_relay(project.append_relay(RELAY)), RELAY)

    def test_recovers_after_a_process_exits_inside_a_write(self) -> None:
        with closing(Project(self.path)) as project:
            recorded = project.append_relay(RELAY)

        script = dedent("""
            import os
            import sys
            from pathlib import Path
            from wiresift.project import Project

            project = Project(Path(sys.argv[1]), create=False)
            project._db.execute("BEGIN IMMEDIATE")
            project._db.execute("DELETE FROM relay_connections")
            os._exit(23)
        """)
        interrupted = subprocess.run([sys.executable, "-c", script, str(self.path)], timeout=10)
        self.assertEqual(interrupted.returncode, 23)

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get_relay(recorded), RELAY)
            self.assertEqual(reopened.get_relay(reopened.append_relay(RELAY)), RELAY)

    def _write_v1_project(self) -> None:
        with closing(sqlite3.connect(self.path)) as previous, previous:
            previous.execute("PRAGMA journal_mode = WAL")
            previous.executescript(f"""
                CREATE TABLE exchanges (
                    id INTEGER PRIMARY KEY,
                    started_ns INTEGER NOT NULL,
                    duration_ns INTEGER NOT NULL CHECK(duration_ns >= 0),
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    status INTEGER NOT NULL CHECK(status BETWEEN 100 AND 599),
                    request_headers TEXT NOT NULL,
                    response_headers TEXT NOT NULL,
                    request_preview BLOB NOT NULL,
                    response_preview BLOB NOT NULL,
                    request_bytes INTEGER NOT NULL CHECK(request_bytes >= length(request_preview)),
                    response_bytes INTEGER NOT NULL CHECK(response_bytes >= length(response_preview))
                );
                PRAGMA application_id = {APPLICATION_ID};
                PRAGMA user_version = 1;
            """)
            previous.execute(
                "INSERT INTO exchanges VALUES (42, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    EXCHANGE.started_ns,
                    EXCHANGE.duration_ns,
                    EXCHANGE.method,
                    EXCHANGE.url,
                    EXCHANGE.status,
                    json.dumps(EXCHANGE.request_headers, ensure_ascii=False),
                    json.dumps(EXCHANGE.response_headers, ensure_ascii=False),
                    EXCHANGE.request_preview,
                    EXCHANGE.response_preview,
                    EXCHANGE.request_bytes,
                    EXCHANGE.response_bytes,
                ),
            )

    @unittest.skipUnless(os.name == "posix", "requires POSIX project file permissions")
    def test_new_project_and_journal_are_private(self) -> None:
        with closing(Project(self.path)) as project:
            project.append(EXCHANGE)
            journal_path = Path(f"{self.path}-wal")
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(journal_path.stat().st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
