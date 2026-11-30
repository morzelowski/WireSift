import os
import sqlite3
import stat
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from wiresift.model import Exchange
from wiresift.project import SCHEMA_VERSION, Project, ProjectFormatError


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

    @unittest.skipUnless(os.name == "posix", "requires POSIX project file permissions")
    def test_new_project_and_journal_are_private(self) -> None:
        with closing(Project(self.path)) as project:
            project.append(EXCHANGE)
            journal_path = Path(f"{self.path}-wal")
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(journal_path.stat().st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
