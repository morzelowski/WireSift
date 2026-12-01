"""Exercise desktop soak reconciliation with synthetic persisted fixture metadata."""

import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from benchmarks.run import TARGETS
from benchmarks.soak_records import reconcile
from wiresift.model import Exchange
from wiresift.project import Project


_ORIGIN_PORT = 8710
_URL = f"http://127.0.0.1:{_ORIGIN_PORT}/bench/soak/"


def _exchange(url: str, *, method: str = "POST", status: int = 200) -> Exchange:
    return Exchange(1, 0, method, url, status, (), (), b"", b"", 0, 0)


class SoakRecordsTest(unittest.TestCase):
    def setUp(self) -> None:
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "Fixture #% writable.wiresift"

    def reconcile(self, planned, successes):
        return reconcile(
            self.path, planned=planned, completed=len(successes), was_successful=successes.__contains__,
            origin_port=_ORIGIN_PORT,
        )

    def test_exact_fixture_rows_reconcile_once_per_id_and_leave_project_unchanged(self) -> None:
        unexpected = [
            _exchange(_URL + "08"), _exchange(_URL + "%31"), _exchange(_URL + "²"), _exchange(_URL + "١"),
            _exchange(_URL + "1?"), _exchange(_URL + "1#"), _exchange(_URL + "1\0"), _exchange(_URL + "20"),
            _exchange(_URL + "+1"), _exchange(_URL + "-1"), _exchange(_URL + "1" * (256 * 1024)),
            _exchange(_URL.replace("http:", "https:") + "1"),
            _exchange(_URL.replace("127.0.0.1", "127.0.0.2") + "1"),
            _exchange(_URL.replace(f":{_ORIGIN_PORT}", f":{_ORIGIN_PORT + 1}") + "1"),
            _exchange(_URL + "1", method="GET"), _exchange(_URL + "1", status=201),
        ]
        with closing(Project(self.path)) as project:
            project.append_http_batch([_exchange(_URL + str(index)) for index in (0, 0, 9, 9, 16)] + unexpected)
            malformed = project.append(_exchange(_URL + "1"))
            with project._db:
                project._db.execute("UPDATE exchanges SET url = CAST(x'ff' AS TEXT) WHERE id = ?", (malformed,))
        original = self.path.read_bytes()
        successes = {0, 1, 16}
        checked = []

        def was_successful(index):
            checked.append(index)
            return index in successes

        self.assertEqual(reconcile(
            self.path, planned=20, completed=len(successes), was_successful=was_successful, origin_port=_ORIGIN_PORT,
        ), {
            "persisted_measured_rows": 5,
            "persisted_duplicates": 2,
            "successful_unpersisted": 1,
            "persisted_without_success": 1,
            "unrecognized_rows": len(unexpected) + 1,
        })
        self.assertEqual(sorted(checked), [0, 9, 16])
        self.assertEqual(self.path.read_bytes(), original)

    def test_readonly_connection_sees_committed_wal_and_does_not_create_project(self) -> None:
        with self.assertRaises(sqlite3.OperationalError):
            self.reconcile(0, set())
        self.assertFalse(self.path.exists())
        with closing(Project(self.path)) as writer:
            writer._db.execute("PRAGMA wal_autocheckpoint = 0")
            writer.append(_exchange(_URL + "0"))
            wal = self.path.with_name(self.path.name + "-wal")
            self.assertGreater(wal.stat().st_size, 32)
            with writer._db:
                writer._db.execute("DELETE FROM exchanges")
                self.assertEqual(self.reconcile(1, {0})["persisted_measured_rows"], 1)

    def test_scans_only_fixture_metadata(self) -> None:
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("CREATE TABLE exchanges(method TEXT, status INTEGER, url TEXT)")
            database.execute("INSERT INTO exchanges VALUES ('POST', 200, ?)", (_URL + "0",))
        self.assertEqual(self.reconcile(1, {0}), {
            "persisted_measured_rows": 1,
            "persisted_duplicates": 0,
            "successful_unpersisted": 0,
            "persisted_without_success": 0,
            "unrecognized_rows": 0,
        })

    def test_rejects_bad_plan_port_and_inconsistent_completion_counts(self) -> None:
        maximum = TARGETS["soak_hours"] * 3600 * TARGETS["soak_requests_per_second"]
        with closing(Project(self.path)) as project:
            project.append(_exchange(_URL + "0"))
        for planned, completed, port in ((-1, 0, _ORIGIN_PORT), (maximum + 1, 0, _ORIGIN_PORT), (1, 2, _ORIGIN_PORT),
                                         (True, 1, _ORIGIN_PORT), (1, 0, 0), (1, 0, 65536)):
            with self.subTest(planned=planned, completed=completed, port=port), self.assertRaises(ValueError):
                reconcile(self.path, planned=planned, completed=completed, was_successful=lambda _: False, origin_port=port)
        for completed, success in ((0, True), (1, False)):
            with self.subTest(completed=completed, success=success), self.assertRaises(ValueError):
                reconcile(
                    self.path, planned=1, completed=completed, was_successful=lambda _: success, origin_port=_ORIGIN_PORT,
                )
        self.assertEqual(self.reconcile(0, set())["unrecognized_rows"], 1)
