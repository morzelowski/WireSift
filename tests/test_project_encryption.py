import os
import secrets
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from unittest.mock import patch

from wiresift import project_cipher
from wiresift.model import Annotation, Exchange, HttpClientSocket, HttpOpeningCandidate, HttpTimelineTiming, TlsMetadata
from wiresift.project import (
    ENCRYPTED_PROJECT_SUFFIX,
    PROJECT_ERRORS,
    SCHEMA_VERSION,
    Project,
    ProjectEncryptionUnavailable,
    ProjectFormatError,
    ProjectUnlockError,
)


def exchange(marker: bytes) -> Exchange:
    return Exchange(1, 2, "GET", "http://127.0.0.1/synthetic", 200, (), (), b"", marker, 0, len(marker))


class EncryptionAvailabilityTest(unittest.TestCase):
    def test_unavailable_runtime_prevents_project_creation(self) -> None:
        with TemporaryDirectory() as work, patch.object(project_cipher, "_sqlcipher", None):
            path = Path(work) / f"project{ENCRYPTED_PROJECT_SUFFIX}"
            with self.assertRaises(ProjectEncryptionUnavailable):
                Project(path, password="synthetic-test-only")
            self.assertFalse(path.exists())

    def test_missing_and_invalid_passwords_prevent_project_creation(self) -> None:
        with TemporaryDirectory() as work:
            path = Path(work) / f"project{ENCRYPTED_PROJECT_SUFFIX}"
            for password in (None, "", "bad\0password", "surrogate\ud800"):
                with self.subTest(password=password), self.assertRaises(ProjectUnlockError):
                    Project(path, password=password)
            self.assertFalse(path.exists())

    def test_a_plaintext_path_cannot_silently_discard_password(self) -> None:
        with TemporaryDirectory() as work:
            path = Path(work) / "project.wiresift"
            with self.assertRaises(ProjectFormatError):
                Project(path, password="synthetic-test-only")
            self.assertFalse(path.exists())
            with closing(Project(path)) as project:
                self.assertFalse(project.encrypted)


class EncryptedProjectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if project_cipher._sqlcipher is None:
            raise unittest.SkipTest("optional SQLCipher runtime unavailable")
        project_cipher.require_sqlcipher()

    def setUp(self) -> None:
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / f"project{ENCRYPTED_PROJECT_SUFFIX.upper()}"
        self.password = secrets.token_urlsafe(24) + " żółć'\n"

    def test_reopen_authentication_and_malformed_ciphertext(self) -> None:
        sample = replace(
            exchange(b"queued synthetic exchange with binary preview\xff"),
            url="https://127.0.0.1/synthetic",
            tls=TlsMetadata("TLSv1.3", "TLS_AES_256_GCM_SHA384", "0123456789abcdef" * 4, None),
            client_socket=HttpClientSocket("127.0.0.1:61000", "127.0.0.1:8000", 1),
        )
        with closing(Project(self.path, password=self.password)) as project:
            self.assertTrue(project.encrypted)
            record_id = project.append(sample)
            project.save_annotation(record_id, Annotation("Synthetic QA note 🐞", True))
            with project._db:
                project._db.execute("DROP TABLE history_filters")
                project._db.execute("DROP INDEX exchanges_http_opening")
                project._db.execute("PRAGMA user_version = 7")

        original = self.path.read_bytes()
        self.assertNotIn(sample.response_preview, original)
        self.assertNotIn(sample.tls.peer_sha256.encode(), original)
        self.assertNotIn(sample.client_socket.client_endpoint.encode(), original)
        self.assertNotIn(self.password.encode(), original)
        with closing(sqlite3.connect(self.path)) as plaintext, self.assertRaises(sqlite3.DatabaseError):
            plaintext.execute("SELECT name FROM sqlite_master").fetchall()
        with self.assertRaises(ProjectUnlockError):
            Project(self.path, create=False, password="deliberately incorrect")
        self.assertEqual(self.path.read_bytes(), original)
        corrupted = self.path.with_stem("corrupted")
        damaged = bytearray(original)
        damaged[180] ^= 1
        corrupted.write_bytes(damaged)
        with self.assertRaises(ProjectUnlockError):
            Project(corrupted, create=False, password=self.password)

        with closing(Project(self.path, create=False, password=self.password)) as reopened:
            self.assertEqual(reopened._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(reopened.get(record_id), sample)
            self.assertEqual(reopened.get_http_client_socket(record_id), sample.client_socket)
            socket = sample.client_socket
            self.assertEqual(reopened.get_http_timeline_timing(record_id, socket), HttpTimelineTiming(
                socket.accepted_ns, sample.started_ns, sample.duration_ns,
            ))
            self.assertIsNone(reopened.get_http_timeline_timing(record_id, replace(socket, accepted_ns=2)))
            self.assertEqual(reopened.http_opening_candidates(
                socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns,
            ), [HttpOpeningCandidate(record_id, socket.accepted_ns)])
            self.assertEqual(reopened.history("synthetic", bookmarked_only=True)[0].id, record_id)
            self.assertEqual(reopened.annotation(record_id), Annotation("Synthetic QA note 🐞", True))

    def test_v8_encrypted_project_migrates_and_keeps_saved_filters_private(self) -> None:
        fixture = exchange(b"stored synthetic exchange")
        with closing(Project(self.path, password=self.password)) as writer:
            record_id = writer.append(fixture)
            with writer._db:
                writer._db.execute("DROP TABLE history_filters")
                writer._db.execute("PRAGMA user_version = 8")

        with closing(Project(self.path, create=False, password=self.password)) as migrated:
            self.assertEqual(migrated._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(migrated.get(record_id), fixture)
            self.assertEqual(migrated.history_filters(), [])
            saved = migrated.save_history_filter("Synthetic encrypted filter", "zażółć with query", status_class=2)

        ciphertext = self.path.read_bytes()
        self.assertNotIn(saved.name.encode(), ciphertext)
        self.assertNotIn(saved.query.encode(), ciphertext)
        with closing(Project(self.path, create=False, password=self.password)) as reopened:
            self.assertEqual(reopened.history_filters(), [saved])

    def test_encrypted_wal_preserves_reader_snapshot_and_batch_rollback(self) -> None:
        initial = exchange(b"older synthetic capture")
        recency = replace(
            exchange(b"most recent synthetic capture in WAL file"),
            client_socket=HttpClientSocket("127.0.0.1:61001", "127.0.0.1:8000", 1),
        )
        with closing(Project(self.path, password=self.password)) as reader:
            older_id = reader.append(initial)
            reader._db.execute("BEGIN")
            self.assertEqual([row.id for row in reader.history()], [older_id])
            with closing(Project(self.path, create=False, password=self.password)) as writer:
                writer.append_http_batch([recency])
                writer.save_annotation(older_id, Annotation(bookmarked=True))
                with self.assertRaises(PROJECT_ERRORS) as failure:
                    writer.append_http_batch([recency] * 40 + [replace(recency, response_bytes=0)])
                self.assertIsInstance(failure.exception, project_cipher._sqlcipher.IntegrityError)
                latest, _ = writer.history()

            self.assertEqual([row.id for row in reader.history()], [older_id])
            self.assertIsNone(reader.get_http_client_socket(latest.id))
            self.assertFalse(reader.annotation(older_id).bookmarked)
            wal = Path(f"{self.path}-wal").read_bytes()
            self.assertGreater(len(wal), 0)
            self.assertNotIn(recency.response_preview, wal)
            self.assertNotIn(recency.client_socket.client_endpoint.encode(), wal)
            self.assertNotIn(self.password.encode(), wal)
            reader._db.commit()
            self.assertEqual(reader.get(latest.id), recency)
            self.assertEqual(reader.get_http_client_socket(latest.id), recency.client_socket)
            self.assertTrue(reader.annotation(older_id).bookmarked)

    def test_process_abort_recovers_committed_encrypted_records(self) -> None:
        Project(self.path, password=self.password).close()
        script = dedent("""
            import os
            import sys
            from pathlib import Path

            from wiresift.model import Exchange
            from wiresift.project import Project

            password = sys.stdin.buffer.read().decode("utf-8")
            project = Project(Path(sys.argv[1]), create=False, password=password)
            project.append(Exchange(1, 2, "GET", "http://127.0.0.1/synthetic", 200, (), (),
                                     b"", b"committed synthetic marker", 0, 26))
            project._db.execute("BEGIN IMMEDIATE")
            project._db.execute("DELETE FROM exchanges")
            os._exit(23)
        """)
        interrupted = subprocess.run(
            [sys.executable, "-c", script, str(self.path)], input=self.password.encode("utf-8"), timeout=10,
        )
        self.assertEqual(interrupted.returncode, 23)
        wal = Path(f"{self.path}-wal").read_bytes()
        self.assertNotIn(b"committed synthetic marker", wal)
        with self.assertRaises(ProjectUnlockError):
            Project(self.path, create=False, password="deliberately incorrect")
        with closing(Project(self.path, create=False, password=self.password)) as recovered:
            self.assertEqual(recovered.get(recovered.history()[0].id), exchange(b"committed synthetic marker"))


if __name__ == "__main__":
    unittest.main()
