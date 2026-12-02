"""Verify portable encrypted project snapshots using disposable fixture data."""

import errno
import json
import os
import sqlite3
import stat
import subprocess
import sys
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from threading import Event
from unittest.mock import patch

from tests.test_pcap import ipv4, pcap_header, pcap_record
from tests.test_project import CLIENT_SOCKET, RELAY
from tests.test_project_encryption import exchange
from wiresift import project_cipher, project_copy
from wiresift.model import Annotation, HttpOpeningCandidate, ImportedHarExchange
from wiresift.project import (
    SCHEMA_VERSION, Project, ProjectChangedError, ProjectEncryptionUnavailable, ProjectFormatError, ProjectUnlockError,
    closed_project_signature, save_closed_har_import,
)
from wiresift.project_copy import ProjectCopyCancelled, ProjectCopyDurabilityError, create_encrypted_copy


class ProjectCopyAvailabilityTest(unittest.TestCase):
    def test_requires_an_encrypted_destination_and_supported_runtime(self):
        with TemporaryDirectory() as work, patch.object(project_cipher, "_sqlcipher", None):
            path = Path(work)
            source = path / "project.wiresift"
            Project(source).close()
            with self.assertRaises(ProjectFormatError):
                create_encrypted_copy(source, path / "copy.wiresift", source_password=None, destination_password="copy")
            with self.assertRaises(ProjectEncryptionUnavailable):
                create_encrypted_copy(source, path / "copy.wiresiftx", source_password=None, destination_password="copy")
            self.assertEqual(list(path.iterdir()), [source])


class ProjectCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if project_cipher._sqlcipher is None:
            raise unittest.SkipTest("optional SQLCipher runtime unavailable")
        project_cipher.require_sqlcipher()

    def setUp(self) -> None:
        temporary = TemporaryDirectory(prefix="wiresift-copy-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.source = self.work / "Źródło #100% 'synthetic'.wiresift"
        self.destination = self.work / "Kopia #100% 'synthetic'.WIRESIFTX"
        self.source_password = "synthetic source backup example ż'\n"
        self.destination_password = "synthetic destination backup example 测'\t"

    def copy(self, source_password=None, **options) -> None:
        create_encrypted_copy(
            self.source, self.destination, source_password=source_password,
            destination_password=self.destination_password, **options,
        )

    def assert_no_copy(self) -> None:
        self.assertFalse(os.path.lexists(self.destination))
        self.assertEqual(list(self.work.glob(".wiresift-copy-*")), [])

    def desktop_copy(self, command, *, stamp=None, script=None):
        if stamp is None:
            stamp = ":".join(map(str, closed_project_signature(self.source)))
        invocation = ("-m", "wiresift.desktop_project") if script is None else ("-c", script)
        result = subprocess.run(
            [sys.executable, *invocation, "--desktop-project-encrypted-copy", str(self.source), stamp],
            input=command if isinstance(command, bytes) else json.dumps(command).encode(),
            capture_output=True, check=True, timeout=15,
        )
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def desktop_command(self, **fields):
        return {"action": "projectEncryptedCopy", "_destination": str(self.destination),
                "_copyPassphrase": self.destination_password, **fields}

    def test_desktop_copy_seals_plain_and_encrypted_sources_without_touching_them(self):
        sample = exchange(b"synthetic closed desktop project response")
        for password in (None, self.source_password):
            with self.subTest(encrypted=password is not None):
                if password is not None:
                    self.source = self.source.with_suffix(".wiresiftx")
                with closing(Project(self.source, password=password)) as source:
                    record_id = source.append(sample)
                    note = Annotation("Synthetic desktop copy notice", True)
                    source.save_annotation(record_id, note)
                    saved_filter = source.save_history_filter("Synthetic scoped filter", "sample", status_class=2)
                source_stamp = ":".join(map(str, closed_project_signature(self.source)))
                archive_entry = ImportedHarExchange(sample, 1, False, False, True)
                save_closed_har_import(self.source, "a" * 64, "Synthetic archive.har", [archive_entry],
                                       expected_stamp=source_stamp, password=password)
                signature = closed_project_signature(self.source)
                original = self.source.read_bytes()
                secret_fields = {} if password is None else {"_passphrase": password}

                if password is not None:
                    self.assertEqual(self.desktop_copy(self.desktop_command(_passphrase="Wrong synthetic passphrase")),
                                     {"ok": False, "error": "unlock_failed"})
                    self.assert_no_copy()
                self.assertEqual(self.desktop_copy(self.desktop_command(**secret_fields)), {"ok": True})

                self.assertEqual(closed_project_signature(self.source), signature)
                self.assertEqual(self.source.read_bytes(), original)
                closed_project_signature(self.destination)
                self.assertNotIn(sample.response_preview, self.destination.read_bytes())
                with closing(Project(self.destination, create=False, read_only=True, password=self.destination_password)) as copied:
                    self.assertEqual(copied.get(record_id), sample)
                    self.assertEqual(copied.annotation(record_id), note)
                    self.assertEqual(copied.history_filters(), [saved_filter])
                    imported_id = next(item.id for item in copied.history() if item.id != record_id)
                    self.assertEqual(copied.har_provenance(imported_id).source_name, "Synthetic archive.har")
                self.destination.unlink()
        self.assert_no_copy()

    def test_desktop_copy_rejects_bad_requests_stale_source_and_destination_collisions(self):
        with closing(Project(self.source)):
            pass
        stamp = ":".join(map(str, closed_project_signature(self.source)))
        command = self.desktop_command()
        for invalid in (
            self.desktop_command(_passphrase="unexpected"), self.desktop_command(_copyPassphrase=""),
            self.desktop_command(_copyPassphrase="ż" * 513), self.desktop_command(_destination="relative.wiresiftx"),
            self.desktop_command(_destination=str(self.destination.with_suffix(".wiresift"))),
            (json.dumps(command)[:-1] + ', "action":"projectEncryptedCopy"}').encode(),
        ):
            self.assertEqual(self.desktop_copy(invalid, stamp=stamp), {"ok": False, "error": "invalid_request"})
        self.assertEqual(self.desktop_copy(command, stamp=stamp + ":0"), {"ok": False, "error": "project_changed"})

        sidecar = Path(f"{self.source}-wal")
        sidecar.touch()
        self.assertEqual(self.desktop_copy(command, stamp=stamp), {"ok": False, "error": "project_busy"})
        self.assertTrue(sidecar.exists())
        sidecar.unlink()

        self.destination.write_bytes(b"synthetic preexisting destination")
        self.assertEqual(self.desktop_copy(command, stamp=stamp), {"ok": False, "error": "project_exists"})
        self.assertEqual(self.destination.read_bytes(), b"synthetic preexisting destination")
        self.destination.unlink()
        self.source.unlink()
        self.assertEqual(self.desktop_copy(command, stamp=stamp), {"ok": False, "error": "project_changed"})
        self.assert_no_copy()

    def test_closed_copy_rechecks_approved_revision_after_verifying_staged_file(self):
        with closing(Project(self.source)):
            pass
        stamp = closed_project_signature(self.source)
        verify_stage = project_copy._verify_staged_copy

        def verify_then_change_source(*args):
            verify_stage(*args)
            metadata = self.source.stat()
            os.utime(self.source, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000))

        with patch.object(project_copy, "_verify_staged_copy", side_effect=verify_then_change_source):
            with self.assertRaises(ProjectChangedError):
                self.copy(expected_source_signature=stamp)
        self.assert_no_copy()
        closed_project_signature(self.source)

    @unittest.skipUnless(os.name == "posix", "SIGTERM allows graceful cleanup on POSIX")
    def test_desktop_copy_cleans_encrypted_staging_on_sigterm_before_publication(self):
        with closing(Project(self.source)):
            pass
        stamp = closed_project_signature(self.source)
        script = dedent("""
            import os
            import signal
            from unittest.mock import patch
            from wiresift import desktop_project, project_copy

            verify = project_copy._verify_staged_copy

            def terminate_after_verification(*args):
                verify(*args)
                os.kill(os.getpid(), signal.SIGTERM)

            with patch.object(project_copy, "_verify_staged_copy", side_effect=terminate_after_verification):
                desktop_project.main()
        """)
        self.assertEqual(self.desktop_copy(self.desktop_command(), script=script),
                         {"ok": False, "error": "project_copy_failed"})
        self.assertEqual(closed_project_signature(self.source), stamp)
        self.assert_no_copy()

    def test_converts_legacy_plaintext_and_migrates_only_the_copy(self):
        sample = exchange(b"synthetic legacy project response")
        annotation = Annotation("Adnotacja źródła 🐞", True)
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
            relay_id = source.append_relay(RELAY)
            source.save_annotation(record_id, annotation)
        with closing(sqlite3.connect(self.source)) as source, source:
            for table in ("offline_packets", "offline_statistics", "offline_interfaces", "offline_captures"):
                source.execute(f"DROP TABLE {table}")
            source.execute("DROP TABLE history_filters")
            source.execute("DROP INDEX exchanges_http_opening")
            for column in ("client_endpoint", "listener_endpoint", "accepted_ns"):
                source.execute(f"ALTER TABLE exchanges DROP COLUMN {column}")
            source.execute("PRAGMA user_version = 4")
        original = self.source.read_bytes()

        self.copy()

        self.assertEqual(self.source.read_bytes(), original)
        self.assertNotIn(sample.response_preview, self.destination.read_bytes())
        with closing(sqlite3.connect(self.destination)) as unkeyed, self.assertRaises(sqlite3.DatabaseError):
            unkeyed.execute("SELECT name FROM sqlite_schema").fetchall()
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(copied.get(record_id), sample)
            self.assertEqual(copied.annotation(record_id), annotation)
            self.assertEqual(copied.get_relay(relay_id), RELAY)
            self.assertEqual(copied.packet_archive.sources(), [])
            self.assertEqual(copied.history_filters(), [])

    def test_copy_migrates_v8_without_changing_the_plaintext_source(self):
        sample = replace(exchange(b"synthetic v8 response"), client_socket=CLIENT_SOCKET)
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
            with source._db:
                source._db.execute("DROP TABLE history_filters")
                source._db.execute("PRAGMA user_version = 8")
        original = self.source.read_bytes()

        self.copy()

        self.assertEqual(self.source.read_bytes(), original)
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(copied.get(record_id), sample)
            self.assertEqual(copied.history_filters(), [])
            self.assertEqual(copied.http_opening_candidates(
                CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns,
            ), [HttpOpeningCandidate(record_id, CLIENT_SOCKET.accepted_ns)])

    def test_copies_committed_wal_data_under_an_independent_password(self):
        self.source = self.source.with_suffix(".wiresiftx")
        capture = self.work / "synthetic.pcap"
        capture.write_bytes(pcap_header("<", linktype=101) + pcap_record("<", ipv4()))
        sample = replace(exchange(b"recent committed captured response in WAL"), client_socket=CLIENT_SOCKET)
        note = Annotation("Aktualny zapis 付", True)
        with closing(Project(self.source, password=self.source_password)) as writer:
            writer._db.execute("PRAGMA wal_autocheckpoint = 0")
            record_id = writer.append(sample)
            writer.save_annotation(record_id, note)
            saved = writer.save_history_filter("Synthetic copy filter", "synthetic", status_class=2, bookmarked_only=True)
            deleted = writer.save_history_filter("Synthetic deleted filter", "")
            writer.delete_history_filter(deleted)
            packet_import = writer.packet_archive.import_capture(capture)
            self.assertGreater(Path(f"{self.source}-wal").stat().st_size, 32)
            writer._db.execute("BEGIN IMMEDIATE")
            writer._db.execute("DELETE FROM exchanges")
            try:
                self.copy(self.source_password)
            finally:
                writer._db.rollback()
            self.assertEqual(writer.get(record_id), sample)

        self.assertNotEqual(self.source.read_bytes()[:16], self.destination.read_bytes()[:16])
        self.assertNotIn(sample.response_preview, self.destination.read_bytes())
        for suffix in ("-wal", "-shm", "-journal"):
            self.assertFalse(Path(f"{self.destination}{suffix}").exists())
        with self.assertRaises(ProjectUnlockError):
            Project(self.destination, create=False, password=self.source_password)
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied.get(record_id), sample)
            self.assertEqual(copied.http_opening_candidates(
                CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns,
            ), [HttpOpeningCandidate(record_id, CLIENT_SOCKET.accepted_ns)])
            self.assertEqual(copied.annotation(record_id), note)
            self.assertEqual(copied.history_filters(), [saved])
            self.assertGreater(copied.save_history_filter("Later filter", "").id, deleted.id)
            self.assertEqual(copied.packet_archive.sources(), [packet_import])
            self.assertEqual(len(copied.packet_archive.packets(packet_import.source_id)), 1)

    def test_rejects_bad_source_password_and_damaged_ciphertext(self):
        self.source = self.source.with_suffix(".wiresiftx")
        Project(self.source, password=self.source_password).close()
        with self.assertRaises(ProjectUnlockError):
            self.copy("synthetic wrong source passphrase")
        self.assert_no_copy()

        damaged = bytearray(self.source.read_bytes())
        damaged[180] ^= 1
        self.source.write_bytes(damaged)
        with self.assertRaises(ProjectUnlockError):
            self.copy(self.source_password)
        self.assert_no_copy()
        self.assertEqual(self.source.read_bytes(), damaged)

    def test_preserves_destination_that_appears_at_publication(self):
        Project(self.source).close()
        publish = project_copy.publish_project

        def reserve_destination(stage, destination):
            destination.write_bytes(b"synthetic competing destination")
            publish(stage, destination)

        with patch.object(project_copy, "publish_project", side_effect=reserve_destination), self.assertRaises(FileExistsError):
            self.copy()

        self.assertEqual(self.destination.read_bytes(), b"synthetic competing destination")
        self.assertEqual(list(self.work.glob(".wiresift-copy-*")), [])

    def test_rejects_existing_destination_and_sidecars(self):
        Project(self.source).close()
        for suffix in ("", "-wal", "-shm", "-journal"):
            existing = Path(f"{self.destination}{suffix}")
            existing.write_bytes(b"synthetic existing file")
            with self.subTest(suffix=suffix), self.assertRaises(FileExistsError):
                self.copy()
            self.assertEqual(existing.read_bytes(), b"synthetic existing file")
            existing.unlink()
        self.assert_no_copy()

    @unittest.skipIf(os.name == "nt", "Windows publishes using a write-through move")
    def test_published_copy_is_kept_when_directory_sync_fails(self):
        sample = exchange(b"synthetic response retained in published copy")
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
        sync = os.fsync

        def fail_on_directory(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.ENOSPC, "synthetic directory sync failure")
            sync(descriptor)

        with patch.object(project_copy.os, "fsync", side_effect=fail_on_directory):
            with self.assertRaises(ProjectCopyDurabilityError):
                self.copy()

        self.assertEqual(list(self.work.glob(".wiresift-copy-*")), [])
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied.get(record_id), sample)
        with closing(Project(self.source, create=False)) as source:
            self.assertEqual(source.get(record_id), sample)

    def test_published_copy_succeeds_when_removing_the_staging_directory_fails(self):
        sample = exchange(b"synthetic response retained after staging cleanup failure")
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
        remove_directory = os.rmdir

        def fail_on_stage(path, *args, **kwargs):
            if Path(path).name.startswith(".wiresift-copy-"):
                raise PermissionError(errno.EACCES, "synthetic staging directory cleanup denial")
            return remove_directory(path, *args, **kwargs)

        with (
            patch.object(os, "rmdir", side_effect=fail_on_stage),
            patch.object(os, "chmod", side_effect=PermissionError(errno.EACCES, "synthetic permission repair denial")),
        ):
            self.copy()

        (stage,) = self.work.glob(".wiresift-copy-*")
        self.assertTrue(stage.is_dir())
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied.get(record_id), sample)

    def test_removes_unpublished_stage_on_sqlite_full_or_cancellation(self):
        sample = exchange(b"synthetic response preserved after copy failure")
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
        snapshot = project_copy._export_snapshot

        def set_small_page_limit(db, *args):
            db.execute("PRAGMA main.max_page_count = 2")
            snapshot(db, *args)

        with patch.object(project_copy, "_export_snapshot", side_effect=set_small_page_limit):
            with self.assertRaises(OSError) as full:
                self.copy()
        self.assertEqual(full.exception.errno, errno.ENOSPC)
        self.assert_no_copy()

        cancel = Event()
        verify_stage = project_copy._verify_staged_copy

        def cancel_after_verification(*args):
            verify_stage(*args)
            cancel.set()

        with patch.object(project_copy, "_verify_staged_copy", side_effect=cancel_after_verification):
            with self.assertRaises(ProjectCopyCancelled):
                self.copy(cancelled=cancel.is_set)
        self.assert_no_copy()
        with closing(Project(self.source, create=False)) as source:
            self.assertEqual(source.get(record_id), sample)

    def test_interruption_before_publication_leaves_source_and_retry_intact(self):
        sample = exchange(b"synthetic source survives interrupted copy")
        with closing(Project(self.source)) as source:
            record_id = source.append(sample)
        script = dedent("""
            import os
            import sys
            from pathlib import Path
            from unittest.mock import patch
            from wiresift.project_copy import create_encrypted_copy

            password = sys.stdin.buffer.read().decode("utf-8")
            with patch("wiresift.project_copy.publish_project", side_effect=lambda *_: os._exit(23)):
                create_encrypted_copy(
                    Path(sys.argv[1]), Path(sys.argv[2]), source_password=None, destination_password=password,
                )
        """)
        child = subprocess.run(
            [sys.executable, "-c", script, str(self.source), str(self.destination)],
            input=self.destination_password.encode("utf-8"), timeout=15,
        )
        self.assertEqual(child.returncode, 23)
        self.assertFalse(self.destination.exists())
        (stage,) = self.work.glob(".wiresift-copy-*/project.wiresiftx")
        self.assertNotIn(sample.response_preview, stage.read_bytes())
        with closing(Project(self.source, create=False)) as source:
            self.assertEqual(source.get(record_id), sample)

        self.copy()
        with closing(Project(self.destination, create=False, password=self.destination_password)) as copied:
            self.assertEqual(copied.get(record_id), sample)


if __name__ == "__main__":
    unittest.main()
