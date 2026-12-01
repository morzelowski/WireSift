import json
import os
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_project import EXCHANGE, TLS
from wiresift.http_evidence import PUBLIC_NOTE_LIMIT, evidence_document
from wiresift.model import Annotation
from wiresift.project import Project
from wiresift.project_cipher import ProjectEncryptionUnavailable, require_sqlcipher
from wiresift.report_file import write_report


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)

    def check_export(self, suffix, password=None):
        source = self.directory / f"private-project.{suffix}"
        sample = replace(
            EXCHANGE, duration_ns=3_900_000, tls=TLS,
            url="https://synthetic-user:synthetic-pass@private-host/synthetic-path?token=query-token#fragment",
            request_headers=(("Authorization", "Bearer synthetic-auth"), ("Header-secret-name", "header-secret")),
            response_headers=(("Set-Cookie", "synthetic-cookie"),),
            request_preview=b"raw-request", response_preview=b"raw-response",
            request_bytes=11, response_bytes=20000,
        )
        with closing(Project(source, password=password)) as project:
            row = project.append(sample)
            project.save_annotation(row, Annotation("synthetic private note", True))

        before = source.read_bytes()
        with closing(Project(source, create=False, password=password)) as project:
            metrics = project.get_exchange_metrics(row)
            self.assertIsNone(project.get_exchange_metrics(row + 1))
            destination = self.directory / "Evidência.JSON"
            contents = evidence_document(metrics)
            write_report(destination, contents)
            self.assertEqual(destination.read_bytes(), contents.encode("utf-8"))
            self.assertEqual(json.loads(contents), {
                "format": "wiresift-http-evidence", "version": 1,
                "method": "POST", "status": 203, "duration_ms": 3,
                "request_body_bytes": 11, "response_body_bytes": 20000,
            })
            self.assertEqual(project.annotation(row), Annotation("synthetic private note", True))
            self.assertEqual(project.get(row), sample)
            note = "Żółć • contrôle"
            self.assertEqual(json.loads(evidence_document(metrics, note))["public_note"], note)
            with self.assertRaises(ValueError):
                evidence_document(metrics, "x" * (PUBLIC_NOTE_LIMIT + 1))
        self.assertEqual(source.read_bytes(), before)

    def test_allowed_metrics_only_in_plain_project(self):
        self.check_export("wiresift")

    def test_allowed_metrics_only_in_encrypted_project(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self.check_export("wiresiftx", password="synthetic test passphrase")

    def test_invalid_or_unrepresentable_metrics_are_omitted_as_null(self):
        with closing(Project(self.directory / "legacy.wiresift")) as project:
            row = project.append(replace(EXCHANGE, method="GET-private-token"))
            project._db.execute("PRAGMA ignore_check_constraints = ON")
            project._db.execute(
                "UPDATE exchanges SET status=?, duration_ns=?, request_bytes=?, response_bytes=? WHERE id=?",
                ("synthetic-secret", "synthetic-duration", 2**53, 0, row),
            )
            project._db.execute("PRAGMA ignore_check_constraints = OFF")
            metrics = project.get_exchange_metrics(row)
            self.assertEqual(json.loads(evidence_document(metrics)), {
                "format": "wiresift-http-evidence", "version": 1,
                "method": None, "status": None, "duration_ms": None,
                "request_body_bytes": None, "response_body_bytes": 0,
            })

    def test_non_overwrite_and_failed_write_leave_no_staging_files(self):
        destination = self.directory / "existing.json"
        destination.write_bytes(b"existing file")
        with self.assertRaises(FileExistsError):
            write_report(destination, "{}\n")
        self.assertEqual(destination.read_bytes(), b"existing file")
        with patch("wiresift.report_file.os.fsync", side_effect=OSError("simulated disk failure")):
            with self.assertRaises(OSError):
                write_report(self.directory / "new.json", "{}\n")
        self.assertEqual(list(self.directory.iterdir()), [destination])

    @unittest.skipUnless(os.name == "posix", "requires symbolic link creation")
    def test_non_overwrite_preserves_dangling_symlink(self):
        destination = self.directory / "existing.json"
        missing = self.directory / "missing"
        destination.symlink_to(missing)
        with self.assertRaises(FileExistsError):
            write_report(destination, "{}\n")
        self.assertEqual(destination.readlink(), missing)
        self.assertFalse(missing.exists())
