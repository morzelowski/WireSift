import json
import os
import subprocess
import sys
import unittest
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_project import EXCHANGE, TLS
from wiresift.desktop_project import read_project, save_evidence_project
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

        approval = read_project(source, {"action": "open", **({"_passphrase": password} if password else {})})
        stamp = approval["_projectStamp"]
        for export_format in ("json", "har"):
            command = {"action": "evidencePreview", "id": str(row), "format": export_format}
            if password:
                command["_passphrase"] = password
            preview = read_project(source, command, expected_stamp=stamp)
            document = preview["document"]
            for secret in ("private-project", "synthetic", "private-host", "query-token", "header-secret", "raw-"):
                self.assertNotIn(secret, document)
            self.assertEqual(preview["digest"], sha256(document.encode("utf-8")).hexdigest())
            data = json.loads(document)
            if export_format == "json":
                self.assertEqual(document, contents)
                continue
            self.assertEqual(data["log"]["version"], "1.2")
            entry, = data["log"]["entries"]
            self.assertEqual(entry["startedDateTime"], "2026-03-31T23:33:20.000Z")
            self.assertEqual(entry["time"], 3.9)
            self.assertEqual(entry["timings"], {"send": -1, "wait": -1, "receive": -1})
            self.assertEqual(entry["_wiresift"]["timingSource"], "recorded_total")
            self.assertEqual(entry["request"], {
                "method": "POST", "url": "http://redacted.invalid/exchange", "httpVersion": "",
                "cookies": [], "headers": [], "queryString": [], "headersSize": -1, "bodySize": 11,
            })
            self.assertEqual(entry["response"], {
                "status": 203, "statusText": "", "httpVersion": "", "cookies": [], "headers": [],
                "content": {"size": 0, "mimeType": ""}, "redirectURL": "", "headersSize": -1, "bodySize": 20000,
            })

    def test_allowed_metrics_only_in_plain_project(self):
        self.check_export("wiresift")

    def test_allowed_metrics_only_in_encrypted_project(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self.check_export("wiresiftx", password="synthetic test passphrase")

    def test_invalid_or_unrepresentable_metrics_are_omitted_as_null(self):
        source = self.directory / "legacy.wiresift"
        with closing(Project(source)) as project:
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
        stamp = read_project(source, {"action": "open"})["_projectStamp"]
        reply = read_project(source, {"action": "evidencePreview", "id": str(row), "format": "har"},
                             expected_stamp=stamp)
        self.assertEqual(reply, {"ok": False, "error": "evidence_preview_failed"})

    def test_desktop_save_publishes_only_the_approved_bytes(self):
        source = self.directory / "approved.wiresift"
        destination = self.directory / "export.HAR"
        with closing(Project(source)) as project:
            row = project.append(EXCHANGE)
        stamp = read_project(source, {"action": "open"})["_projectStamp"]
        command = {"action": "evidencePreview", "id": str(row), "format": "har"}
        self.assertEqual(read_project(source, command), {"ok": False, "error": "invalid_request"})
        self.assertEqual(read_project(source, dict(command, id=str(row + 1)), expected_stamp=stamp),
                         {"ok": False, "error": "not_found"})
        preview = read_project(source, command, expected_stamp=stamp)
        save = dict(command, action="evidenceSave", digest=preview["digest"], _destination=str(destination))
        self.assertEqual(save_evidence_project(source, dict(save, digest="0" * 64), expected_stamp=stamp),
                         {"ok": False, "error": "evidence_changed"})
        self.assertEqual(save_evidence_project(source, dict(save, _destination="wrong.HAR"), expected_stamp=stamp),
                         {"ok": False, "error": "evidence_save_failed"})
        self.assertEqual(save_evidence_project(source, dict(save, _destination=str(destination.with_suffix(".json"))),
                                               expected_stamp=stamp), {"ok": False, "error": "evidence_save_failed"})
        self.assertEqual(save_evidence_project(source, save, expected_stamp="stale"),
                         {"ok": False, "error": "project_changed"})
        self.assertFalse(destination.exists())

        process = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-evidence-save", str(source), stamp],
            input=json.dumps(save), capture_output=True, text=True, timeout=5, check=True,
        )
        self.assertEqual(json.loads(process.stdout), {
            "ok": True, "id": str(row), "format": "har", "digest": preview["digest"],
        })
        self.assertEqual(destination.read_bytes(), preview["document"].encode("utf-8"))
        self.assertEqual(save_evidence_project(source, save, expected_stamp=stamp),
                         {"ok": False, "error": "evidence_exists"})
        self.assertEqual(destination.read_bytes(), preview["document"].encode("utf-8"))
        uncertain = self.directory / "cleanup-failed.har"
        with patch.object(Path, "unlink", side_effect=OSError("simulated failure removing staging entry")):
            result = save_evidence_project(source, dict(save, _destination=str(uncertain)), expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "evidence_save_unconfirmed"})
        self.assertEqual(uncertain.read_bytes(), destination.read_bytes())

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
