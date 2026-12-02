"""Exercise the bounded passive response review using synthetic projects."""

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from tests.test_project import EXCHANGE
from wiresift.desktop_project import read_project, save_scope_project
from wiresift.model import ImportedHarExchange
from wiresift.passive_review import RESPONSE_SAMPLE_LIMIT
from wiresift.project import Project, ProjectEncryptionUnavailable, closed_project_signature, save_closed_har_import
from wiresift.project_cipher import require_sqlcipher


def _stamp(path: Path) -> str:
    return ":".join(map(str, closed_project_signature(path)))


def _finding(exchange_id: int, rule: str, occurrences: int = 1, source: str = "recorded") -> dict:
    return {"exchangeId": str(exchange_id), "rule": rule, "occurrences": occurrences, "source": source}


class PassiveReviewTests(TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory(prefix="wiresift-passive-review-")
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name).resolve() / "Synthetic project.wiresift"

    def test_reads_only_response_headers_and_redacts_values(self) -> None:
        with closing(Project(self.path)) as writer:
            settings = writer.append(replace(EXCHANGE, url="https://settings.example.test/marker-secret-path", status=200,
                response_headers=(
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Set-Cookie", "marker-secret-cookie=secret; Path=/"),
                    ("Set-Cookie", 'third_party="private"; SameSite=Lax; SameSite=NONE'),
                    ("Set-Cookie", "preference=hidden; Expires=Wed, 21 Oct 2030 07:28:00 GMT"),
                    ("Set-Cookie", "configured=secret; secure=any; SameSite=None"),
                    ("Set-Cookie", "folded=secret; Path=/, another=secret; Secure"),
                    ("Set-Cookie", "bad name=ignored; SameSite=None"),
                ), response_preview=b"marker-secret-body"))
            writer.append(replace(EXCHANGE, url="https://192.0.2.3/", response_headers=()))
            writer.append(replace(EXCHANGE, url="https://[2001:db8::1]/", response_headers=()))
            writer.append(replace(EXCHANGE, url="https://settings.example.test/", status=204,
                                  response_headers=(("Content-Type", "text/html"),)))
            writer.append(replace(EXCHANGE, url="https://settings.example.test/", method="HEAD", status=200,
                                  response_headers=(("Content-Type", "text/css"), ("Strict-Transport-Security", "max-age=300"))))
            writer.append(replace(EXCHANGE, url="https://settings.example.test/", status=200,
                                  response_headers=(("Content-Type", "text/css"), ("Content-Type", "application/json"),
                                                    ("Strict-Transport-Security", "max-age=300"))))
            http_cookie = writer.append(replace(EXCHANGE, url="http://settings.example.test/", status=500,
                response_headers=(("Set-Cookie", "plaintext=hidden; SameSite=NONE"),
                                  ("Set-Cookie", "plaintext=hidden; SameSite=None; SameSite=Lax"))))
            writer.append(replace(EXCHANGE, url="https://settings.example.test/",
                                  response_headers=(("X-Invalid", "injected\nvalue"),)))
            writer.append(replace(EXCHANGE, url="https://settings.example.test/",
                                  response_headers=(("X-Oversized", "q" * (600 * 1024)),)))
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("UPDATE exchanges SET request_headers = 'not-JSON' WHERE id = ?", (settings,))

        before = self.path.read_bytes()
        stamp = _stamp(self.path)
        response = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path), stamp],
            input=b'{"action":"passiveReview","scopeOnly":false}\n', capture_output=True, timeout=5, check=True,
        )
        self.assertEqual(response.stderr, b"")
        self.assertEqual(json.loads(response.stdout), {"ok": True, "version": 1,
            "scanned": 7, "skipped": 2, "limited": False, "findings": [
                _finding(http_cookie, "cookie_samesite_none_insecure"),
                _finding(settings, "cookie_secure_missing", 2),
                _finding(settings, "cookie_samesite_none_insecure"),
                _finding(settings, "hsts_missing"),
                _finding(settings, "nosniff_missing"),
            ]})
        self.assertNotIn(b"marker-secret", response.stdout)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(_stamp(self.path), stamp)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_requires_exact_stamped_command(self) -> None:
        with closing(Project(self.path)):
            pass
        stamp = _stamp(self.path)
        command = {"action": "passiveReview", "scopeOnly": False}
        self.assertEqual(read_project(self.path, command), {"ok": False, "error": "invalid_request"})
        for invalid in ({"action": "passiveReview"}, dict(command, scopeOnly=1), dict(command, source="recorded"),
                        dict(command, request="secret"), dict(command, _passphrase="unexpected")):
            with self.subTest(invalid=invalid):
                self.assertEqual(read_project(self.path, invalid, expected_stamp=stamp),
                                 {"ok": False, "error": "invalid_request"})
        with closing(Project(self.path, create=False)) as writer:
            writer.append(EXCHANGE)
        self.assertEqual(read_project(self.path, command, expected_stamp=stamp), {"ok": False, "error": "project_changed"})

    def test_scope_is_applied_before_capping_the_sample(self) -> None:
        scoped = replace(EXCHANGE, url="https://scope.example.test/path", status=200, response_headers=())
        background = replace(scoped, url="http://out.example.test/path")
        with closing(Project(self.path)) as writer:
            inside = writer.append(scoped)
            writer.append_http_batch([background] * (RESPONSE_SAMPLE_LIMIT + 1))
        stamp = _stamp(self.path)
        command = {"action": "passiveReview", "scopeOnly": True}
        self.assertEqual(read_project(self.path, command, expected_stamp=stamp), {"ok": True, "version": 1,
            "scanned": 0, "skipped": 0, "limited": False, "findings": []})
        saved = save_scope_project(self.path, {"action": "scopeSave", "scope": json.dumps({"version": 1, "rules": [
            {"enabled": True, "kind": "include", "prefix": "https://scope.example.test/", "subdomains": False},
        ]})}, expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        revision = saved["_projectStamp"]
        self.assertEqual(read_project(self.path, command, expected_stamp=revision), {"ok": True, "version": 1,
            "scanned": 1, "skipped": 0, "limited": False, "findings": [_finding(inside, "hsts_missing")]})
        self.assertEqual(read_project(self.path, dict(command, scopeOnly=False), expected_stamp=revision), {
            "ok": True, "version": 1, "scanned": RESPONSE_SAMPLE_LIMIT, "skipped": 0, "limited": True, "findings": [],
        })
        document = read_project(self.path, {
            "action": "reviewReportPreview", "scopeOnly": False, "rule": None, "exchangeId": None,
        }, expected_stamp=revision)["document"]
        self.assertEqual(json.loads(document)["coverage"], {"scanned": RESPONSE_SAMPLE_LIMIT, "skipped": 0, "limited": True})

    def test_encrypted_complete_har_is_labeled_and_partial_har_is_skipped(self) -> None:
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        path = self.path.with_suffix(".wiresiftx")
        password = "Synthetic diagnostics fixture phrase"
        secure_response = replace(EXCHANGE, url="https://archive.example.test/", duration_ns=0,
                                  status=200, response_headers=())
        with closing(Project(path, password=password)) as writer:
            recorded = writer.append(secure_response)
        revision, imported, duplicates = save_closed_har_import(path, "a" * 64, "Synthetic archive.har", [
            ImportedHarExchange(secure_response, 1, False, False, False),
            ImportedHarExchange(secure_response, 2, False, True, False),
        ], expected_stamp=_stamp(path), password=password)
        self.assertEqual((imported, duplicates), (2, 0))
        stamp = ":".join(map(str, revision))
        before = path.read_bytes()
        command = {"action": "passiveReview", "scopeOnly": False, "_passphrase": password}
        self.assertEqual(read_project(path, command, expected_stamp=stamp), {"ok": True, "version": 1,
            "scanned": 2, "skipped": 1, "limited": False, "findings": [
                _finding(recorded + 1, "hsts_missing", source="har"), _finding(recorded, "hsts_missing"),
            ]})
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def _report_command(self, path: Path, stamp: str, command: dict, *, save: bool = False) -> dict:
        mode = "--desktop-project-evidence-save" if save else "--desktop-project-read"
        result = subprocess.run([sys.executable, "-m", "wiresift.desktop_project", mode, str(path), stamp],
                                input=json.dumps(command).encode("utf-8"), capture_output=True, timeout=5, check=True)
        self.assertEqual(result.stderr, b"")
        self.assertTrue(result.stdout.endswith(b"\n"))
        return json.loads(result.stdout)

    def _exercise_report(self, path: Path, *, password: str | None = None) -> None:
        private_body = b"marker-secret-body"
        private_response = replace(EXCHANGE, url="https://private.example.test/marker-secret-path?key=marker-secret-query",
                                   status=200, duration_ns=0, response_headers=(
                                       ("Content-Type", "text/html"), ("Set-Cookie", "marker-secret-cookie=secret"),
                                       ("Set-Cookie", "marker-second-secret=secret"), ("X-Private", "marker-secret-value"),
                                   ), response_preview=private_body, response_bytes=len(private_body))
        with closing(Project(path, password=password)) as writer:
            recorded = writer.append(private_response)
            writer.append(replace(EXCHANGE, url="http://outside.example.test/", status=200, response_headers=()))
        revision, imported, duplicates = save_closed_har_import(path, "a" * 64, "marker-secret-archive.har", [
            ImportedHarExchange(private_response, 1, False, False, False),
            ImportedHarExchange(private_response, 2, False, True, False),
        ], expected_stamp=_stamp(path), password=password)
        self.assertEqual((imported, duplicates), (2, 0))
        stamp = ":".join(map(str, revision))
        unlock = {"_passphrase": password} if password is not None else {}
        scoped = save_scope_project(path, {"action": "scopeSave", "scope": json.dumps({"version": 1, "rules": [
            {"enabled": True, "kind": "include", "prefix": "https://private.example.test/", "subdomains": False},
        ]}), **unlock}, expected_stamp=stamp)
        self.assertTrue(scoped["ok"], scoped)
        stamp = scoped["_projectStamp"]
        before = path.read_bytes()
        command = {"action": "reviewReportPreview", "scopeOnly": True,
                   "rule": "cookie_secure_missing", "exchangeId": None, **unlock}

        def exact_preview(command: dict, findings: list[dict]) -> dict:
            preview = self._report_command(path, stamp, command)
            document = json.dumps({"format": "wiresift-passive-review", "version": 1, "scopeOnly": True,
                                   "coverage": {"scanned": 2, "skipped": 1, "limited": False},
                                   "findings": findings}, indent=2) + "\n"
            self.assertEqual(preview, {"ok": True, "document": document,
                                       "digest": sha256(document.encode("utf-8")).hexdigest(), "count": len(findings)})
            self.assertNotIn("marker-secret", document)
            self.assertNotIn(path.name, document)
            return preview

        expected = [_finding(recorded + 2, "cookie_secure_missing", 2, "har"),
                    _finding(recorded, "cookie_secure_missing", 2)]
        visible = exact_preview(command, expected)
        individual = exact_preview(dict(command, exchangeId=str(recorded)), expected[1:])
        exact_preview(dict(command, rule="cookie_samesite_none_insecure"), [])
        self.assertEqual(self._report_command(path, stamp, dict(command, exchangeId="999")),
                         {"ok": False, "error": "evidence_changed"})
        destination = path.parent / "review.json"
        save = dict(command, action="reviewReportSave", digest=visible["digest"], _destination=str(destination))
        self.assertEqual(self._report_command(path, stamp, dict(save, digest=individual["digest"]), save=True),
                         {"ok": False, "error": "evidence_changed"})
        self.assertFalse(destination.exists())
        self.assertEqual(self._report_command(path, stamp, save, save=True), {"ok": True, "digest": visible["digest"]})
        self.assertEqual(destination.read_bytes(), visible["document"].encode("utf-8"))
        self.assertEqual(self._report_command(path, stamp, save, save=True), {"ok": False, "error": "evidence_exists"})
        self.assertEqual(destination.read_bytes(), visible["document"].encode("utf-8"))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(_stamp(path), stamp)
        self.assertCountEqual(path.parent.iterdir(), [path, destination])

        with closing(Project(path, create=False, password=password)) as writer:
            writer.append(private_response)
        changed_target = destination.with_stem("stale")
        self.assertEqual(self._report_command(path, stamp, dict(save, _destination=str(changed_target)), save=True),
                         {"ok": False, "error": "project_changed"})
        self.assertFalse(changed_target.exists())

    def test_scoped_report_filters_and_saves_exact_preview(self) -> None:
        self._exercise_report(self.path)

    def test_encrypted_report_excludes_private_data_and_preserves_project(self) -> None:
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self._exercise_report(self.path.with_suffix(".wiresiftx"), password="Synthetic report fixture phrase")

    def test_report_requires_valid_selection_and_native_destination(self) -> None:
        with closing(Project(self.path)):
            pass
        stamp = _stamp(self.path)
        command = {"action": "reviewReportPreview", "scopeOnly": False, "rule": None, "exchangeId": None}
        self.assertEqual(read_project(self.path, command), {"ok": False, "error": "invalid_request"})
        for invalid in (dict(command, scopeOnly=1), dict(command, rule=[]), dict(command, rule="host"),
                        dict(command, exchangeId="1"), dict(command, rule="hsts_missing", exchangeId="01"),
                        dict(command, rule="hsts_missing", exchangeId=1), dict(command, _destination="report.json"),
                        dict(command, _passphrase="unexpected")):
            with self.subTest(invalid=invalid):
                self.assertEqual(read_project(self.path, invalid, expected_stamp=stamp),
                                 {"ok": False, "error": "invalid_request"})
        for field in command:
            missing = {key: value for key, value in command.items() if key != field}
            self.assertEqual(read_project(self.path, missing, expected_stamp=stamp),
                             {"ok": False, "error": "invalid_request"})
        preview = read_project(self.path, command, expected_stamp=stamp)
        save = dict(command, action="reviewReportSave", digest=preview["digest"])
        for invalid in (save, dict(save, destination=str(self.path.with_suffix(".json"))),
                        dict(save, digest="wrong", _destination=str(self.path.with_suffix(".json")))):
            self.assertEqual(self._report_command(self.path, stamp, invalid, save=True),
                             {"ok": False, "error": "invalid_request"})
        for destination in ("relative.json", str(self.path.with_suffix(".har")), str(self.path) + ".json\0"):
            self.assertEqual(self._report_command(self.path, stamp, dict(save, _destination=destination), save=True),
                             {"ok": False, "error": "evidence_save_failed"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
