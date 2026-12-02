"""Verify sharing the bounded resource analysis from an approved project."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from tests.test_resource_summary import _ORIGIN, _REQUEST, _record, _stamp
from wiresift.desktop_project import read_project, _save_report_project
from wiresift.model import Annotation
from wiresift.project import Project, ProjectEncryptionUnavailable
from wiresift.project_cipher import require_sqlcipher
from wiresift.resource_report import RESOURCE_REPORT_DOCUMENT_BYTES, resource_report_preview
from wiresift.resource_summary import ResourceSummarySelection


_PREVIEW = {**_REQUEST, "action": "resourceReportPreview", "format": "json"}


def _save_request(request: dict, report: dict, destination: Path) -> dict:
    return {**request, "action": "resourceReportSave", "digest": report["digest"], "receipt": report["receipt"],
            "_destination": str(destination)}


class ResourceReportTest(unittest.TestCase):
    def test_formats_include_observed_names_and_paths_with_no_message_contents(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            body = b"enabled=synthetic-form-value"
            with closing(Project(path)) as writer:
                writer.append(_record("/catalog/<b>&label?%3Cem%3E=synthetic-query-value"))
                writer.append(replace(
                    _record("/catalog/form"), request_headers=(("Content-Type", "application/x-www-form-urlencoded"),),
                    request_preview=body, request_bytes=len(body),
                ))
                writer.append(_record("/elsewhere?ignored=synthetic-out-of-branch"))
            stamp = _stamp(path)
            for export_format in ("json", "html"):
                with self.subTest(format=export_format):
                    request = {**_PREVIEW, "format": export_format}
                    preview = read_project(path, request, expected_stamp=stamp)
                    self.assertEqual(preview, read_project(path, request, expected_stamp=stamp))
                    self.assertEqual(preview.keys(), {"ok", "format", "document", "digest", "receipt"})
                    document = preview["document"]
                    self.assertEqual(preview["digest"], sha256(document.encode()).hexdigest())
                    self.assertNotIn("synthetic-", document)
                    self.assertNotIn("elsewhere", document)
                    if export_format == "html":
                        self.assertTrue(document.startswith("<!doctype html>\n"))
                        self.assertIn("Content-Security-Policy", document)
                        self.assertIn("/catalog/&lt;b&gt;&amp;label", document)
                        self.assertIn("&lt;em&gt;", document)
                        self.assertNotIn("<em>", document)
                        self.assertNotIn("href=", document)
                    else:
                        report = json.loads(document)
                        self.assertEqual(report["version"], 1)
                        self.assertEqual(report["selection"], {
                            "kind": "directory", "origin": _ORIGIN, "path": "/catalog/", "scopeOnly": False,
                        })
                        self.assertEqual(report["summary"]["matched"], 2)
                        self.assertEqual(report["summary"]["parametersTotal"], 2)
                        self.assertEqual({row["name"]: row["source"] for row in report["parameters"]}, {
                            "<em>": "query", "enabled": "form",
                        })
                        self.assertTrue(all(row.keys() == {"path", "state"} for row in report["urls"]))
                        self.assertTrue(all(isinstance(sample, str) for row in report["parameters"] for sample in row["samplePaths"]))

    def test_save_approves_the_exact_preview_and_keeps_existing_files(self) -> None:
        with TemporaryDirectory() as directory:
            source = Path(directory) / "fixture.wiresift"
            resulting = Path(directory) / "analysis.html"
            with closing(Project(source)) as writer:
                writer.append(_record("/catalog/list?flag=synthetic"))
            original = source.read_bytes()
            stamp = _stamp(source)
            request = {**_PREVIEW, "format": "html"}
            preview = read_project(source, request, expected_stamp=stamp)
            save = _save_request(request, preview, resulting)
            self.assertEqual(_save_report_project(source, {**save, "digest": "0" * 64}, expected_stamp=stamp),
                             {"ok": False, "error": "evidence_changed"})
            self.assertEqual(_save_report_project(source, {**save, "_destination": str(resulting.with_suffix(".json"))}, expected_stamp=stamp),
                             {"ok": False, "error": "evidence_save_failed"})
            self.assertEqual(_save_report_project(source, {**save, "document": "forged"}, expected_stamp=stamp),
                             {"ok": False, "error": "invalid_request"})
            self.assertFalse(resulting.exists())
            output = subprocess.run(
                [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-evidence-save", str(source), stamp],
                input=json.dumps(save).encode(), capture_output=True, check=True, timeout=5,
            )
            reply = {"ok": True, "format": "html", "digest": preview["digest"]}
            self.assertEqual(json.loads(output.stdout), reply)
            self.assertEqual(resulting.read_bytes(), preview["document"].encode())
            resulting.write_bytes(b"existing file")
            self.assertEqual(_save_report_project(source, save, expected_stamp=stamp), {"ok": False, "error": "evidence_exists"})
            self.assertEqual(_save_report_project(source, save, expected_stamp="stale"), {"ok": False, "error": "project_changed"})
            self.assertEqual(resulting.read_bytes(), b"existing file")
            self.assertEqual(source.read_bytes(), original)
            self.assertCountEqual(resulting.parent.iterdir(), [source, resulting])

    def test_preview_approval_does_not_cross_project_revisions_with_identical_report_data(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            destination = Path(directory) / "report.json"
            with closing(Project(path)) as writer:
                exchange = writer.append(_record("/catalog/item?flag=synthetic"))
            before = _stamp(path)
            preview = read_project(path, _PREVIEW, expected_stamp=before)
            with closing(Project(path)) as writer:
                writer.save_annotation(exchange, Annotation("Not part of the report", False))
            after = _stamp(path)
            self.assertNotEqual(before, after)
            updated = read_project(path, _PREVIEW, expected_stamp=after)
            self.assertEqual(updated["document"], preview["document"])
            self.assertNotEqual(updated["receipt"], preview["receipt"])
            stale = _save_request(_PREVIEW, preview, destination)
            self.assertEqual(_save_report_project(path, stale, expected_stamp=after),
                             {"ok": False, "error": "evidence_changed"})
            self.assertFalse(destination.exists())
            valid = _save_request(_PREVIEW, updated, destination)
            self.assertTrue(_save_report_project(path, valid, expected_stamp=after)["ok"])

    def test_preview_approval_distinguishes_raw_paths_when_their_html_labels_match(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            destination = Path(directory) / "report.html"
            first = {**_PREVIEW, "format": "html", "kind": "path", "path": "/catalog/\u202e"}
            second = {**first, "path": "/catalog/\\u202e"}
            with closing(Project(path)) as writer:
                for branch in (first, second):
                    writer.append(_record(branch["path"]))
            stamp = _stamp(path)
            preview = read_project(path, first, expected_stamp=stamp)
            other = read_project(path, second, expected_stamp=stamp)
            self.assertEqual(preview["document"], other["document"])
            self.assertNotEqual(preview["receipt"], other["receipt"])
            self.assertEqual(_save_report_project(path, _save_request(second, preview, destination),
                                                  expected_stamp=stamp),
                             {"ok": False, "error": "evidence_changed"})
            self.assertFalse(destination.exists())

    def test_encrypted_save_and_stamped_preview(self) -> None:
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        with TemporaryDirectory() as directory:
            source = Path(directory) / "fixture.wiresiftx"
            resulting = Path(directory) / "analysis.json"
            passphrase = "report fixture passphrase"
            with closing(Project(source, password=passphrase)) as writer:
                writer.append(_record("/catalog/list?flag=synthetic"))
            original = source.read_bytes()
            request = {**_PREVIEW, "_passphrase": passphrase}
            stamp = _stamp(source)
            self.assertEqual(read_project(source, request), {"ok": False, "error": "invalid_request"})
            preview = read_project(source, request, expected_stamp=stamp)
            self.assertEqual(_save_report_project(source, _save_request(request, preview, resulting), expected_stamp=stamp),
                             {"ok": True, "format": "json", "digest": preview["digest"]})
            self.assertEqual(resulting.read_bytes(), preview["document"].encode())
            self.assertNotIn(passphrase, preview["document"])
            self.assertEqual(source.read_bytes(), original)
            self.assertCountEqual(resulting.parent.iterdir(), [source, resulting])

    def test_multibranch_report_lists_origins_and_binds_the_ordered_selection(self) -> None:
        other = "https://other.test"
        extras = [
            {"kind": "origin", "origin": other, "path": ""},
            {"kind": "path", "origin": _ORIGIN, "path": "/catalog/item"},
        ]
        request = {**_PREVIEW, "additionalBranches": extras}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            destination = Path(directory) / "report.json"
            with closing(Project(path)) as writer:
                writer.append(_record("/catalog/item?q=synthetic"))
                writer.append(_record("/catalog/item?q=synthetic", origin=other))
            original = path.read_bytes()
            stamp = _stamp(path)
            preview = read_project(path, request, expected_stamp=stamp)
            report = json.loads(preview["document"])
            primary = {key: request[key] for key in ("kind", "origin", "path")}
            self.assertEqual(report["version"], 2)
            self.assertEqual(report["selection"], {"scopeOnly": False, "branches": [primary, *extras]})
            self.assertEqual(report["summary"]["matched"], 2)
            self.assertEqual(report["parameters"], [{
                "name": "q", "source": "query", "count": 2, "samplePaths": [
                    {"origin": other, "path": "/catalog/item"}, {"origin": _ORIGIN, "path": "/catalog/item"},
                ],
            }])
            receipt_input = "\n".join(("wiresift-resource-report-v2", stamp, "0", "3",
                                      "directory", _ORIGIN, "/catalog/", "origin", other, "",
                                      "path", _ORIGIN, "/catalog/item", "json", preview["digest"]))
            self.assertEqual(preview["receipt"], sha256(receipt_input.encode()).hexdigest())
            alternate = {**request, "additionalBranches": extras[::-1]}
            self.assertEqual(_save_report_project(path, _save_request(alternate, preview, destination),
                                                  expected_stamp=stamp), {"ok": False, "error": "evidence_changed"})
            self.assertFalse(destination.exists())
            self.assertTrue(_save_report_project(path, _save_request(request, preview, destination),
                                                expected_stamp=stamp)["ok"])
            self.assertEqual(destination.read_bytes(), preview["document"].encode())
            self.assertEqual(path.read_bytes(), original)
            html = read_project(path, {**request, "format": "html"}, expected_stamp=stamp)["document"]
            self.assertIn(f"<code>{other}/catalog/item</code>", html)
            self.assertIn(f"<code>{_ORIGIN}/catalog/item</code>", html)
            self.assertIn("Selected branches", html)

    def test_serialization_stays_bounded_when_markup_escaping_expands_paths(self) -> None:
        selection = ResourceSummarySelection("directory", _ORIGIN, "/catalog/", False)
        paths = [f"/catalog/{index}/" + "&" * 495 for index in range(100)]
        examples = [{"id": str(index + 1), "path": path} for index, path in enumerate(paths[:5])]
        summary = {
            "scanned": 150, "matched": 150, "incomplete": 0, "limited": False,
            "urlsWithParameters": 150, "urlsWithoutParameters": 0, "urlsUnknown": 0,
            "urls": [{"path": path, "state": "with"} for path in paths],
            "parameters": [
                {"name": f"param{index}", "source": "query", "count": 5, "witnesses": examples}
                for index in range(64)
            ],
            "urlsOmitted": 50, "parametersOmitted": 8,
        }
        html = resource_report_preview(selection, "html", summary, stamp="fixture")["document"]
        self.assertLessEqual(len(html.encode()), RESOURCE_REPORT_DOCUMENT_BYTES)
        self.assertIn("<dt>URLs with parameters</dt><dd>150</dd>", html)
        self.assertIn("<dt>Parameter names</dt><dd>72</dd>", html)
        self.assertNotIn("<dt>URLs omitted from details</dt><dd>50</dd>", html)
        self.assertNotIn("<dt>Parameter names omitted from details</dt><dd>8</dd>", html)


if __name__ == "__main__":
    unittest.main()
