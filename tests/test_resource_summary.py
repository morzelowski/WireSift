"""Verify passive parameter summaries of recorded project resources."""

from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from tests.test_project import EXCHANGE
from wiresift.desktop_project import read_project, save_scope_project
from wiresift.model import ImportedHarExchange
from wiresift.project import Project, ProjectEncryptionUnavailable, closed_project_signature, save_closed_har_import
from wiresift.project_cipher import require_sqlcipher
from wiresift.resource_summary import parse_resource_summary_request, valid_resource_summary_reply


_ORIGIN = "https://fixture.test"
_REQUEST = {"action": "resourceSummary", "kind": "directory", "origin": _ORIGIN, "path": "/catalog/", "scopeOnly": False}
_BASE = replace(EXCHANGE, request_headers=(), request_preview=b"", request_bytes=0)


def _record(path: str, *, origin: str = _ORIGIN):
    return replace(_BASE, url=origin + path)


def _stamp(path: Path) -> str:
    return ":".join(map(str, closed_project_signature(path)))


class ResourceSummaryTest(unittest.TestCase):
    def test_summarizes_query_and_form_names_by_path_and_keeps_precise_source_witnesses(self) -> None:
        body = b"q=private-form-value&format="
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            with closing(Project(path)) as writer:
                one = writer.append(_record("/catalog/one?q=private-query-value&q=repeat&flag"))
                form = writer.append(replace(
                    _record("/catalog/form"), request_headers=(("Content-Type", "application/x-www-form-urlencoded"),),
                    request_preview=body, request_bytes=len(body),
                ))
                writer.append(_record("/catalog/one"))
                plain = writer.append(_record("/catalog/static"))
                partial = writer.append(replace(
                    _record("/catalog/partial?q=private-partial-value"),
                    request_headers=(("Content-Type", "application/json"),), request_preview=b"{", request_bytes=22,
                ))
                unknown = writer.append(replace(
                    _record("/catalog/unknown"), request_headers=(("Content-Type", "application/json"),),
                    request_preview=b"{}", request_bytes=2,
                ))
                writer.append(_record("/catalogue/neighbor?ignored=yes"))
                writer.append(_record("/catalog/other-origin?ignored=yes", origin="https://other.test"))
                writer.append(_record("/catalog/one", origin="https://user:private-userinfo@fixture.test"))
            original = path.read_bytes()
            summary = read_project(path, _REQUEST, expected_stamp=_stamp(path))
            self.assertTrue(valid_resource_summary_reply(summary))
            self.assertEqual((summary["scanned"], summary["matched"], summary["incomplete"]), (9, 7, 2))
            self.assertEqual((summary["urlsWithParameters"], summary["urlsWithoutParameters"], summary["urlsUnknown"]), (3, 1, 1))
            self.assertEqual({row["path"]: (row["id"], row["state"]) for row in summary["urls"]}, {
                "/catalog/one": (str(one), "with"), "/catalog/form": (str(form), "with"),
                "/catalog/static": (str(plain), "without"), "/catalog/unknown": (str(unknown), "unknown"),
                "/catalog/partial": (str(partial), "with"),
            })
            self.assertEqual({(row["name"], row["source"]): row["count"] for row in summary["parameters"]}, {
                ("q", "query"): 2, ("q", "form"): 1, ("format", "form"): 1, ("flag", "query"): 1,
            })
            query_q = next(row for row in summary["parameters"] if (row["name"], row["source"]) == ("q", "query"))
            self.assertEqual(query_q["witnesses"], [
                {"id": str(partial), "path": "/catalog/partial"}, {"id": str(one), "path": "/catalog/one"},
            ])
            self.assertNotIn("private-", json.dumps(summary))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(path.parent.iterdir()), [path])

            scope = json.dumps({"version": 1, "rules": [
                {"kind": "include", "prefix": f"{_ORIGIN}/catalog/", "enabled": True, "subdomains": False},
                {"kind": "exclude", "prefix": f"{_ORIGIN}/catalog/form", "enabled": True, "subdomains": False},
            ]})
            saved = save_scope_project(path, {"action": "scopeSave", "scope": scope}, expected_stamp=_stamp(path))
            scoped = read_project(path, {**_REQUEST, "scopeOnly": True}, expected_stamp=saved["_projectStamp"])
            self.assertEqual((scoped["scanned"], scoped["matched"], scoped["urlsWithParameters"]), (9, 6, 2))
            self.assertNotIn(("q", "form"), {(row["name"], row["source"]) for row in scoped["parameters"]})
            leaf = read_project(path, {**_REQUEST, "kind": "path", "path": "/catalog/one"}, expected_stamp=_stamp(path))
            self.assertEqual((leaf["scanned"], leaf["matched"], leaf["urlsWithParameters"]), (9, 3, 1))

    def test_bounds_project_observations_and_samples(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            with closing(Project(path)) as writer:
                writer.append(_record("/catalog/old?too_old=secret"))
                writer.append(_record("/catalog/static"))
                writer.append(replace(_record("/catalog/unknown"), request_bytes=4))
                writer.append_http_batch([_record("/outside") for _ in range(873)])
                writer.append_http_batch([_record(f"/catalog/{index}?shared=private&n{index}=private") for index in range(125)])
            summary = read_project(path, _REQUEST, expected_stamp=_stamp(path))
            self.assertTrue(valid_resource_summary_reply(summary))
            self.assertEqual((summary["scanned"], summary["matched"], summary["limited"]), (1000, 127, True))
            self.assertEqual((summary["urlsWithParameters"], len(summary["urls"]), summary["urlsOmitted"]), (125, 100, 27))
            self.assertEqual([(row["path"], row["state"]) for row in summary["urls"][-2:]], [
                ("/catalog/unknown", "unknown"), ("/catalog/static", "without"),
            ])
            self.assertEqual((len(summary["parameters"]), summary["parametersOmitted"]), (64, 62))
            shared = summary["parameters"][0]
            self.assertEqual((shared["name"], shared["count"]), ("shared", 125))
            self.assertEqual([row["path"] for row in shared["witnesses"]], [f"/catalog/{index}" for index in range(124, 119, -1)])

    def test_multiple_branches_deduplicate_exchanges_and_keep_same_paths_on_distinct_origins(self) -> None:
        other = "https://other.test"
        request = {
            **_REQUEST,
            "additionalBranches": [
                {"kind": "path", "origin": _ORIGIN, "path": "/catalog/item"},
                {"kind": "origin", "origin": other, "path": ""},
            ],
        }
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            with closing(Project(path)) as writer:
                first = writer.append(_record("/catalog/item?q=synthetic"))
                second = writer.append(_record("/catalog/item?q=synthetic", origin=other))
                writer.append(_record("/elsewhere?exclude=synthetic"))
                writer.append(_record("/catalog/static", origin=other))
            original = path.read_bytes()
            summary = read_project(path, request, expected_stamp=_stamp(path))
            self.assertTrue(valid_resource_summary_reply(summary, parse_resource_summary_request(request)))
            self.assertEqual((summary["scanned"], summary["matched"], summary["urlsWithParameters"],
                              summary["urlsWithoutParameters"]), (4, 3, 2, 1))
            self.assertEqual(summary["parameters"], [{
                "name": "q", "source": "query", "count": 2, "witnesses": [
                    {"id": str(second), "origin": other, "path": "/catalog/item"},
                    {"id": str(first), "origin": _ORIGIN, "path": "/catalog/item"},
                ],
            }])
            self.assertEqual(path.read_bytes(), original)
            scope = json.dumps({"version": 1, "rules": [
                {"kind": "include", "prefix": f"{other}/catalog/item", "enabled": True, "subdomains": False},
            ]})
            saved = save_scope_project(path, {"action": "scopeSave", "scope": scope}, expected_stamp=_stamp(path))
            scoped = read_project(path, {**request, "scopeOnly": True}, expected_stamp=saved["_projectStamp"])
            self.assertEqual((scoped["matched"], scoped["urlsWithParameters"]), (1, 1))
            self.assertEqual(scoped["urls"], [
                {"id": str(second), "origin": other, "path": "/catalog/item", "state": "with"},
            ])

    def test_rejects_malformed_duplicate_and_overlong_branch_lists(self) -> None:
        primary = {key: _REQUEST[key] for key in ("kind", "origin", "path")}
        extra = {"kind": "directory", "origin": "https://other.test", "path": "/other/"}
        invalid = (
            [], None, [primary], [extra, extra], [{**extra, "path": "/other"}],
            [{**extra, "unexpected": True}], [{**extra, "origin": "https://other.test:443"}],
            [{**extra, "path": "/" + "λ" * 4093 + "/"}],
            [{**extra, "path": f"/{index}/"} for index in range(8)],
        )
        for branches in invalid:
            with self.subTest(branches=branches if not isinstance(branches, list) else len(branches)):
                with self.assertRaises(ValueError):
                    parse_resource_summary_request({**_REQUEST, "additionalBranches": branches})

    def test_keeps_query_names_when_an_imported_form_is_incomplete(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            Project(path).close()
            archive = ImportedHarExchange(
                replace(_record("/catalog/partial?kept=secret"),
                        request_headers=(("Content-Type", "application/x-www-form-urlencoded"),),
                        request_preview=b"uncertain=secret", request_bytes=16),
                1, True, False,
            )
            updated_stamp, _, _ = save_closed_har_import(path, "a" * 64, "Fixture.har", [archive], expected_stamp=_stamp(path))
            summary = read_project(path, _REQUEST, expected_stamp=":".join(map(str, updated_stamp)))
            self.assertTrue(valid_resource_summary_reply(summary))
            self.assertEqual((summary["incomplete"], summary["urlsWithParameters"]), (1, 1))
            self.assertEqual([(row["name"], row["source"]) for row in summary["parameters"]], [("kept", "query")])

    def test_extended_stamped_request_and_unicode_display_bound(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresift"
            resource = "/" + "λ" * 3999
            with closing(Project(path)) as writer:
                writer.append(_record(resource + "?flag=private"))
            stamp = _stamp(path)
            command = {**_REQUEST, "kind": "path", "path": resource}
            invalid = {"ok": False, "error": "invalid_request"}
            self.assertEqual(read_project(path, command), invalid)
            self.assertEqual(read_project(path, command, expected_stamp="unapproved"), {"ok": False, "error": "project_changed"})
            for update in ({"scopeOnly": 1}, {"origin": _ORIGIN + ":443"}, {"origin": "http://User@example.test"},
                           {"path": "/outside?"}, {"path": "/outside#"}, {"path": "/outside\0"},
                           {"path": "/" + "λ" * 4096}, {"path": "/\ud800"}, {"kind": []}, {"id": "1"}):
                with self.subTest(update=update):
                    self.assertEqual(read_project(path, {**command, **update}, expected_stamp=stamp), invalid)
            output = subprocess.run(
                [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(path), stamp],
                input=json.dumps(command).encode(), capture_output=True, check=True, timeout=5,
            )
            self.assertEqual(output.stderr, b"")
            summary = json.loads(output.stdout)
            self.assertTrue(valid_resource_summary_reply(summary))
            self.assertEqual(summary["urlsWithParameters"], 1)
            self.assertLessEqual(len(summary["urls"][0]["path"].encode()), 512)
            self.assertTrue(summary["urls"][0]["path"].endswith("…"))

    def test_encrypted_summary_leaves_the_authorized_file_unchanged(self) -> None:
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wiresiftx"
            phrase = "synthetic fixture"
            with closing(Project(path, password=phrase)) as writer:
                writer.append(_record("/catalog/one?q=private"))
            original = path.read_bytes()
            request = {**_REQUEST, "_passphrase": phrase}
            summary = read_project(path, request, expected_stamp=_stamp(path))
            self.assertTrue(valid_resource_summary_reply(summary))
            self.assertEqual(summary["urlsWithParameters"], 1)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(path.parent.iterdir()), [path])
