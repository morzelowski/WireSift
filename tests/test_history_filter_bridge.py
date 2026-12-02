from contextlib import closing
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift.desktop_capture import _read_capture_project, _read_frame
from wiresift.desktop_project import change_history_filter, read_project
from wiresift.model import Annotation, ImportedHarExchange
from wiresift.project import (
    HISTORY_FILTER_LIMIT, HISTORY_FILTER_QUERY_LIMIT, Project, ProjectEncryptionUnavailable,
    closed_project_signature, save_closed_har_import, save_closed_scope,
)
from wiresift.project_cipher import require_sqlcipher


def _stamp(path):
    return ":".join(map(str, closed_project_signature(path)))


class HistoryFilterBridgeTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name).resolve()
        self.path = self.folder / "Recorded service.wiresift"

    def cli(self, mode, command, stamp, *, path=None):
        response = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", mode, str(path or self.path), stamp],
            input=json.dumps(command).encode("utf-8"), capture_output=True, timeout=5, check=True,
        )
        self.assertFalse(response.stderr)
        self.assertTrue(response.stdout.endswith(b"\n"))
        return json.loads(response.stdout), len(response.stdout)

    def _exercise_writes(self, path, password=None):
        options = {"_passphrase": password} if password is not None else {}
        with closing(Project(path, password=password)) as project:
            legacy = project.save_history_filter("Legacy settings", "🍐" * HISTORY_FILTER_QUERY_LIMIT, status_class=2)
        stamp = _stamp(path)
        listing = {"action": "historyFilters", **options}
        old, = read_project(path, listing, expected_stamp=stamp)["filters"]
        self.assertEqual(old, {"id": str(legacy.id), "name": legacy.name, "query": legacy.query,
                               "statusClass": 2, "bookmarkedOnly": False})
        command = {"action": "historyFilterSave", "name": "  Straße  ", "query": " service ",
                   "statusClass": 5, "bookmarkedOnly": True, **options}
        result, _ = self.cli("--desktop-project-history-filter", command, stamp, path=path)
        current = result["_projectStamp"]
        new = {"id": str(legacy.id + 1), "name": "Straße", "query": "service",
               "statusClass": 5, "bookmarkedOnly": True}
        self.assertEqual(result, {"ok": True, "filter": new, "_projectStamp": _stamp(path)})
        before = path.read_bytes()
        self.assertEqual(change_history_filter(path, dict(command, name="STRASSE"), expected_stamp=current),
                         {"ok": False, "error": "history_filter_name_conflict"})
        self.assertEqual(change_history_filter(path, dict(command, statusClass=True), expected_stamp=current),
                         {"ok": False, "error": "invalid_request"})
        delete = {"action": "historyFilterDelete", "id": new["id"], **options}
        self.assertEqual(change_history_filter(path, delete, expected_stamp=stamp),
                         {"ok": False, "error": "project_changed"})
        self.assertEqual(change_history_filter(path, dict(delete, id="999"), expected_stamp=current),
                         {"ok": False, "error": "not_found"})
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(read_project(path, listing, expected_stamp=current)["filters"], [old, new])
        deleted = change_history_filter(path, delete, expected_stamp=current)
        self.assertEqual(deleted, {"ok": True, "id": new["id"], "_projectStamp": _stamp(path)})
        self.assertEqual(read_project(path, listing, expected_stamp=deleted["_projectStamp"])["filters"], [old])
        if password is not None:
            self.assertNotIn(b"Legacy settings", path.read_bytes())
        self.assertEqual(set(self.folder.iterdir()), {path})

    def test_closed_filter_writes_keep_existing_tk_presets(self):
        self._exercise_writes(self.path)

    def test_encrypted_closed_filter_writes(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self._exercise_writes(self.path.with_suffix(".wiresiftx"), "Synthetic filter fixture phrase")

    def test_query_status_bookmarks_and_scope_filter_before_pagination(self):
        query = "🍐" * HISTORY_FILTER_QUERY_LIMIT
        inside = replace(EXCHANGE, url="https://records.test/api/" + query, status=503)
        wrong_status = replace(inside, status=200)
        outside = replace(inside, url="https://records.test/other/" + query)
        with closing(Project(self.path)) as project:
            expected = [project.append(inside) for _ in range(51)]
            wrong = [project.append(wrong_status) for _ in range(55)]
            wrong.extend(project.append(outside) for _ in range(55))
            project.append(inside)  # Correct status and scope, but no bookmark.
            for record_id in expected + wrong:
                project.save_annotation(record_id, Annotation(bookmarked=True))
        document = {"version": 1, "rules": [{
            "kind": "include", "prefix": "https://records.test/api/", "subdomains": False, "enabled": True,
        }]}
        save_closed_scope(self.path, json.dumps(document), expected_stamp=_stamp(self.path))
        approved = closed_project_signature(self.path)
        command = {"action": "history", "query": query, "scopeOnly": True,
                   "statusClass": 5, "bookmarkedOnly": True}
        before = self.path.read_bytes()
        page, _ = self.cli("--desktop-project-read", command, _stamp(self.path))
        self.assertEqual([row["id"] for row in page["rows"]], list(map(str, reversed(expected[1:]))))
        last, _ = self.cli("--desktop-project-read", dict(command, before=page["nextBefore"]), _stamp(self.path))
        self.assertEqual([row["id"] for row in last["rows"]], [str(expected[0])])
        self.assertIsNone(last["nextBefore"])
        self.assertEqual(self.path.read_bytes(), before)

        class CaptureSnapshot:
            def read_project_snapshot(self, operation):
                with writer.capture_snapshot(lambda: False):
                    return operation(writer)

        frame = json.dumps(command).encode("utf-8") + b"\n"
        self.assertGreater(len(frame), 8192)
        with closing(Project(self.path, create=False, capture_signature=approved)) as writer:
            with patch("wiresift.desktop_capture.sys.stdin", SimpleNamespace(buffer=BytesIO(frame))):
                parsed = _read_frame()
            self.assertEqual(_read_capture_project(CaptureSnapshot(), self.path, parsed), page)
            self.assertEqual(
                _read_capture_project(CaptureSnapshot(), self.path, dict(command, bookmarkedOnly=1)),
                {"ok": False, "error": "invalid_request"},
            )
            self.assertEqual(
                _read_capture_project(CaptureSnapshot(), self.path, {"action": "historyFilters"}),
                {"ok": False, "error": "invalid_request"},
            )
            writer.settle_capture()

    def test_list_frame_retains_valid_legacy_escaped_presets_and_capacity(self):
        # A legacy Tk query can use controls that require six bytes each in the wire JSON.
        query = "x" + "\x01" * (HISTORY_FILTER_QUERY_LIMIT - 1)
        with closing(Project(self.path)) as project:
            project._db.execute("PRAGMA journal_mode = DELETE")
            for index in range(HISTORY_FILTER_LIMIT):
                project.save_history_filter(f"Legacy {index:03}", query)
        before = self.path.read_bytes()
        response, length = self.cli("--desktop-project-read", {"action": "historyFilters"}, _stamp(self.path))
        self.assertGreater(length, 512 * 1024)
        self.assertLessEqual(length, 1024 * 1024)
        self.assertEqual(len(response["filters"]), HISTORY_FILTER_LIMIT)
        self.assertTrue(all(preset["query"] == query for preset in response["filters"]))
        command = {"action": "historyFilterSave", "name": "One too many", "query": "",
                   "statusClass": None, "bookmarkedOnly": False}
        self.assertEqual(change_history_filter(self.path, command, expected_stamp=_stamp(self.path)),
                         {"ok": False, "error": "history_filter_limit"})
        self.assertEqual(self.path.read_bytes(), before)

    def _exercise_source_filter(self, path, password=None):
        options = {"_passphrase": password} if password is not None else {}
        command = {"action": "history", **options}

        def read(**fields):
            return read_project(path, {**command, **fields}, expected_stamp=_stamp(path))

        recorded = replace(EXCHANGE, url="https://records.test/api/recorded", status=503)
        archived = replace(recorded, url="https://records.test/api/archived", duration_ns=0)
        with closing(Project(path, password=password)) as project:
            first = project.append(recorded)
        before = path.read_bytes()
        legacy = read(source="recorded")
        self.assertEqual(legacy, read())
        self.assertEqual([(row["id"], row["source"]) for row in legacy["rows"]], [(str(first), "recorded")])
        self.assertEqual(legacy["rows"][0]["bodyBytes"], recorded.response_bytes)
        self.assertEqual(read(source="har")["rows"], [])
        self.assertEqual(path.read_bytes(), before)

        entries = [ImportedHarExchange(archived, index, False, True, False) for index in range(1, 52)]
        entries.append(ImportedHarExchange(replace(archived, status=404), 52, False, True, False))
        stamp, imported, duplicates = save_closed_har_import(
            path, "a" * 64, "Synthetic archive.har", entries, expected_stamp=_stamp(path), password=password,
        )
        self.assertEqual((stamp, imported, duplicates), (closed_project_signature(path), 52, 0))
        with closing(Project(path, create=False, password=password)) as project:
            newest_recorded = [project.append(recorded) for _ in range(60)]

        archived_ids = list(map(str, range(first + 51, first, -1)))
        page = read(source="har", query="api/", statusClass=5)
        self.assertEqual([(row["id"], row["source"], row["durationMs"], row["bodyBytes"]) for row in page["rows"]],
                         [(entry, "har", None, None) for entry in archived_ids[:50]])
        self.assertEqual(page["nextBefore"], archived_ids[49])
        last = read(source="har", query="api/", statusClass=5, before=page["nextBefore"])
        self.assertEqual([row["id"] for row in last["rows"]], archived_ids[50:])
        self.assertIsNone(last["nextBefore"])
        second_recorded_page = read(source="recorded", before=str(newest_recorded[10]))
        self.assertEqual([(row["id"], row["source"]) for row in second_recorded_page["rows"]], [
            (str(entry), "recorded") for entry in reversed([first, *newest_recorded[:10]])
        ])
        for invalid in (None, "all", "HAR", False, 1, [], {}):
            self.assertEqual(read(source=invalid), {"ok": False, "error": "invalid_request"})
        resources = read(action="resources", source="har")
        self.assertEqual(resources, {"ok": False, "error": "invalid_request"})

        class CaptureSnapshot:
            def read_project_snapshot(self, operation):
                with writer.capture_snapshot(lambda: False):
                    return operation(writer)

        with closing(Project(path, create=False, password=password,
                             capture_signature=closed_project_signature(path))) as writer:
            capture = CaptureSnapshot()
            live = {"action": "history", "source": "har", "query": "api/", "statusClass": 5}
            self.assertEqual(_read_capture_project(capture, path, live), page)
            self.assertEqual(_read_capture_project(capture, path, dict(live, source=None)),
                             {"ok": False, "error": "invalid_request"})
            writer.settle_capture()
        self.assertEqual(set(self.folder.iterdir()), {path})

    def test_history_source_filter_follows_provenance_before_pagination(self):
        self._exercise_source_filter(self.path)

    def test_encrypted_history_source_filter_follows_provenance_before_pagination(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self._exercise_source_filter(self.path.with_suffix(".wiresiftx"), "Synthetic history source phrase")

    def test_closed_write_checks_existing_filter_schema(self):
        with closing(Project(self.path)) as project:
            saved = project.save_history_filter("Legacy example", "")
            project._db.execute("CREATE INDEX manually_added_filter_index ON history_filters (name)")
        before = self.path.read_bytes()
        stamp = _stamp(self.path)
        command = {"action": "historyFilterDelete", "id": str(saved.id)}
        self.assertEqual(change_history_filter(self.path, command, expected_stamp=stamp),
                         {"ok": False, "error": "unsupported_project"})
        self.assertEqual(self.path.read_bytes(), before)
