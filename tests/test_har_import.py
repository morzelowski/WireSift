import base64
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from wiresift.desktop_project import import_har_project, read_project, save_organizer_project
from wiresift.har_import import HAR_BODY_LIMIT, HAR_ENTRY_LIMIT, HAR_FILE_LIMIT, read_har
from wiresift.project import Project, ProjectEncryptionUnavailable
from wiresift.project_cipher import require_sqlcipher


def fixture_entry(path="/goods?tag=one&tag=two"):
    return {
        "startedDateTime": "2025-02-03T08:30:12.123-05:00",
        "time": 12.75,
        "request": {
            "method": "POST", "url": "https://archive.example" + path, "bodySize": 11,
            "headers": [
                {"name": "X-Label", "value": "first"},
                {"name": "X-Label", "value": "second"},
            ],
            "postData": {"mimeType": "text/plain", "text": "source body"},
        },
        "response": {
            "status": 201, "bodySize": 3, "headers": [{"name": "X-Result", "value": "stored"}],
            "content": {"mimeType": "application/octet-stream", "size": 3,
                        "text": base64.b64encode(b"\x00\xffz").decode("ascii"), "encoding": "base64"},
        },
    }


class HarImportTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name).resolve()
        self.source = self.folder / "Recorded service ą.har"

    def write_fixture(self, entries):
        contents = json.dumps({"log": {"version": "1.2", "entries": entries}}, ensure_ascii=False).encode("utf-8-sig")
        self.source.write_bytes(contents)
        return contents

    def stamped(self, path, password=None):
        options = {"_passphrase": password} if password is not None else {}
        return read_project(path, {"action": "open", **options})["_projectStamp"]

    def exercise_import(self, suffix, password=None):
        path = self.folder / ("Imported project" + suffix)
        with closing(Project(path, password=password)):
            pass
        plain_path = fixture_entry()
        incomplete = fixture_entry("/missing")
        incomplete["time"] = -1
        incomplete["response"]["content"].pop("text")
        source_bytes = self.write_fixture([plain_path, "invalid entry", incomplete])
        options = {"_passphrase": password} if password is not None else {}
        stamp = self.stamped(path, password)
        project_before = path.read_bytes()
        command = {"action": "harPreview", "_source": str(self.source), **options}
        preview = read_project(path, command, expected_stamp=stamp)
        self.assertEqual(preview, {
            "ok": True, "digest": sha256(source_bytes).hexdigest(), "name": self.source.name, "omittedCount": 1,
            "rows": [
                {"index": 1, "method": "POST", "url": plain_path["request"]["url"], "status": 201,
                 "requestIncomplete": False, "responseIncomplete": False},
                {"index": 3, "method": "POST", "url": incomplete["request"]["url"], "status": 201,
                 "requestIncomplete": False, "responseIncomplete": True},
            ],
        })
        self.assertEqual(path.read_bytes(), project_before)
        apply = dict(command, action="harImport", digest=preview["digest"], entries=[3])
        self.assertEqual(import_har_project(path, dict(apply, entries=[1, 2]), expected_stamp=stamp),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(path.read_bytes(), project_before)
        process = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-har-import", str(path), stamp],
            input=json.dumps(apply), capture_output=True, text=True, timeout=5, check=True,
        )
        self.assertFalse(process.stderr)
        reply = json.loads(process.stdout)
        current = reply["_projectStamp"]
        self.assertEqual(reply, {"ok": True, "imported": 1, "duplicates": 0, "_projectStamp": current})
        history = read_project(path, {"action": "history", **options}, expected_stamp=current)
        row, = history["rows"]
        self.assertEqual((row["source"], row["path"], row["status"]), ("har", "/missing", 201))
        self.assertIsNone(row["durationMs"])
        target = read_project(path, {"action": "resources", **options}, expected_stamp=current)
        self.assertEqual(target["rows"][0]["source"], "har")
        message = read_project(path, {"action": "message", "id": row["id"], **options}, expected_stamp=current)
        self.assertEqual(message["details"]["provenance"], {
            "source": "har", "name": self.source.name, "digest": preview["digest"], "index": 3,
            "requestIncomplete": False, "responseIncomplete": True, "durationKnown": False,
        })
        self.assertEqual([header["value"] for header in message["request"]["headers"]], ["first", "second"])
        self.assertEqual(base64.b64decode(message["request"]["bodyBase64"]), b"source body")
        self.assertTrue(message["response"]["previewTruncated"])
        self.assertEqual((message["request"]["archive"], message["response"]["archive"]), ("available", "partial"))
        self.assertEqual(self.source.read_bytes(), source_bytes)
        duplicate = import_har_project(path, apply, expected_stamp=current)
        self.assertEqual((duplicate["imported"], duplicate["duplicates"]), (0, 1))
        approved = duplicate["_projectStamp"]
        original = path.read_bytes()
        self.source.write_bytes(source_bytes + b"\n")
        self.assertEqual(import_har_project(path, apply, expected_stamp=approved),
                         {"ok": False, "error": "har_source_changed"})
        self.assertEqual(path.read_bytes(), original)
        document = {
            "version": 1, "active": "inbox", "collections": [],
            "items": [{"id": "1", "exchangeId": row["id"], "collection": "inbox", "note": "", "status": "new"}],
        }
        saved = save_organizer_project(path, {"action": "organizerSave", "organizer": json.dumps(document), **options},
                                       expected_stamp=approved)
        stored = read_project(path, {"action": "organizerLoad", **options}, expected_stamp=saved["_projectStamp"])
        copy = json.loads(stored["organizer"])["snapshots"][row["id"]]
        self.assertEqual((copy["request"]["archive"], copy["response"]["archive"]), ("available", "partial"))
        if password is not None:
            self.assertNotIn(b"source body", path.read_bytes())
            self.assertEqual(set(self.folder.iterdir()), {path, self.source})

    def test_selected_import_and_duplicate_suppression(self):
        self.exercise_import(".wiresift")

    def test_selected_import_into_encrypted_project(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self.exercise_import(".wiresiftx", password="synthetic import test password")

    def test_file_rows_and_body_are_bounded_and_invalid_archive_does_not_change_project(self):
        record = fixture_entry()
        record["request"]["postData"]["text"] = "x" * (HAR_BODY_LIMIT + 10)
        record["request"]["bodySize"] = HAR_BODY_LIMIT + 10
        self.write_fixture([record] + [None] * (HAR_ENTRY_LIMIT - 1) + [fixture_entry("/unpreviewed")])
        archive = read_har(self.source)
        entry, = archive.entries
        self.assertEqual((entry.source_index, archive.omitted_count), (1, HAR_ENTRY_LIMIT))
        self.assertTrue(entry.request_incomplete)
        self.assertEqual(len(entry.exchange.request_preview), HAR_BODY_LIMIT)
        self.assertEqual(entry.exchange.response_preview, b"\x00\xffz")
        parameters = fixture_entry()
        parameters["request"].update(bodySize=0, postData={"params": [{"name": "a", "value": "b"}]})
        self.write_fixture([parameters])
        self.assertTrue(read_har(self.source).entries[0].request_incomplete)
        path = self.folder / "empty.wiresift"
        with closing(Project(path)):
            pass
        stamp = self.stamped(path)
        command = {"action": "harPreview", "_source": str(self.source)}
        self.source.write_bytes(b'{"log":{"version":"1.2","entries":')
        before = path.read_bytes()
        self.assertEqual(read_project(path, command, expected_stamp=stamp), {"ok": False, "error": "har_invalid"})
        with self.source.open("wb") as stream:
            stream.truncate(HAR_FILE_LIMIT + 1)
        self.assertEqual(read_project(path, command, expected_stamp=stamp), {"ok": False, "error": "har_limit"})
        self.assertEqual(path.read_bytes(), before)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a named pipe")
    def test_preview_refuses_nonregular_source_without_reading_it(self):
        path = self.folder / "empty.wiresift"
        with closing(Project(path)):
            pass
        stamp = self.stamped(path)
        os.mkfifo(self.source)
        self.assertEqual(read_project(path, {"action": "harPreview", "_source": str(self.source)}, expected_stamp=stamp),
                         {"ok": False, "error": "har_invalid"})
