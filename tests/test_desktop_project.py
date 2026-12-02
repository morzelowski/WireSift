"""Exercise the local HTML workspace bridge with disposable projects."""

from contextlib import closing
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift import project_cipher
from wiresift.desktop_project import _REPLY_BYTES, annotate_project, create_project, read_project
from wiresift.model import Annotation
from wiresift.project import APPLICATION_ID, NOTE_LIMIT, SCHEMA_VERSION, Project, closed_project_signature
from wiresift.project_file import publish_project
from wiresift.resource_map import HTTP_RESOURCE_PAGE_SIZE


class DesktopProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "Inventory współpraca.wiresift"

    def invoke_create(self, command):
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-create", str(self.path)],
            input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertNotIn(os.fsencode(self.path.parent), result.stdout)
        return json.loads(result.stdout)

    def test_request_preview_marks_a_clipped_method_or_target(self) -> None:
        short = "http://127.0.0.1/fixture"
        urls = [short + "/" + "x" * length for length in (1200, 9000)]
        complete = replace(EXCHANGE, response_bytes=len(EXCHANGE.response_preview))
        fixtures = [replace(complete, url=short, method="X" * 81)]
        fixtures.extend(replace(complete, url=url + suffix) for url in urls for suffix in ("a", "b"))
        with closing(Project(self.path)) as writer:
            ids = [writer.append(exchange) for exchange in fixtures]
        messages = [read_project(self.path, {"action": "message", "id": str(record)}) for record in ids]

        for message in messages:
            self.assertTrue(message["request"]["previewTruncated"])
            self.assertFalse(message["response"]["previewTruncated"])
        for left, right in ((messages[1], messages[2]), (messages[3], messages[4])):
            for mode in ("raw", "hex"):
                self.assertEqual(left["request"][mode], right["request"][mode])

    def test_create_cli_publishes_an_empty_project_with_a_stable_stamp(self) -> None:
        self.assertEqual(self.invoke_create({"action": "create", "path": str(self.path)}),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(list(self.path.parent.iterdir()), [])
        created = self.invoke_create({"action": "create"})
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        self.assertEqual(created, {
            "ok": True, "project": self.path.name, "rows": [], "nextBefore": None, "_projectStamp": stamp,
        })
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(read_project(self.path, {"action": "open"}), created)
        self.assertEqual(read_project(self.path, {"action": "history"}, expected_stamp=stamp)["rows"], [])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

        with closing(Project(self.path, create=False)) as writer:
            self.assertEqual(writer._db.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
            self.assertEqual(writer._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(writer.history(), [])
            exchange_id = writer.append(EXCHANGE)
        self.assertEqual(read_project(self.path, {"action": "history"}, expected_stamp=stamp),
                         {"ok": False, "error": "project_changed"})
        reopened = read_project(self.path, {"action": "open"})
        self.assertEqual([row["id"] for row in reopened["rows"]], [str(exchange_id)])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_preserves_existing_destination_and_stale_sidecars(self) -> None:
        marker = b"synthetic existing project file"
        for suffix in ("", "-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                occupied = self.path.with_name(self.path.name + suffix)
                occupied.write_bytes(marker)
                self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
                self.assertEqual(occupied.read_bytes(), marker)
                self.assertEqual(list(self.path.parent.iterdir()), [occupied])
                occupied.unlink()
        if os.name == "posix":
            target = self.path.with_stem("missing")
            self.path.symlink_to(target)
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
            self.assertEqual(self.path.readlink(), target)
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_preserves_a_file_claimed_at_publication(self) -> None:
        marker = b"synthetic competing destination"

        def claim_destination(stage, destination):
            destination.write_bytes(marker)
            publish_project(stage, destination)

        with patch("wiresift.desktop_project.publish_project", side_effect=claim_destination) as publication:
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
            publication.assert_called_once()
        self.assertEqual(self.path.read_bytes(), marker)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_cleans_staging_on_initialization_or_file_sync_failure(self) -> None:
        for target in ("wiresift.project.Project._initialize", "wiresift.desktop_project.os.fsync"):
            with self.subTest(target=target), patch(target, side_effect=OSError(errno.ENOSPC, "synthetic write failure")):
                self.assertEqual(create_project(self.path), {"ok": False, "error": "project_create_failed"})
                self.assertEqual(list(self.path.parent.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires directory fsync publication")
    def test_create_keeps_a_reopenable_project_when_directory_sync_fails(self) -> None:
        sync = os.fsync

        def fail_on_directory(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EIO, "synthetic directory sync failure")
            sync(descriptor)

        with patch("wiresift.project_file.os.fsync", side_effect=fail_on_directory):
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_created_unavailable"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        reopened = read_project(self.path, {"action": "open"})
        self.assertTrue(reopened["ok"])
        self.assertEqual(reopened["rows"], [])
        with closing(Project(self.path, create=False)) as writer:
            self.assertEqual(writer.history(), [])

    def _invoke_annotation(self, path: Path, stamp: str, command: dict) -> dict:
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-annotate", str(path), stamp],
            input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=8,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertNotIn(os.fsencode(path.parent), result.stdout)
        self.assertNotIn(b"secret annotation fixture", result.stdout)
        return json.loads(result.stdout)

    def test_annotation_cli_updates_existing_exchange_and_returns_fresh_stamp(self) -> None:
        with closing(Project(self.path)) as writer:
            other = writer.append(EXCHANGE)
            exchange_id = writer.append(EXCHANGE)
            writer.save_annotation(other, Annotation("Retained annotation", True))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        query = {"action": "message", "id": str(exchange_id)}
        self.assertEqual(read_project(self.path, query, expected_stamp=stamp)["annotation"],
                         {"note": "", "bookmarked": False})
        note = "  Review żółć 🧪\r\n<note>  "
        request = {"action": "annotate", "id": str(exchange_id), "note": note, "bookmarked": True}
        result = self._invoke_annotation(self.path, stamp, request)
        self.assertTrue(result["ok"], result)
        fresh = result.pop("_projectStamp")
        self.assertEqual(fresh, ":".join(map(str, closed_project_signature(self.path))))
        self.assertNotEqual(fresh, stamp)
        self.assertEqual(result, {"ok": True, "id": str(exchange_id), "annotation": {"note": note, "bookmarked": True}})
        self.assertEqual(read_project(self.path, query, expected_stamp=fresh)["annotation"], result["annotation"])
        self.assertTrue(read_project(self.path, {"action": "history"}, expected_stamp=fresh)["rows"][0]["bookmarked"])
        self.assertEqual(self._invoke_annotation(self.path, stamp, request), {"ok": False, "error": "project_changed"})
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation(note, True))
            self.assertEqual(reopened.annotation(other), Annotation("Retained annotation", True))
            self.assertEqual(reopened.get(exchange_id), EXCHANGE)
        cleared = self._invoke_annotation(self.path, fresh, dict(request, note="", bookmarked=False))
        self.assertEqual(cleared["annotation"], {"note": "", "bookmarked": False})
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation())
            self.assertEqual(reopened.annotation(other), Annotation("Retained annotation", True))
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_annotation_cli_refuses_busy_writer_and_replaced_file(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        request = {"action": "annotate", "id": str(exchange_id), "note": "Draft note", "bookmarked": True}
        with closing(Project(self.path, create=False)) as writer:
            writer._db.execute("BEGIN IMMEDIATE")
            try:
                self.assertEqual(self._invoke_annotation(self.path, stamp, request),
                                 {"ok": False, "error": "project_busy"})
            finally:
                writer._db.rollback()
            self.assertEqual(writer.annotation(exchange_id), Annotation())
        replacement = self.path.with_stem("Replacement")
        with closing(Project(replacement)) as writer:
            writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Retained replacement", False))
        replacement.replace(self.path)
        before = self.path.read_bytes()
        self.assertEqual(self._invoke_annotation(self.path, stamp, request), {"ok": False, "error": "project_changed"})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    @unittest.skipUnless(os.name == "posix", "Exercise a rename while the original file descriptor is open")
    def test_annotation_detects_a_replacement_after_opening_connection(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        replacement = self.path.with_stem("Replacement")
        with closing(Project(replacement)) as writer:
            writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Retained replacement", False))
        original_connection = sqlite3.connect
        replacement_content = replacement.read_bytes()

        def open_before_replacement(*args, **kwargs):
            connection = original_connection(*args, **kwargs)
            replacement.replace(self.path)
            return connection

        with patch("wiresift.project.sqlite3.connect", side_effect=open_before_replacement):
            result = annotate_project(self.path, {
                "action": "annotate", "id": str(exchange_id), "note": "Uncommitted note", "bookmarked": True,
            }, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        self.assertEqual(self.path.read_bytes(), replacement_content)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_annotation_cli_refuses_malformed_input_and_preserves_existing_note(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Preserve me", True))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        command = {"action": "annotate", "id": str(exchange_id), "note": "List", "bookmarked": False}
        before = self.path.read_bytes()
        for fields in ({"bookmarked": 1}, {"bookmarked": "false"}, {"id": "01"}, {"note": None},
                       {"note": "\0"}, {"note": "\ud800"}, {"note": "🧪" * (NOTE_LIMIT + 1)},
                       {"path": str(self.path)}, {"_passphrase": "forbidden"}):
            with self.subTest(fields=tuple(fields)):
                self.assertEqual(self._invoke_annotation(self.path, stamp, command | fields),
                                 {"ok": False, "error": "invalid_request"})
        self.assertFalse(self._invoke_annotation(self.path, stamp, dict(command, id="9223372036854775807"))["ok"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_invalid_stored_note_remains_read_only_and_message_stays_visible(self) -> None:
        stored = "n" * (NOTE_LIMIT + 1)
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
            with writer._db:
                writer._db.execute("INSERT INTO exchange_annotations VALUES (?, ?, 1)", (exchange_id, stored))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        message = read_project(self.path, {"action": "message", "id": str(exchange_id)}, expected_stamp=stamp)
        self.assertTrue(message["ok"])
        self.assertIsNone(message["annotation"])
        self.assertTrue(message["response"]["raw"])
        before = self.path.read_bytes()
        result = self._invoke_annotation(self.path, stamp, {
            "action": "annotate", "id": str(exchange_id), "note": "", "bookmarked": False,
        })
        self.assertEqual(result, {"ok": False, "error": "annotation_save_failed"})
        self.assertEqual(self.path.read_bytes(), before)

    def test_annotation_refuses_unexpected_schema_effects(self) -> None:
        fixtures = (
            ("trigger", ("""CREATE TRIGGER annotation_test AFTER INSERT ON exchange_annotations BEGIN
                                 SELECT 1;
                             END""",)),
            ("extra-column", ("ALTER TABLE exchange_annotations ADD COLUMN phase TEXT DEFAULT 'review'",)),
            ("extra-index", ("CREATE INDEX annotation_note_test ON exchange_annotations(note)",)),
            ("different-predicate", (
                "DROP INDEX bookmarked_exchanges",
                "CREATE INDEX bookmarked_exchanges ON exchange_annotations(exchange_id) WHERE bookmarked = 0",
            )),
        )
        for name, statements in fixtures:
            with self.subTest(name=name):
                path = self.path.with_stem(name)
                with closing(Project(path)) as writer:
                    exchange_id = writer.append(EXCHANGE)
                    with writer._db:
                        for statement in statements:
                            writer._db.execute(statement)
                stamp = read_project(path, {"action": "open"})["_projectStamp"]
                before = path.read_bytes()
                result = self._invoke_annotation(path, stamp, {
                    "action": "annotate", "id": str(exchange_id), "note": "Test annotation", "bookmarked": True,
                })
                self.assertEqual(result, {"ok": False, "error": "annotation_save_failed"})
                self.assertEqual(path.read_bytes(), before)

    def test_annotation_cli_preserves_encryption_and_accepts_expanded_private_input(self) -> None:
        self.require_cipher()
        path = self.path.with_suffix(".wiresiftx")
        label = "  secret annotation fixture 🧪 "
        password = label + "\x01" * (1024 - len(label.encode("utf-8")))
        secret = {"_passphrase": password}
        with closing(Project(path, password=password)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(path, {"action": "open", **secret})["_projectStamp"]
        label = "  Synthetic annotated observation żółć 🧪\r\n"
        note = label + "\x01" * (NOTE_LIMIT - len(label))
        command = {"action": "annotate", "id": str(exchange_id), "note": note, "bookmarked": True}
        before = path.read_bytes()
        self.assertEqual(self._invoke_annotation(path, stamp, dict(command, _passphrase=password.strip())),
                         {"ok": False, "error": "unlock_failed"})
        self.assertEqual(path.read_bytes(), before)
        result = self._invoke_annotation(path, stamp, command | secret)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["annotation"], {"note": note, "bookmarked": True})
        self.assertNotIn(label.encode("utf-8"), path.read_bytes())
        self.assertFalse(path.read_bytes().startswith(b"SQLite format 3\0"))
        with closing(Project(path, create=False, read_only=True, password=password)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation(note, True))
        self.assertEqual(list(self.path.parent.iterdir()), [path])

    def test_existing_project_history_pagination_and_message_modes(self) -> None:
        exchange = replace(
            EXCHANGE, url="https://inventory.test/orders?", request_preview=b'{"sku":12,"sku":1e2}',
            response_preview=b"\x00<example>\xff", request_bytes=20, response_bytes=11,
        )
        exchange = replace(exchange, request_bytes=len(exchange.request_preview), response_bytes=len(exchange.response_preview))
        with closing(Project(self.path)) as project:
            first = project.append(exchange)
            for index in range(50):
                project.append(replace(exchange, url=f"https://inventory.test/part/{index}"))
        before = self.path.read_bytes()
        directory = set(self.path.parent.iterdir())

        opened = read_project(self.path, {"action": "open"})
        self.assertTrue(opened["ok"])
        self.assertEqual(opened["project"], self.path.name)
        self.assertEqual(len(opened["rows"]), 50)
        earlier = read_project(self.path, {"action": "history", "before": opened["nextBefore"]})
        self.assertEqual([row["id"] for row in earlier["rows"]], [str(first)])
        filtered = read_project(self.path, {"action": "history", "query": "ORDERS?"})
        (listed,) = filtered["rows"]
        self.assertEqual((listed["host"], listed["path"], listed["bodyBytes"]), ("inventory.test", "/orders?", 11))

        message = read_project(self.path, {"action": "message", "id": str(first)})
        self.assertTrue(message["ok"])
        self.assertIn('"sku": 1e2', message["request"]["pretty"])
        self.assertIn('{"sku":12,"sku":1e2}', message["request"]["raw"])
        self.assertIn("00 3c 65 78", message["response"]["hex"])
        self.assertIn("ff", message["response"]["hex"])
        self.assertIn("<example>", message["response"]["raw"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(set(self.path.parent.iterdir()), directory)

    def test_generic_errors_and_old_schema_remains_unchanged(self) -> None:
        with closing(Project(self.path)) as project:
            self.assertEqual(read_project(self.path, {"action": "message", "id": "01"})["error"], "invalid_request")
            self.assertEqual(read_project(self.path, {"action": "message", "id": "1"})["error"], "not_found")
            with project._db:
                project._db.execute("PRAGMA user_version = 8")
        before = self.path.read_bytes()
        self.assertEqual(read_project(self.path, {"action": "open"})["error"], "unsupported_project")
        self.assertEqual(self.path.read_bytes(), before)
        encrypted = self.path.with_suffix(".wiresiftx")
        self.assertEqual(read_project(encrypted, {"action": "open"})["error"], "unsupported_project")
        self.assertEqual(read_project(self.path, {"action": "open", "_passphrase": "synthetic"})["error"], "invalid_request")

    def test_active_project_and_replaced_selection_are_rejected(self) -> None:
        with closing(Project(self.path)) as writer:
            writer.append(EXCHANGE)
            inventory = {item.name: item.read_bytes() for item in self.path.parent.iterdir()}
            self.assertEqual(read_project(self.path, {"action": "open"})["error"], "project_busy")
            self.assertEqual({item.name: item.read_bytes() for item in self.path.parent.iterdir()}, inventory)
        selection = read_project(self.path, {"action": "open"})
        stamp = selection["_projectStamp"]
        shown = read_project(self.path, {"action": "message", "id": "1"}, expected_stamp=stamp)
        self.assertTrue(shown["ok"])
        replacement = self.path.with_name("replacement.wiresift")
        with closing(Project(replacement)) as project:
            project.append(replace(EXCHANGE, url="https://replacement.test/"))
        replacement.replace(self.path)
        result = read_project(self.path, {"action": "history"}, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        result = read_project(self.path, {"action": "resources"}, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_resources_returns_only_original_printable_keys_and_exchange_identity(self) -> None:
        response = replace(EXCHANGE, response_headers=(("X-Private", "secret-header"),),
                           response_preview=b"secret-body", response_bytes=11)
        urls = (
            "HTTPS://private-name:private-pass@Inventory.TEST:00443/a//../%2F/café/?private-query#private-fragment",
            "https://inventory.test/a//../%2F/café/?second-query",
            "https://inventory.test/a//../%2F/café",
            "http://[0:0:0:0:0:0:0:1]:8443/other",
            "relative/path",
            "https://inventory.test/odd\u202ename",
        )
        with closing(Project(self.path)) as project:
            project.append_http_batch([replace(response, url=url) for url in urls])
        snapshot = self.path.read_bytes()
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        page = read_project(self.path, {"action": "resources", "before": None}, expected_stamp=stamp)
        self.assertEqual(set(page), {"ok", "project", "rows", "nextBefore", "omittedCount"})
        self.assertTrue(page["ok"])
        self.assertEqual(page["project"], self.path.name)
        self.assertEqual(page["omittedCount"], 2)
        self.assertIsNone(page["nextBefore"])
        rows = page["rows"]
        self.assertEqual([
            (row["id"], row["origin"], row["host"], row["path"]) for row in rows
        ], [
            ("4", "http://[::1]:8443", "::1", "/other"),
            ("3", "https://inventory.test", "inventory.test", "/a//../%2F/café"),
            ("2", "https://inventory.test", "inventory.test", "/a//../%2F/café/"),
            ("1", "https://inventory.test", "inventory.test", "/a//../%2F/café/"),
        ])
        for row in rows:
            self.assertEqual(set(row), {
                "id", "method", "origin", "host", "path", "status", "bodyBytes", "durationMs", "startedAt", "bookmarked",
            })
            self.assertEqual((row["method"], row["status"], row["bodyBytes"], row["durationMs"],
                              row["startedAt"], row["bookmarked"]), (EXCHANGE.method, EXCHANGE.status, None, None, "", False))
        for secret in ("private-name", "private-pass", "private-query", "private-fragment", "secret-body", "secret-header"):
            self.assertNotIn(secret, repr(page))
        for fields in ({"before": "01"}, {"before": 1}, {"query": ""}, {"id": "1"}):
            self.assertEqual(read_project(self.path, {"action": "resources", **fields}, expected_stamp=stamp),
                             {"ok": False, "error": "invalid_request"})
        self.assertEqual(self.path.read_bytes(), snapshot)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_resources_cli_fits_escaped_payload_and_keeps_source_scan_cursor(self) -> None:
        exact = "/" + "😀" * 8000 + '"\\'
        with closing(Project(self.path)) as project:
            first = project.append(replace(EXCHANGE, url="https://inventory.test/older"))
            long = replace(EXCHANGE, url="https://inventory.test" + exact)
            project.append_http_batch([long] * HTTP_RESOURCE_PAGE_SIZE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path), stamp],
            input=b'{"action":"resources","before":null}', capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), _REPLY_BYTES)
        page = json.loads(result.stdout)
        self.assertTrue(page["ok"])
        self.assertEqual(page["omittedCount"] + len(page["rows"]), HTTP_RESOURCE_PAGE_SIZE)
        self.assertGreater(page["omittedCount"], 0)
        self.assertGreater(len(page["rows"]), 0)
        self.assertEqual({row["path"] for row in page["rows"]}, {exact})
        self.assertEqual(page["nextBefore"], str(first + 1))
        tail = read_project(self.path, {"action": "resources", "before": page["nextBefore"]}, expected_stamp=stamp)
        self.assertEqual([row["id"] for row in tail["rows"]], [str(first)])
        self.assertIsNone(tail["nextBefore"])
        self.assertEqual(tail["omittedCount"], 0)

    def test_cli_returns_a_single_read_result(self) -> None:
        with closing(Project(self.path)) as project:
            project.append(EXCHANGE)
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path)],
            input='{"action":"open"}', text=True, capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertEqual(len(json.loads(result.stdout)["rows"]), 1)

    def test_encrypted_runtime_or_unlock_failure_is_reported_without_any_secret(self) -> None:
        encrypted = self.path.with_suffix(".wiresiftx")
        encrypted.write_bytes(b"Synthetic encrypted-format selection")
        with patch.object(project_cipher, "_sqlcipher", None):
            self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": "synthetic-secret"}),
                             {"ok": False, "error": "encryption_unavailable"})
            for value in (None, "", "bad\0password", "\ud800", "ż" * 513, 25):
                with self.subTest(value_type=type(value)):
                    self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": value}),
                                     {"ok": False, "error": "unlock_failed"})
        self.assertEqual(encrypted.read_bytes(), b"Synthetic encrypted-format selection")
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])

    def test_preview_rejects_generated_message_fields_and_noncanonical_annotations(self) -> None:
        fixtures = (
            ("generated", (
                "ALTER TABLE exchanges RENAME COLUMN request_headers TO hidden_headers",
                "ALTER TABLE exchanges ADD COLUMN request_headers TEXT AS (hidden_headers)",
            )),
            ("annotations", (
                "DROP TABLE exchange_annotations",
                "CREATE TABLE exchange_annotations (exchange_id INTEGER, note TEXT, bookmarked INTEGER)",
                "INSERT INTO exchange_annotations VALUES (1, 'fixture', 1), (1, 'repeat', 0)",
            )),
        )
        for label, statements in fixtures:
            with self.subTest(label=label):
                path = self.path.with_stem(label)
                with closing(Project(path)) as writer:
                    writer.append(EXCHANGE)
                    with writer._db:
                        for statement in statements:
                            writer._db.execute(statement)
                before = path.read_bytes()
                self.assertEqual(read_project(path, {"action": "open"}), {"ok": False, "error": "unsupported_project"})
                self.assertEqual(path.read_bytes(), before)

    def require_cipher(self):
        try:
            return project_cipher.require_sqlcipher()
        except project_cipher.ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))

    def test_closed_encrypted_project_authenticates_all_reads_via_private_stdin(self) -> None:
        backend = self.require_cipher()
        encrypted = self.path.with_suffix(".WIRESIFTX")
        prefix = "  \tżółć\n exact synthetic key "
        phrase = prefix + "\x01" * (1023 - len(prefix.encode("utf-8"))) + " "
        fixture = replace(EXCHANGE, url="https://inventory.test/private-item?discarded-query", response_preview=b"secret-bytes",
                          response_bytes=12)
        with closing(Project(encrypted, password=phrase)) as writer:
            exchange_id = str(writer.append(fixture))
            journal = {item.name: item.read_bytes() for item in encrypted.parent.iterdir()}
            self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": phrase}),
                             {"ok": False, "error": "project_busy"})
            self.assertEqual({item.name: item.read_bytes() for item in encrypted.parent.iterdir()}, journal)
        before = encrypted.read_bytes()
        self.assertNotIn(fixture.response_preview, before)

        def bridge(command, stamp=None):
            args = [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(encrypted)]
            if stamp is not None:
                args.append(stamp)
            result = subprocess.run(args, input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=5)
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"exact synthetic key", result.stdout)
            return json.loads(result.stdout)

        private = {"_passphrase": phrase}
        opened = bridge({"action": "open", **private})
        self.assertTrue(opened["ok"])
        stamp = opened["_projectStamp"]
        history = bridge({"action": "history", "query": "INVENTORY", **private}, stamp)
        self.assertEqual([row["id"] for row in history["rows"]], [exchange_id])
        resources = bridge({"action": "resources", "before": None, **private}, stamp)
        self.assertEqual([(row["id"], row["path"]) for row in resources["rows"]], [(exchange_id, "/private-item")])
        self.assertNotIn("discarded-query", repr(resources))
        message = bridge({"action": "message", "id": exchange_id, **private}, stamp)
        self.assertIn("secret-bytes", message["response"]["raw"])
        for password in ({}, {"_passphrase": phrase.strip()}, {"_passphrase": phrase + "x"}):
            self.assertEqual(bridge({"action": "history", **password}, stamp), {"ok": False, "error": "unlock_failed"})
        with closing(Project(encrypted, create=False, read_only=True, password=phrase)) as snapshot:
            self.assertEqual(snapshot.get_exchange_preview(int(exchange_id)).url, fixture.url)
            with self.assertRaises(backend.OperationalError):
                snapshot.append(fixture)
        self.assertEqual(encrypted.read_bytes(), before)
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])

        replacement = encrypted.with_name("replacement.wiresiftx")
        Project(replacement, password=phrase).close()
        replacement.replace(encrypted)
        self.assertEqual(bridge({"action": "resources", **private}, stamp), {"ok": False, "error": "project_changed"})

    def test_encrypted_history_and_preview_gate_large_fields_before_display(self) -> None:
        self.require_cipher()
        encrypted = self.path.with_suffix(".wiresiftx")
        phrase = "Synthetic large fields test"
        oversized = 3 * 1024 * 1024
        hidden = "x" * oversized + "out-of-view-marker"
        with closing(Project(encrypted, password=phrase)) as writer:
            exchange_id = writer.append(EXCHANGE)
            with writer._db:
                writer._db.execute("""
                    UPDATE exchanges SET method=?, url=?, request_headers=?, response_preview=zeroblob(?),
                        response_bytes=?, duration_ns=? WHERE id=?
                    """, (hidden, hidden, hidden, oversized, oversized, hidden, exchange_id))
        before = encrypted.read_bytes()

        opened = read_project(encrypted, {"action": "open", "_passphrase": phrase})
        self.assertTrue(opened["ok"])
        stamp = opened["_projectStamp"]
        row, = opened["rows"]
        self.assertEqual((row["method"], row["host"], row["durationMs"]), ("", "", None))
        filtered = read_project(encrypted, {"action": "history", "query": "out-of-view-marker", "_passphrase": phrase},
                                expected_stamp=stamp)
        self.assertTrue(filtered["ok"])
        self.assertEqual(filtered["rows"], [])
        resources = read_project(encrypted, {"action": "resources", "_passphrase": phrase}, expected_stamp=stamp)
        self.assertTrue(resources["ok"])
        self.assertEqual((resources["rows"], resources["omittedCount"]), ([], 1))
        message = read_project(encrypted, {"action": "message", "id": str(exchange_id), "_passphrase": phrase}, expected_stamp=stamp)
        self.assertTrue(message["ok"])
        self.assertTrue(message["request"]["headersOmitted"])
        self.assertEqual((message["response"]["bodyBytes"], message["response"]["bodyPreviewBytes"]), (oversized, 0))
        self.assertEqual(encrypted.read_bytes(), before)
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])
