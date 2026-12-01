"""Exercise the local HTML workspace bridge with disposable projects."""

from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_project import EXCHANGE
from wiresift.desktop_project import _REPLY_BYTES, read_project
from wiresift.project import Project
from wiresift.resource_map import HTTP_RESOURCE_PAGE_SIZE


class DesktopProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "Inventory współpraca.wiresift"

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
        self.assertEqual(read_project(encrypted, {"action": "open"})["error"], "encrypted_project")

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
