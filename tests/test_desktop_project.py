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
from wiresift.desktop_project import read_project
from wiresift.project import Project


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
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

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
