"""Verify the HTML MCP consent pipe with a synthetic project."""

from contextlib import closing
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import Mock, patch

from tests.test_project import EXCHANGE
from wiresift.desktop_mcp import DesktopApproval
from wiresift.mcp_history import ProjectHistoryReader
from wiresift.project import Project


_APPROVAL_HELPER = """
import json
from pathlib import Path
import sys
import time

project, control = map(Path, sys.argv[1:])
context = json.loads(sys.stdin.readline())
assert context["client"] == "Synthetic client"
assert "mcp_stop_sharing" in context["labels"]
denied = project.name == "denied.wiresift"
if not denied:
    metadata = project.stat()
    identity = [str(metadata.st_dev), str(metadata.st_ino)]
control.touch()
while control.exists():
    time.sleep(0.01)
if denied:
    raise SystemExit(0)
print(json.dumps({"path": str(project), "identity": identity}), flush=True)
reply = json.loads(sys.stdin.readline())
if reply == {"error": "project_error"}:
    raise SystemExit(0)
assert reply == {"approved": True}
control.touch()
print(json.dumps({"sharing": True}), flush=True)
while control.exists():
    time.sleep(0.01)
"""


@unittest.skipUnless(os.name == "posix", "the native approval protocol uses POSIX pipes")
class DesktopMcpApprovalTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory(prefix="wiresift-html-mcp-")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.control = self.root / "consent"
        self.deadline = monotonic() + 5

    def interrupted(self):
        return monotonic() >= self.deadline

    def start_approval(self, path):
        approval = DesktopApproval((sys.executable, "-c", _APPROVAL_HELPER, str(path), str(self.control)))
        self.addCleanup(approval.dismiss)
        return approval

    def approve_selection(self, approval, before_confirmation=None):
        # Release only the first test prompt. The second marker represents visible sharing.
        prompted = False

        def watch():
            nonlocal prompted
            if not prompted and self.control.is_file():
                if before_confirmation is not None:
                    before_confirmation()
                self.control.unlink()
                prompted = True
            return self.interrupted()

        return approval.approve("Synthetic\n client", watch)

    def test_denial_does_not_open_history(self):
        approval = self.start_approval(self.root / "denied.wiresift")
        self.assertIsNone(self.approve_selection(approval))
        self.assertFalse(approval.lost())

    def test_visible_sharing_and_revoke_leave_the_project_unchanged(self):
        path = self.root / "Synthetic żółć.wiresift"
        with closing(Project(path)) as project:
            project.append(EXCHANGE)
        original = path.read_bytes()
        files = set(self.root.iterdir())
        approval = self.start_approval(path)
        reader = self.approve_selection(approval)
        self.assertIsNotNone(reader)
        self.addCleanup(reader.close)
        self.assertEqual(len(reader.search()["rows"]), 1)
        self.assertFalse(approval.lost())
        self.control.unlink()
        while not approval.lost() and not self.interrupted():
            sleep(0.01)
        self.assertTrue(approval.lost())
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(set(self.root.iterdir()), files)

    def test_replaced_project_cannot_get_access_through_a_prior_selection(self):
        path = self.root / "selected.wiresift"
        replacement = self.root / "replacement.wiresift"
        with closing(Project(path)), closing(Project(replacement)) as project:
            project.append(EXCHANGE)
        approval = self.start_approval(path)
        with patch("wiresift.desktop_mcp.ProjectHistoryReader") as reader:
            self.assertIsNone(self.approve_selection(approval, lambda: replacement.replace(path)))
            reader.assert_not_called()
        self.assertFalse(approval.lost())

    def test_project_identity_is_checked_again_after_opening_history(self):
        path = self.root / "selected.wiresift"
        replacement = self.root / "replacement.wiresift"
        with closing(Project(path)), closing(Project(replacement)):
            pass
        approval = self.start_approval(path)

        def open_then_replace(selected, **options):
            reader = ProjectHistoryReader(selected, **options)
            replacement.replace(path)
            return reader

        with patch("wiresift.desktop_mcp.ProjectHistoryReader", side_effect=open_then_replace) as reader:
            self.assertIsNone(self.approve_selection(approval))
            reader.assert_called_once()
        self.assertFalse(approval.lost())

    def test_closing_broken_input_pipe_still_reaps_the_helper(self):
        process = Mock()
        process.stdin.close.side_effect = BrokenPipeError
        process.poll.return_value = None
        DesktopApproval._stop(process)
        process.stdout.close.assert_called_once()
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=1)
