"""Verify the bundled native consent pipe independently of a desktop toolkit."""

from contextlib import closing
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift.mcp_consent_pipe import DesktopApproval, _NativePeer, _PRIVATE_FRAME_LIMIT
from wiresift.project import Project
from wiresift.windows_mcp import _identify_project


_PEER = """
import json
from pathlib import Path
import sys
import time

project, prompt, stop = map(Path, sys.argv[1:])
context = json.loads(sys.stdin.readline())
assert context["client"] == "Synthetic client"
assert "mcp_stop_sharing" in context["labels"]
stat = project.stat()
identity = [str(stat.st_dev), str(stat.st_ino)]
prompt.touch()
while prompt.exists():
    time.sleep(.01)
print(json.dumps({"path": str(project), "identity": identity}), flush=True)
decision = json.loads(sys.stdin.readline())
if decision == {"error": "project_error"}:
    raise SystemExit(0)
assert decision == {"approved": True}
print(json.dumps({"sharing": True}), flush=True)
while not stop.exists():
    time.sleep(.01)
"""


def _identity(path: Path) -> list[str]:
    stat = path.stat()
    return [str(stat.st_dev), str(stat.st_ino)]


class NativeConsentPipeTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory(prefix="wiresift-native-mcp-pipe-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root / "Approved synthetic project.wiresift"
        self.prompt = self.root / "pending-consent"
        self.stop = self.root / "end-sharing"
        self.deadline = monotonic() + 5
        with closing(Project(self.project)) as writer:
            writer.append(EXCHANGE)

    def _approval(self) -> DesktopApproval:
        approval = DesktopApproval((sys.executable, "-c", _PEER, str(self.project), str(self.prompt), str(self.stop)), _identity)
        self.addCleanup(approval.dismiss)
        return approval

    def _confirm(self, approval: DesktopApproval, before=None):
        awaiting = True

        def watch():
            nonlocal awaiting
            if awaiting and self.prompt.is_file():
                if before is not None:
                    before()
                self.prompt.unlink()
                awaiting = False
            return monotonic() > self.deadline

        with patch("wiresift.mcp_consent_pipe.load_language", return_value="de"):
            return approval.approve("Synthetic\n client", watch)

    def test_closed_project_remains_unchanged_after_revocation(self) -> None:
        original = self.project.read_bytes()
        approval = self._approval()
        reader = self._confirm(approval)
        self.assertIsNotNone(reader)
        with closing(reader):
            self.assertEqual(len(reader.search()["rows"]), 1)
            self.assertFalse(approval.lost())
            self.stop.touch()
            self.assertTrue(approval._peer.closed.wait(timeout=5))
            self.assertTrue(approval.lost())
        self.assertEqual(self.project.read_bytes(), original)
        self.assertEqual(set(self.root.iterdir()), {self.project, self.stop})

    def test_replacement_is_rejected_before_opening_a_reader(self) -> None:
        replacement = self.root / "Replacement synthetic file.wiresift"
        with closing(Project(replacement)):
            pass
        approval = self._approval()
        with patch("wiresift.mcp_consent_pipe.ProjectHistoryReader") as reader:
            self.assertIsNone(self._confirm(approval, lambda: replacement.replace(self.project)))
            reader.assert_not_called()

    def test_cancellation_reaps_the_peer_and_releases_the_reader_thread(self) -> None:
        peer = _NativePeer((sys.executable, "-c", "import time; time.sleep(20)"))
        try:
            self.assertIsNone(peer.read(lambda: True))
        finally:
            peer.close()
        self.assertIsNotNone(peer.process.returncode)
        self.assertFalse(peer.thread.is_alive())

    def test_oversized_frame_closes_peer_without_queuing_input(self) -> None:
        peer = _NativePeer((sys.executable, "-c", f"print('x' * {_PRIVATE_FRAME_LIMIT}, flush=True)"))
        try:
            self.assertTrue(peer.closed.wait(timeout=5))
            self.assertIsNone(peer.read(lambda: False))
            self.assertTrue(peer.frames.empty())
        finally:
            peer.close()

    @unittest.skipUnless(os.name == "nt", "Win32 FileIdInfo is required")
    def test_windows_file_identity_matches_the_same_open_file_only(self) -> None:
        first = _identify_project(self.project)
        self.assertEqual(len(first[1]), 32)
        self.assertEqual(first, _identify_project(self.project))
        second = self.root / "Second synthetic project.wiresift"
        with closing(Project(second)):
            self.assertNotEqual(first, _identify_project(second))


if __name__ == "__main__":
    unittest.main()
