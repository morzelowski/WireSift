"""Verify native desktop capture owns and settles the approved local project."""

from contextlib import closing
import json
from pathlib import Path
from queue import Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from unittest import TestCase, skipUnless
from unittest.mock import patch

from tests.http_fixture import REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from wiresift.capture import CaptureSession
from wiresift.project import Project, closed_project_signature
from wiresift.project_cipher import ProjectEncryptionUnavailable, require_sqlcipher

try:
    from wiresift._native_capture import Listener
except ImportError:
    Listener = None


def _stamp(path: Path) -> str:
    return ":".join(map(str, closed_project_signature(path)))


_HELPER = [sys.executable, "-m", "wiresift.desktop_capture"]


def _read_reply(child):
    reply = Queue(maxsize=1)
    Thread(target=lambda: reply.put(child.stdout.readline(8192)), daemon=True).start()
    return json.loads(reply.get(timeout=8))


class DesktopCaptureTest(TestCase):
    def test_writer_failure_rejects_start_before_binding(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            signature = closed_project_signature(path)
            session = CaptureSession(path, None, project_signature=signature)
            with patch("wiresift.capture.Project", side_effect=RuntimeError("fixture startup failure")), \
                    patch("wiresift.proxy.Proxy.start") as bind:
                with self.assertRaises(OSError):
                    session.start()
            bind.assert_not_called()
            self.assertEqual(session.ports, ())
            self.assertIsNone(session.settled_signature)
            self.assertEqual(closed_project_signature(path), signature)

    def test_non_loopback_and_replaced_project_fail_before_start(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            replacement = path.with_name("replacement.wiresift")
            for candidate in (path, replacement):
                with closing(Project(candidate)):
                    pass
            stamp = _stamp(path)
            self._reject(path, stamp, "0.0.0.0", "invalid_request")
            replacement.replace(path)
            content = path.read_bytes()
            self._reject(path, stamp, "127.0.0.1", "project_changed")
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(set(path.parent.iterdir()), {path})

    def _reject(self, path: Path, stamp: str, host: str, error: str, **fields):
        frame = {"action": "captureStart", "bindHost": host, "port": 0,
                 "_projectPath": str(path), "_projectStamp": stamp, **fields}
        result = subprocess.run(
            _HELPER, input=json.dumps(frame).encode() + b"\n", capture_output=True, timeout=12, check=True,
        )
        self.assertEqual(json.loads(result.stdout), {"ok": False, "error": error})
        self.assertEqual(result.stderr, b"")

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_capture_stops_and_returns_closed_plain_snapshot(self):
        self._round_trip()

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_capture_stops_and_returns_closed_encrypted_snapshot(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable:
            self.skipTest("Requires the approved SQLCipher runtime")
        self._round_trip(password="  Synthetic project phrase Ω  ")

    def _round_trip(self, password: str | None = None):
        suffix = ".wiresiftx" if password is not None else ".wiresift"
        with TemporaryDirectory() as folder, serve_origin() as origin:
            path = Path(folder).resolve() / f"approved{suffix}"
            with closing(Project(path, password=password)):
                pass
            stamp = _stamp(path)
            if password is not None:
                self._reject(path, stamp, "127.0.0.1", "unlock_failed", _passphrase=password.strip())
            with subprocess.Popen(
                _HELPER, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as child:
                try:
                    assert child.stdin is not None and child.stdout is not None
                    start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                             "_projectPath": str(path), "_projectStamp": stamp}
                    if password is not None:
                        start["_passphrase"] = password
                    child.stdin.write(json.dumps(start).encode() + b"\n")
                    child.stdin.flush()
                    ready = _read_reply(child)
                    self.assertTrue(ready["ok"], ready)
                    self.assertEqual(ready["capture"]["state"], "running")
                    host, port = ready["capture"]["address"].rsplit(":", 1)
                    self.assertEqual(host, "127.0.0.1")
                    self.assertEqual(request_through_proxy(int(port), origin), (201, RESPONSE_BODY))
                    deadline = monotonic() + 4
                    while True:
                        child.stdin.write(b'{"action":"captureStatus"}\n')
                        child.stdin.flush()
                        status = _read_reply(child)
                        self.assertTrue(status["ok"], status)
                        if status["capture"]["saved"]:
                            break
                        self.assertLess(monotonic(), deadline, "The acknowledged exchange was not saved")
                        sleep(0.02)
                    output, error = child.communicate(b'{"action":"captureStop"}\n', timeout=10)
                    self.assertEqual(child.returncode, 0)
                    self.assertEqual(error, b"")
                    stopped = json.loads(output)
                finally:
                    if child.poll() is None:
                        child.kill()
            self.assertTrue(stopped["ok"], stopped)
            self.assertEqual(stopped["capture"], {
                "state": "stopped", "address": ready["capture"]["address"], "saved": 1,
                "skipped": 0, "failed": 0, "writerFailed": False,
            })
            self.assertNotEqual(stamp, stopped["_projectStamp"])
            self.assertEqual(_stamp(path), stopped["_projectStamp"])
            self.assertEqual(set(path.parent.iterdir()), {path})
            with closing(Project(path, create=False, read_only=True, password=password)) as restored:
                row = restored.history()[0]
                self.assertEqual(row.url, f"{origin}{REQUEST_PATH}")
                self.assertEqual(restored.get(row.id).response_preview, RESPONSE_BODY)
