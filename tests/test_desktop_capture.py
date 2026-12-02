"""Verify native desktop capture owns and settles the approved local project."""

from contextlib import closing
from dataclasses import replace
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
from tests.test_project import EXCHANGE
from wiresift.capture import CaptureSession
from wiresift.project import PROJECT_ERRORS, Project, ProjectBusyError, ProjectChangedError, closed_project_signature
from wiresift.project_cipher import ProjectEncryptionUnavailable, require_sqlcipher

try:
    from wiresift._native_capture import Listener
except ImportError:
    Listener = None


def _stamp(path: Path) -> str:
    return ":".join(map(str, closed_project_signature(path)))


_HELPER = [sys.executable, "-m", "wiresift.desktop_capture"]
_REPLY_LIMIT = 512 * 1024


def _read_reply(child):
    reply = Queue(maxsize=1)
    Thread(target=lambda: reply.put(child.stdout.readline(_REPLY_LIMIT + 1)), daemon=True).start()
    frame = reply.get(timeout=8)
    assert frame.endswith(b"\n") and len(frame) <= _REPLY_LIMIT
    return json.loads(frame)


def _exchange(child, command):
    child.stdin.write(json.dumps(command).encode() + b"\n")
    child.stdin.flush()
    return _read_reply(child)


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

    def test_capture_read_restores_plain_writer_after_interrupt(self):
        self._check_writer_after_interrupt()

    def test_capture_read_restores_encrypted_writer_after_interrupt(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable:
            self.skipTest("Requires the approved SQLCipher runtime")
        self._check_writer_after_interrupt("Synthetic SQLite read phrase Ω")

    def _check_writer_after_interrupt(self, password: str | None = None):
        suffix = ".wiresiftx" if password is not None else ".wiresift"
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / f"approved{suffix}"
            with closing(Project(path, password=password)) as seed:
                seed.append(EXCHANGE)
            signature = closed_project_signature(path)
            with closing(Project(path, create=False, password=password, capture_signature=signature)) as writer:
                with self.assertRaises(PROJECT_ERRORS):
                    with writer.capture_snapshot(lambda: False):
                        writer.append(EXCHANGE)
                interrupted = iter((False, True))
                with self.assertRaises(ProjectBusyError):
                    with writer.capture_snapshot(lambda: next(interrupted)):
                        writer._db.execute("""
                            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
                            SELECT sum(i) FROM n
                        """).fetchone()
                writer.append_http_batch((EXCHANGE,))
                with writer.capture_snapshot(lambda: False):
                    self.assertEqual(len(writer.history()), 2)
                self.assertEqual(writer.settle_capture()[:2], signature[:2])
            with closing(Project(path, create=False, read_only=True, password=password)) as settled:
                self.assertEqual(len(settled.history()), 2)

    def test_capture_read_rejects_identity_change_during_query(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)) as seed:
                seed.append(EXCHANGE)
            signature = closed_project_signature(path)
            with closing(Project(path, create=False, capture_signature=signature)) as writer:
                current = (signature[0], signature[1] + 1, *signature[2:])
                with patch("wiresift.project._project_signature", side_effect=[signature, current]):
                    with self.assertRaises(ProjectChangedError):
                        with writer.capture_snapshot(lambda: False):
                            self.assertEqual(len(writer.history()), 1)
                writer.settle_capture()
            self.assertEqual(closed_project_signature(path), signature)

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
            preview = b"synthetic harmless text " * 170
            with closing(Project(path, password=password)) as seed:
                seed.append_http_batch([replace(
                    EXCHANGE, url=f"http://fixture.invalid/saved/{index}",
                    response_preview=preview, response_bytes=len(preview),
                ) for index in range(52)])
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
                    ready = _exchange(child, start)
                    self.assertTrue(ready["ok"], ready)
                    self.assertEqual(ready["capture"]["state"], "running")
                    host, port = ready["capture"]["address"].rsplit(":", 1)
                    self.assertEqual(host, "127.0.0.1")
                    self.assertEqual(request_through_proxy(int(port), origin), (201, RESPONSE_BODY))
                    deadline = monotonic() + 4
                    while True:
                        status = _exchange(child, {"action": "captureStatus"})
                        self.assertTrue(status["ok"], status)
                        if status["capture"]["saved"]:
                            break
                        self.assertLess(monotonic(), deadline, "The acknowledged exchange was not saved")
                        sleep(0.02)
                    self._check_running_history(child, preview)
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

    def _check_running_history(self, child, preview: bytes):
        self.assertEqual(_exchange(child, {"action": "history", "_projectPath": "/unsupported.wiresift"}),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(_exchange(child, {"action": "history", "query": "\0"}),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(_exchange(child, {"action": "message", "id": "9000"}),
                         {"ok": False, "error": "not_found"})

        latest = _exchange(child, {"action": "history", "before": None})
        self.assertTrue(latest["ok"], latest)
        self.assertEqual(latest["rows"][0]["id"], "53")
        self.assertEqual(latest["rows"][0]["path"], REQUEST_PATH)
        self.assertEqual(len(latest["rows"]), 50)
        self.assertEqual(latest["nextBefore"], "4")
        earlier = _exchange(child, {"action": "history", "query": "SAVED", "before": latest["nextBefore"]})
        self.assertEqual([row["id"] for row in earlier["rows"]], ["3", "2", "1"])
        self.assertIsNone(earlier["nextBefore"])

        message = _exchange(child, {"action": "message", "id": "53"})
        self.assertTrue(message["ok"], message)
        self.assertIn(RESPONSE_BODY.decode(), message["response"]["raw"])
        large = _exchange(child, {"action": "message", "id": "1"})
        self.assertTrue(large["ok"], large)
        self.assertEqual(large["response"]["bodyPreviewBytes"], len(preview))
        self.assertGreater(len(json.dumps(large)), 8192)
        self.assertEqual(_exchange(child, {"action": "captureStatus"})["capture"]["state"], "running")
