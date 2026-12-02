"""Verify the Linux native bridge keeps live capture reads within its project scope."""

import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

from wiresift.linux_capture import CaptureClient
from wiresift.linux_html import DesktopWindow, _PAGE_URI, _Selection, _run_capture


_SYNTHETIC_HELPER = """
import json
import sys
import time

for frame in sys.stdin:
    command = json.loads(frame)
    action = command["action"]
    if action == "message" and command.get("slow"):
        sys.stdout.write('{"ok":true,"body":"')
        sys.stdout.flush()
        time.sleep(0.4)
        print("x" * command["size"] + '"}', flush=True)
        continue
    if action == "message":
        reply = {"ok": True, "body": "x" * command["size"]}
    elif action == "captureStatus" and command.get("oversized"):
        reply = {"ok": True, "body": "x" * 10000}
    else:
        reply = {"ok": True}
    print(json.dumps(reply), flush=True)
"""
_SELECTION = _Selection(Path("/synthetic/approved.wiresiftx"), "approved-stamp", "synthetic phrase")
_HISTORY = {"action": "history", "query": "synthetic", "before": None}
_MESSAGE = {"action": "message", "id": "42"}
_MESSAGE_REPLY = {
    "ok": True, "id": "42", "method": "GET", "url": "http://127.0.0.1/synthetic", "status": 200,
    "request": {"raw": "GET /synthetic"}, "response": {"raw": "HTTP 200"}, "annotation": None,
}


class LinuxCaptureBridgeTest(unittest.TestCase):
    def _dispatch(self, fields, *, running=True, selected=True):
        window = object.__new__(DesktopWindow)
        window._closed = False
        window._document_ready = True
        window._pending = None
        window._capture = Mock(spec=CaptureClient, alive=True) if running else None
        window._selected = _SELECTION if selected else None
        window.web_view = Mock()
        window.web_view.get_uri.return_value = _PAGE_URI
        window._start_capture_worker = Mock()
        window._start_worker = Mock()
        window._send_reply = Mock()
        message = Mock()
        message.to_json.return_value = json.dumps(fields)
        self.assertTrue(window._receive(None, message, Mock()))
        return window

    def test_running_reads_use_only_the_authorized_capture_helper(self):
        for fields in (_HISTORY, _MESSAGE):
            with self.subTest(fields=fields):
                window = self._dispatch(fields)
                window._start_capture_worker.assert_called_once_with(_SELECTION)
                window._start_worker.assert_not_called()
                self.assertEqual(window._pending.fields, fields)

                window = self._dispatch(fields, running=False)
                window._start_capture_worker.assert_not_called()
                window._start_worker.assert_called_once_with(_SELECTION)

                window = self._dispatch(fields, selected=False)
                window._start_capture_worker.assert_not_called()
                window._start_worker.assert_not_called()
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "capture_unconfirmed"})

    def test_running_capture_still_locks_other_project_operations(self):
        for fields in (
            {"action": "open"},
            {"action": "create"},
            {"action": "resources", "before": None},
            {"action": "annotate", "id": "42", "note": "fixture", "bookmarked": False},
            {**_HISTORY, "_projectPath": "/synthetic/unselected.wiresift"},
        ):
            with self.subTest(fields=fields):
                window = self._dispatch(fields)
                self.assertIsNone(window._pending)
                window._start_worker.assert_not_called()
                window._start_capture_worker.assert_not_called()
                error = "invalid_request" if "_projectPath" in fields else "project_busy"
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": error})

    def test_valid_read_replies_and_typed_failures_keep_the_process(self):
        for fields, reply in (
            (_HISTORY, {"ok": True, "project": "approved.wiresiftx", "rows": [], "nextBefore": None}),
            (_MESSAGE, _MESSAGE_REPLY),
            *((_HISTORY, {"ok": False, "error": error}) for error in (
                "busy", "invalid_request", "not_found", "project_read_failed"
            )),
        ):
            with self.subTest(fields=fields, reply=reply):
                client = Mock(spec=CaptureClient, alive=True)
                client.exchange.return_value = reply
                self.assertEqual(_run_capture(client, _SELECTION, fields), (reply, True))
                client.exchange.assert_called_once_with(fields)
                client.close.assert_not_called()

    def test_changed_project_or_unconfirmed_result_closes_the_helper(self):
        for fields, reply, error in (
            (_HISTORY, {"ok": False, "error": "project_changed"}, "project_changed"),
            (_HISTORY, {"ok": True, "project": "approved.wiresiftx", "rows": [], "nextBefore": None,
                        "_passphrase": "fixture"}, "capture_unconfirmed"),
            (_HISTORY, {"ok": True, "project": "approved.wiresiftx", "rows": [], "nextBefore": "0001"},
             "capture_unconfirmed"),
            (_MESSAGE, {**_MESSAGE_REPLY, "id": "43"}, "capture_unconfirmed"),
        ):
            with self.subTest(fields=fields, reply=reply):
                client = Mock(spec=CaptureClient, alive=True)
                client.exchange.return_value = reply

                def close():
                    client.alive = False
                    return True

                client.close.side_effect = close
                self.assertEqual(_run_capture(client, _SELECTION, fields), ({"ok": False, "error": error}, False))
                client.close.assert_called_once_with()

    @unittest.skipUnless(os.name == "posix", "POSIX pipe selectors are required")
    def test_large_replies_allowed_only_for_live_read_actions(self):
        client = CaptureClient((sys.executable, "-u", "-c", _SYNTHETIC_HELPER))
        self.addCleanup(client.close)
        self.assertTrue(client.exchange({"action": "captureStart"})["ok"])
        self.assertEqual(client.exchange({**_MESSAGE, "size": 20_000}), {"ok": True, "body": "x" * 20_000})
        self.assertTrue(client.exchange({"action": "captureStatus"})["ok"])
        with self.assertRaisesRegex(ValueError, "Invalid capture request frame"):
            client.exchange({**_HISTORY, "query": "x" * 8192})
        with self.assertRaisesRegex(ValueError, "Invalid capture reply frame"):
            client.exchange({"action": "captureStatus", "oversized": True})

    @unittest.skipUnless(os.name == "posix", "POSIX pipe selectors are required")
    def test_live_read_replies_keep_the_desktop_size_limit(self):
        client = CaptureClient((sys.executable, "-u", "-c", _SYNTHETIC_HELPER))
        self.addCleanup(client.close)
        self.assertTrue(client.exchange({"action": "captureStart"})["ok"])
        with self.assertRaisesRegex(ValueError, "Invalid capture reply frame"):
            client.exchange({**_MESSAGE, "size": 512 * 1024})

    @unittest.skipUnless(os.name == "posix", "POSIX pipe selectors are required")
    def test_close_releases_a_child_with_an_abandoned_large_reply(self):
        client = CaptureClient((sys.executable, "-u", "-c", _SYNTHETIC_HELPER))
        self.addCleanup(client.close)
        self.assertTrue(client.exchange({"action": "captureStart"})["ok"])
        with self.assertRaises(TimeoutError):
            client.exchange({**_MESSAGE, "slow": True, "size": 400_000}, timeout=0.1)
        self.assertTrue(client.close())
        self.assertFalse(client.alive)
