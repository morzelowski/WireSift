"""Verify the Linux native bridge keeps live capture reads within its project scope."""

from concurrent.futures import Future
from contextlib import closing
import json
import os
from hashlib import sha256
from pathlib import Path
import stat
from tempfile import TemporaryDirectory, mkdtemp
import sys
import unittest
from unittest.mock import Mock, patch

from tests.test_project import EXCHANGE
from wiresift.capture import HttpListenerConfig
from wiresift.html_preferences import load_preferences
from wiresift.linux_browser import DesktopBrowser
from wiresift.linux_capture import CaptureClient
from wiresift.linux_html import DesktopWindow, _PAGE_URI, _Selection, _parse_request, _run_capture, _run_project, _valid_diagnostics_reply, _verify_capture
from wiresift.listener_settings import DEFAULT_LISTENER_SETTINGS, LISTENER_SETTINGS_BYTES
from wiresift.project import Project, closed_project_signature
from wiresift.resource_report import resource_report_receipt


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
_SYNTHETIC = Path(Path.cwd().anchor) / "synthetic"
_SELECTION = _Selection(_SYNTHETIC / "approved.wiresiftx", "approved-stamp", "synthetic phrase")
_HISTORY = {"action": "history", "query": "synthetic", "before": None}
_MESSAGE = {"action": "message", "id": "42"}
_HEAD = {"action": "messageHead", "id": "42", "side": "response"}
_CHUNK = {"action": "messageChunk", "id": "42", "side": "response", "offset": 0, "limit": 32768}
_RESOURCES = {"action": "resources", "before": "42", "scopeOnly": True}
_PASSIVE = {"action": "passiveReview", "scopeOnly": True}
_REPORT_PREVIEW = {"action": "reviewReportPreview", "scopeOnly": True, "rule": "hsts_missing", "exchangeId": "42"}
_COPY = {"action": "projectEncryptedCopy", "locale": "pl"}
_GROUP_START = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                "additionalListeners": [{"bindHost": "::1", "port": 8081}]}
_MESSAGE_REPLY = {
    "ok": True, "id": "42", "method": "GET", "url": "http://127.0.0.1/synthetic", "status": 200,
    "request": {"raw": "GET /synthetic"}, "response": {"raw": "HTTP 200"}, "annotation": None,
}
_HEAD_REPLY = {"ok": True, "id": "42", "side": "response", "firstLine": "HTTP/1.1 200 OK",
               "headers": [{"name": "Content-Length", "value": "2"}], "headComplete": True}
_CHUNK_REPLY = {"ok": True, "id": "42", "side": "response", "offset": 0, "nextOffset": 2,
                "availableBytes": 2, "totalBytes": 2, "complete": True, "bodyBase64": "YWI="}


class LinuxCaptureBridgeTest(unittest.TestCase):
    def _dispatch(self, fields, *, running=True, selected=True, preferences=None, browser_available=False):
        window = object.__new__(DesktopWindow)
        window._closed = False
        window._document_ready = True
        window._pending = None
        window._capture = Mock(spec=CaptureClient, alive=True, bound_addresses=("127.0.0.1:8080",),
                               inspect_tls=False) if running else None
        window._browser = Mock(spec=DesktopBrowser, available=browser_available)
        window._selected = _SELECTION if selected else None
        window._temporary_directory = None
        window._temporary_ready = False
        window._discarding_temporary = False
        window._last_dialog_locale = None
        window._ui_locale = None
        window._preference_directory = preferences
        window.web_view = Mock()
        window.web_view.get_uri.return_value = _PAGE_URI
        window._start_capture_worker = Mock()
        window._start_worker = Mock()
        window._choose_evidence_destination = Mock()
        window._choose_ca_destination = Mock()
        window._choose_temporary_project = Mock()
        window._choose_encrypted_copy = Mock()
        window._send_reply = Mock()
        message = Mock()
        message.to_json.return_value = json.dumps(fields)
        self.assertTrue(window._receive(None, message, Mock()))
        return window

    def test_replay_bridge_preserves_ordered_header_pairs(self):
        replay = {"action": "replay", "id": "42", "attempt": "1", "origin": "https://example.test",
                  "method": "GET", "path": "/items", "contentType": "", "bodyBase64": "",
                  "headers": [["X-Case", "one"], ["X-Case", "two"]]}
        self.assertEqual(_parse_request(json.dumps(replay)), replay)
        for headers in ({"X-Case": "one"}, [["X-Case"]], [["X-Case", 42]], [["X"] * 3],
                        [["X", "a"]] * 65):
            with self.subTest(headers=headers):
                self.assertIsNone(_parse_request(json.dumps({**replay, "headers": headers})))

    def test_full_message_reads_are_bounded_and_use_active_capture(self):
        head = {"action": "messageHead", "id": "42", "side": "response"}
        chunk = {"action": "messageChunk", "id": "42", "side": "request", "offset": 32768, "limit": 32768}
        for request in (head, chunk):
            self.assertEqual(_parse_request(json.dumps(request)), request)
            window = self._dispatch(request)
            window._start_capture_worker.assert_called_once_with(_SELECTION)
            window._start_worker.assert_not_called()
        for invalid in (
            {**head, "side": "body"}, {**chunk, "limit": 32769},
            {**chunk, "offset": -1}, {**chunk, "offset": True},
        ):
            self.assertIsNone(_parse_request(json.dumps(invalid)))

    def test_browser_launch_accepts_only_an_active_listener_index(self):
        launch = {"action": "browserOpen", "listenerIndex": 0}
        for invalid in (
            {"action": "browserOpen"}, {**launch, "listenerIndex": True}, {**launch, "listenerIndex": 0.0},
            {**launch, "listenerIndex": -1}, {**launch, "listenerIndex": 8}, {**launch, "url": "about:blank"},
        ):
            self.assertIsNone(_parse_request(json.dumps(invalid)))
        self.assertIsNone(_parse_request('{"action":"browserOpen","listenerIndex":0,"listenerIndex":1}'))
        self.assertEqual(self._dispatch(launch)._send_reply.call_args.args[-1],
                         {"ok": False, "error": "browser_unavailable"})
        stopped = self._dispatch(launch, running=False, browser_available=True)
        self.assertEqual(stopped._send_reply.call_args.args[-1], {"ok": False, "error": "browser_requires_capture"})
        active = self._dispatch(launch, browser_available=True)
        active._start_capture_worker.assert_called_once_with(_SELECTION)
        active._start_worker.assert_not_called()

        client = active._capture
        client.listeners = (HttpListenerConfig(bind_host="0.0.0.0", same_device_bind=True),)
        client.bound_addresses = ("0.0.0.0:43124",)
        client.exchange.return_value = {"ok": True, "capture": {
            "state": "running", "address": "0.0.0.0:43124", "saved": 0, "skipped": 0, "failed": 0,
            "writerFailed": False, "diagnosticDrops": 0,
        }}
        active._browser.open.return_value = None
        self.assertEqual(active._open_browser(client, _SELECTION, 0), ({"ok": True}, True))
        client.exchange.assert_called_once_with({"action": "captureStatus"})
        active._browser.open.assert_called_once_with("127.0.0.1:43124", ca=None)
        active._browser.open.reset_mock()
        self.assertEqual(active._open_browser(client, _SELECTION, 1),
                         ({"ok": False, "error": "browser_requires_capture"}, True))
        active._browser.open.assert_not_called()

    def test_browser_uses_the_same_listener_with_or_without_inspection(self):
        active = self._dispatch({"action": "browserOpen", "listenerIndex": 0}, browser_available=True)
        client = active._capture
        client.listeners = (HttpListenerConfig(bind_host="0.0.0.0", same_device_bind=True),)
        client.bound_addresses = ("0.0.0.0:43124",)
        client.exchange.return_value = {"ok": True, "capture": {
            "state": "running", "address": "0.0.0.0:43124", "saved": 0, "skipped": 0, "failed": 0,
            "writerFailed": False, "diagnosticDrops": 0,
        }}
        active._browser.open.return_value = None
        self.assertEqual(active._open_browser(client, _SELECTION, 0), ({"ok": True}, True))
        active._browser.open.assert_called_once_with("127.0.0.1:43124", ca=None)
        active._browser.open.reset_mock()
        client.inspect_tls = True
        with patch("wiresift.linux_html.ca_status", return_value=(Path("/synthetic/ca.pem"), "a" * 64)):
            self.assertEqual(active._open_browser(client, _SELECTION, 0), ({"ok": True}, True))
        active._browser.open.assert_called_once_with("127.0.0.1:43124", ca=(Path("/synthetic/ca.pem"), "a" * 64))
        active._browser.open.reset_mock()
        with patch("wiresift.linux_html.ca_status", return_value=None):
            self.assertEqual(active._open_browser(client, _SELECTION, 0),
                             ({"ok": False, "error": "browser_ca_invalid"}, True))
        active._browser.open.assert_not_called()

    def test_presentation_preferences_stay_independent_of_capture_and_projects(self):
        save = {"action": "setPreference", "key": "split-message-pair", "value": "57.5"}
        invalid = (
            {**save, "key": "../../arbitrary"},
            {**save, "key": "split-unknown"},
            {**save, "value": "\n"},
            {**save, "value": "ó"},
            {**save, "value": "x" * 257},
            {**save, "value": True},
            {**save, "extra": False},
            {"action": "setPreference", "key": "theme"},
        )
        for request in invalid:
            with self.subTest(request=request):
                self.assertIsNone(_parse_request(json.dumps(request)))
        self.assertIsNone(_parse_request('{"action":"setPreference","key":"theme","key":"locale","value":"dark"}'))

        with TemporaryDirectory() as folder:
            directory = Path(folder) / "html-preferences"
            commands = (save, {**save, "key": "history-hidden-columns", "value": ""},
                        {**save, "key": "split-work-area", "value": "x" * 256})
            for command in commands:
                window = self._dispatch(command, running=True, selected=False, preferences=directory)
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": True})
                self.assertIsNone(window._pending)
                window._start_worker.assert_not_called()
                window._start_capture_worker.assert_not_called()
            (directory / "theme").write_bytes(b"x" * 257)
            (directory / "locale").write_text("en\n", encoding="ascii")
            (directory / "unapproved").write_text("ignored", encoding="ascii")
            self.assertEqual(load_preferences(directory), {item["key"]: item["value"] for item in commands})
            blocked = Path(folder) / "file"
            blocked.touch()
            window = self._dispatch(save, running=False, selected=False, preferences=blocked)
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "preference_save_failed"})

    def test_running_reads_use_only_the_authorized_capture_helper(self):
        for fields in (_HISTORY, {**_HISTORY, "statusClass": 2, "bookmarkedOnly": True, "scopeOnly": True, "source": "recorded"},
                       {**_HISTORY, "source": "har"}, _MESSAGE, _RESOURCES):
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

    def test_listener_settings_use_a_closed_approved_project(self):
        load = {"action": "listenerSettingsLoad"}
        settings = '{"version":1,"listeners":[{"bindHost":"::1","port":8081}],"autoStart":true}'
        save = {"action": "listenerSettingsSave", "settings": settings}
        for invalid in (
            {**load, "settings": settings}, {"action": "listenerSettingsSave"},
            {**save, "_projectStamp": "renderer supplied"}, {**save, "settings": 1},
            {**save, "settings": settings.ljust(LISTENER_SETTINGS_BYTES + 1)},
        ):
            self.assertIsNone(_parse_request(json.dumps(invalid)))
        self.assertIsNotNone(_parse_request(json.dumps({**save, "settings": settings.ljust(LISTENER_SETTINGS_BYTES)})))
        self.assertIsNone(_parse_request('{"action":"listenerSettingsLoad","action":"listenerSettingsLoad"}'))
        for action in (load, save):
            window = self._dispatch(action, running=True)
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "project_busy"})
            window._start_worker.assert_not_called()
            window._start_capture_worker.assert_not_called()
            self.assertEqual(_run_project(_Selection(_SELECTION.path), action), {"ok": False, "error": "no_project"})
        with TemporaryDirectory() as folder:
            path = Path(folder) / "listener-settings.wiresift"
            with closing(Project(path)):
                pass
            stamp = ":".join(map(str, closed_project_signature(path)))
            selection = _Selection(path, stamp)
            self.assertEqual(_run_project(selection, load), {"ok": True, "settings": DEFAULT_LISTENER_SETTINGS})
            saved = _run_project(selection, save)
            self.assertEqual(saved, {"ok": True, "settings": settings,
                                     "_projectStamp": ":".join(map(str, closed_project_signature(path)))})
            window = self._dispatch(save, running=False)
            window._operation_ready(window._pending, selection, Mock(result=lambda: saved))
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": True, "settings": settings})
            self.assertEqual(_run_project(window._selected, load), {"ok": True, "settings": settings})

    def test_listener_settings_roundtrip_at_maximum_document_size(self):
        document = json.dumps({
            "version": 1,
            "listeners": [{"bindHost": "127.0.0.1", "port": 8080}],
            "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "dnsOverrides": [{"hostname": "fixture.invalid", "address": "127.0.0.1",
                                          "enabled": True}]},
        }, separators=(",", ":"))
        settings = document.ljust(LISTENER_SETTINGS_BYTES)
        self.assertEqual(len(settings.encode("utf-8")), LISTENER_SETTINGS_BYTES)
        save = {"action": "listenerSettingsSave", "settings": settings}
        self.assertIsNotNone(_parse_request(json.dumps(save)))
        with TemporaryDirectory() as folder:
            path = Path(folder) / "max-listener-settings.wiresift"
            with closing(Project(path)):
                pass
            stamp = ":".join(map(str, closed_project_signature(path)))
            saved = _run_project(_Selection(path, stamp), save)
            self.assertTrue(saved["ok"], saved)
            self.assertEqual(saved["settings"], settings)
            reopened = _run_project(_Selection(path, saved["_projectStamp"]), {"action": "listenerSettingsLoad"})
            self.assertEqual(reopened, {"ok": True, "settings": settings})

    def test_listener_settings_reject_mismatched_replies_before_advancing_selection(self):
        load = {"action": "listenerSettingsLoad"}
        save = {"action": "listenerSettingsSave", "settings": DEFAULT_LISTENER_SETTINGS}
        for request, reply, error, retain in (
            (load, {"ok": True, "settings": "malformed"}, "listener_settings_load_failed", True),
            (load, {"ok": True, "settings": DEFAULT_LISTENER_SETTINGS, "_projectStamp": None},
             "listener_settings_load_failed", True),
            (save, {"ok": True, "settings": DEFAULT_LISTENER_SETTINGS},
             "listener_settings_save_unconfirmed", False),
            (save, {"ok": True, "settings": DEFAULT_LISTENER_SETTINGS + " ", "_projectStamp": "after-write"},
             "listener_settings_save_unconfirmed", False),
            (save, {"ok": False, "error": "listener_settings_save_failed"}, "listener_settings_save_failed", True),
        ):
            with self.subTest(request=request, reply=reply):
                window = self._dispatch(request, running=False)
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": error})
                self.assertIs(window._selected, _SELECTION if retain else None)

    def test_ca_actions_require_a_closed_approved_project_and_private_export_path(self):
        destination = _SYNTHETIC / "public-ca.pem"
        digest = "a" * 64
        replies = {
            "caStatus": {"ok": True, "present": False},
            "caEnsure": {"ok": True, "present": True, "sha256": digest},
            "caExport": {"ok": True, "sha256": digest},
        }
        for action, reply in replies.items():
            with self.subTest(action=action):
                fields = {"action": action}
                self.assertIsNone(_parse_request(json.dumps({**fields, "_destination": str(destination)})))
                self.assertIsNone(_parse_request(f'{{"action":"{action}","action":"{action}"}}'))
                busy = self._dispatch(fields)
                self.assertEqual(busy._send_reply.call_args.args[-1], {"ok": False, "error": "project_busy"})
                busy._start_worker.assert_not_called()
                missing = self._dispatch(fields, running=False, selected=False)
                self.assertEqual(missing._send_reply.call_args.args[-1], {"ok": False, "error": "no_project"})
                window = self._dispatch(fields, running=False)
                if action == "caExport":
                    window._choose_ca_destination.assert_called_once_with()
                    window._start_worker.assert_not_called()
                else:
                    window._start_worker.assert_called_once_with(_SELECTION)
                    window._choose_ca_destination.assert_not_called()
                self.assertEqual(_run_project(_Selection(_SELECTION.path), fields, destination=destination),
                                 {"ok": False, "error": "no_project"})
                with patch("wiresift.linux_html.subprocess.run", return_value=Mock(stdout=json.dumps(reply).encode())) as runner:
                    self.assertEqual(_run_project(_SELECTION, fields, destination=destination), reply)
                arguments = runner.call_args.args[0]
                mode = {"caStatus": "read", "caEnsure": "ca-ensure", "caExport": "ca-export"}[action]
                self.assertEqual(arguments[-3:], (f"--desktop-project-{mode}", str(_SELECTION.path), _SELECTION.stamp))
                payload = json.loads(runner.call_args.kwargs["input"])
                expected = {"action": action, "_passphrase": _SELECTION.passphrase}
                if action == "caExport":
                    expected["_destination"] = str(destination)
                self.assertEqual(payload, expected)

    def test_ca_export_uses_native_pem_chooser_and_validates_replies(self):
        digest = "a" * 64
        request = {"action": "caExport"}
        window = self._dispatch(request, running=False)
        window.window = Mock()
        window.Gtk = Mock()
        window._ui_locale = "pl"
        window._complete = Mock()
        dialog = window.Gtk.FileChooserDialog.return_value
        DesktopWindow._choose_ca_destination(window)
        self.assertEqual(window.Gtk.FileChooserDialog.call_args.kwargs["title"], "Eksportuj certyfikat CA")
        dialog.set_current_name.assert_called_once_with("wiresift-ca.pem")
        window._chosen_ca_destination(dialog, window.Gtk.ResponseType.CANCEL, _SELECTION)
        window._complete.assert_called_once_with({"ok": True, "cancelled": True})
        window._start_worker.assert_not_called()
        dialog.get_filename.assert_not_called()

        window._complete.reset_mock()
        destination = _SYNTHETIC / "chosen.pem"
        dialog.get_filename.return_value = str(destination.with_suffix(""))
        window._chosen_ca_destination(dialog, window.Gtk.ResponseType.ACCEPT, _SELECTION)
        window._start_worker.assert_called_once_with(_SELECTION, destination=destination)
        window._complete.assert_not_called()

        valid = {"ok": True, "sha256": digest}
        for reply, expected in (
            (valid, valid),
            ({**valid, "_destination": str(destination)}, {"ok": False, "error": "ca_export_unconfirmed"}),
            ({**valid, "sha256": "A" * 64}, {"ok": False, "error": "ca_export_unconfirmed"}),
            ({"ok": True, "present": True, "sha256": digest}, {"ok": False, "error": "ca_export_unconfirmed"}),
        ):
            with self.subTest(reply=reply):
                window._complete.reset_mock()
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
                window._complete.assert_called_once_with(expected)

        for action, good, invalid in (
            ("caStatus", {"ok": True, "present": False}, {"ok": True, "present": False, "sha256": digest}),
            ("caEnsure", {"ok": True, "present": True, "sha256": digest}, {"ok": True, "present": False}),
        ):
            case = self._dispatch({"action": action}, running=False)
            case._complete = Mock()
            for reply, expected in ((good, good), (invalid, {"ok": False, "error": "ca_unavailable" if action == "caStatus" else "ca_invalid"})):
                case._complete.reset_mock()
                case._operation_ready(case._pending, _SELECTION, Mock(result=lambda: reply))
                case._complete.assert_called_once_with(expected)

    def test_history_source_rejects_noncanonical_values_and_resource_selector(self):
        for fields in (
            *({**_HISTORY, "source": source} for source in (None, "all", "HAR", False, 1, [])),
            {"action": "resources", "source": "har"},
        ):
            for running in (True, False):
                with self.subTest(fields=fields, running=running):
                    window = self._dispatch(fields, running=running)
                    self.assertIsNone(window._pending)
                    window._start_capture_worker.assert_not_called()
                    window._start_worker.assert_not_called()
                    self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

    def test_history_window_cursor_validation_stops_invalid_worker_dispatch(self):
        for fields in (
            {**_HISTORY, "after": ["1"]}, {**_HISTORY, "through": {"id": 1}},
            {**_HISTORY, "after": "01"}, {**_HISTORY, "through": "0"},
            {**_HISTORY, "before": "5", "after": "6"},
        ):
            with self.subTest(fields=fields):
                self.assertIsNone(_parse_request(json.dumps(fields)))
                window = self._dispatch(fields)
                window._start_capture_worker.assert_not_called()
                window._start_worker.assert_not_called()
        self.assertIsNotNone(_parse_request(json.dumps({**_HISTORY, "after": "6", "through": "9"})))

    def test_running_capture_still_locks_other_project_operations(self):
        for fields in (
            {"action": "open"},
            {"action": "create"},
            {"action": "createTemporary"},
            {"action": "annotate", "id": "42", "note": "fixture", "bookmarked": False},
            {"action": "historyFilters"},
            {"action": "historyFilterSave", "name": "Fixture", "query": "", "statusClass": None, "bookmarkedOnly": True},
            {"action": "historyFilterDelete", "id": "42"},
            _PASSIVE,
            {**_HISTORY, "_projectPath": "/synthetic/unselected.wiresift"},
        ):
            with self.subTest(fields=fields):
                window = self._dispatch(fields)
                self.assertIsNone(window._pending)
                window._start_worker.assert_not_called()
                window._start_capture_worker.assert_not_called()
                error = "invalid_request" if "_projectPath" in fields else "project_busy"
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": error})

    def test_capture_callback_completes_and_adopts_settled_stamp(self):
        window = self._dispatch({"action": "captureStop"})
        window._complete = Mock()
        capture = {"state": "stopped", "address": "127.0.0.1:8080", "saved": 1, "skipped": 0, "failed": 0,
                   "writerFailed": False, "diagnosticDrops": 0}
        reply = {"ok": True, "capture": capture, "_projectStamp": "settled-stamp"}
        self.assertFalse(window._capture_ready(window._pending, _SELECTION, window._capture, Mock(result=lambda: (reply, False))))
        self.assertIsNone(window._capture)
        self.assertEqual(window._selected, _Selection(_SELECTION.path, "settled-stamp", _SELECTION.passphrase))
        window._complete.assert_called_once_with({"ok": True, "capture": capture})

    def test_failed_listener_refreshes_selected_project_for_retry(self):
        reply = {"ok": False, "error": "capture_start_failed", "_projectStamp": "after-bind-failure"}
        self.assertEqual(_verify_capture(reply, "captureStart", (), ()), reply)
        self.assertEqual(_verify_capture({**reply, "path": "/other.wiresift"}, "captureStart", (), ()),
                         {"ok": False, "error": "capture_unconfirmed"})
        window = self._dispatch(_GROUP_START, running=False)
        window._capture = Mock(spec=CaptureClient)
        window._complete = Mock()
        self.assertFalse(window._capture_ready(window._pending, _SELECTION, window._capture,
                                               Mock(result=lambda: (reply, False))))
        self.assertEqual(window._selected.stamp, "after-bind-failure")
        window._complete.assert_called_once_with({"ok": False, "error": "capture_start_failed"})

    def test_listener_group_starts_only_from_a_bounded_numeric_request(self):
        accepted = self._dispatch(_GROUP_START, running=False)
        accepted._start_capture_worker.assert_called_once_with(_SELECTION)
        self.assertEqual(accepted._pending.fields, _GROUP_START)
        wildcard = {**_GROUP_START, "bindHost": "0.0.0.0", "additionalListeners": [{"bindHost": "2001:db8::1", "port": 8081}]}
        accepted = self._dispatch(wildcard, running=False)
        accepted._start_capture_worker.assert_called_once_with(_SELECTION)
        self.assertEqual(accepted._pending.fields, wildcard)
        for additional in (
            [], None, [{"bindHost": "::1", "port": 8081}] * 8,
            [{"bindHost": "::", "port": 8081}], [{"bindHost": "::1", "port": False}],
            [{"bindHost": "::1", "port": 8081, "_projectPath": "/fixture.wiresift"}],
            [{"bindHost": "::1", "port": 8081}, {"bindHost": "127.0.0.1", "port": 8081}],
        ):
            with self.subTest(additional=additional):
                rejected = self._dispatch({**_GROUP_START, "additionalListeners": additional}, running=False)
                rejected._start_capture_worker.assert_not_called()
                self.assertEqual(rejected._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

    def test_capture_reads_the_saved_inspection_switch_before_opening_a_browser(self):
        client = Mock(spec=CaptureClient, alive=True, listeners=(HttpListenerConfig(),), bound_addresses=())
        reply = {"ok": True, "capture": {"state": "running", "address": "127.0.0.1:49152",
                                         "saved": 0, "skipped": 0, "failed": 0, "writerFailed": False,
                                         "diagnosticDrops": 0}}
        client.exchange.return_value = reply
        saved = json.dumps({"version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 0}],
                            "autoStart": False, "network": {"dnsPreference": "system", "upstream": None,
                                                              "tlsInspection": True}})
        with patch("wiresift.linux_html.Project") as project:
            project.return_value.listener_settings.return_value = saved
            self.assertEqual(_run_capture(client, _SELECTION,
                                          {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0}),
                             (reply, True))
        self.assertTrue(client.inspect_tls)
        project.assert_called_once_with(_SELECTION.path, create=False, read_only=True, password=_SELECTION.passphrase)

    def test_listener_group_checks_endpoint_configuration_and_keeps_stable_auto_ports(self):
        configs = (HttpListenerConfig(), HttpListenerConfig(port=8081, bind_host="::1"))
        addresses = ["127.0.0.1:49152", "[::1]:8081"]
        capture = {"state": "running", "address": addresses[0], "addresses": addresses, "saved": 1,
                   "skipped": 0, "failed": 0, "writerFailed": False, "diagnosticDrops": 0}
        reply = {"ok": True, "capture": capture}
        client = Mock(spec=CaptureClient, alive=True, listeners=configs, bound_addresses=())
        client.exchange.return_value = reply
        with patch("wiresift.linux_html.Project") as project:
            project.return_value.listener_settings.return_value = DEFAULT_LISTENER_SETTINGS
            self.assertEqual(_run_capture(client, _SELECTION, _GROUP_START), (reply, True))
        self.assertFalse(client.inspect_tls)
        client.exchange.assert_called_once_with(
            {**_GROUP_START, "_projectPath": str(_SELECTION.path), "_projectStamp": _SELECTION.stamp,
             "_passphrase": _SELECTION.passphrase},
        )
        self.assertEqual(client.bound_addresses, tuple(addresses))
        self.assertEqual(_run_capture(client, _SELECTION, {"action": "captureStatus"}), (reply, True))

        for malformed in (
            {key: value for key, value in capture.items() if key != "addresses"},
            {key: value for key, value in capture.items() if key != "diagnosticDrops"},
            {**capture, "diagnosticDrops": -1},
            {**capture, "diagnosticDrops": True},
            {**capture, "diagnosticDrops": 2**53},
            {**capture, "addresses": addresses[::-1], "address": addresses[1]},
            {**capture, "addresses": [addresses[0], "[::1]:8082"]},
            {**capture, "addresses": [addresses[0], addresses[0]]},
            {**capture, "addresses": ["127.0.0.1:49153", addresses[1]], "address": "127.0.0.1:49153"},
        ):
            with self.subTest(malformed=malformed):
                invalid = Mock(spec=CaptureClient, alive=True, listeners=configs, bound_addresses=tuple(addresses))
                invalid.exchange.return_value = {"ok": True, "capture": malformed}

                def close():
                    invalid.alive = False
                    return True

                invalid.close.side_effect = close
                self.assertEqual(_run_capture(invalid, _SELECTION, {"action": "captureStatus"}),
                                 ({"ok": False, "error": "capture_unconfirmed"}, False))
                invalid.close.assert_called_once_with()

    def test_temporary_project_uses_a_private_store_and_can_resume_after_switching(self):
        def run_now(operation, *args, **kwargs):
            future = Future()
            future.set_result(operation(*args, **kwargs))
            return future

        fields = {"action": "createTemporary", "locale": "pl"}
        with TemporaryDirectory() as scratch, patch(
            "wiresift.linux_html.mkdtemp", side_effect=lambda **kwargs: mkdtemp(dir=scratch, **kwargs),
        ) as allocate:
            window = self._dispatch(fields, running=False, selected=False)
            request = window._pending
            window._choose_temporary_project.assert_called_once_with()
            window._executor = Mock()
            window._executor.submit.side_effect = run_now
            window.GLib = Mock()
            window.GLib.idle_add.side_effect = lambda operation, *args: operation(*args)
            window._start_worker = DesktopWindow._start_worker.__get__(window)
            DesktopWindow._choose_temporary_project(window)
            private_path = window._selected.path
            self.assertEqual(private_path.parent, window._temporary_directory)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(private_path.parent.stat().st_mode), 0o700)
            self.assertEqual(window._send_reply.call_args.args[-1], {
                "ok": True, "project": "Temporary project.wiresift", "rows": [], "nextBefore": None, "temporary": True,
            })
            with closing(Project(private_path, create=False)) as writer:
                exchange_id = writer.append(EXCHANGE)

            window._set_selection(_SELECTION)
            window._pending = request
            DesktopWindow._choose_temporary_project(window)
            self.assertEqual(window._selected.path, private_path)
            resumed = window._send_reply.call_args.args[-1]
            self.assertEqual([row["id"] for row in resumed["rows"]], [str(exchange_id)])
            self.assertTrue(resumed["temporary"])
            self.assertNotIn(str(private_path.parent), json.dumps(resumed))
            allocate.assert_called_once()

    def test_temporary_project_rejects_paths_and_preserves_selection_if_creation_fails(self):
        fields = {"action": "createTemporary"}
        for invalid in ({**fields, "path": "/synthetic/project.wiresift"}, {**fields, "locale": "unknown"}):
            window = self._dispatch(invalid, running=False)
            window._choose_temporary_project.assert_not_called()
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

        window = self._dispatch(fields, running=False)
        with patch("wiresift.linux_html.mkdtemp", side_effect=OSError):
            DesktopWindow._choose_temporary_project(window)
        self.assertIs(window._selected, _SELECTION)
        window._start_worker.assert_not_called()
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "project_create_failed"})

    def test_temporary_discard_requires_confirmation_and_preserves_other_files(self):
        with TemporaryDirectory() as scratch:
            directory = Path(scratch) / "temporary"
            directory.mkdir()
            window = self._dispatch({"action": "createTemporary", "locale": "pl"}, running=False)
            window._temporary_directory = directory
            window._discard_dialog = None
            window._replay = None
            window.window, window.Gtk, window.GLib = Mock(), Mock(), Mock()
            self.assertTrue(window._confirm_window_close(window.window, None))
            dialog = window.Gtk.MessageDialog.return_value
            self.assertEqual(window.Gtk.MessageDialog.call_args.kwargs["text"], "Usunąć projekt tymczasowy?")
            self.assertIn("zaszyfrowaną kopię", dialog.format_secondary_text.call_args.args[0])
            dialog.set_default_response.assert_called_once_with(window.Gtk.ResponseType.CANCEL)
            window._confirmed_window_close(dialog, window.Gtk.ResponseType.CANCEL)
            window.window.destroy.assert_not_called()
            self.assertFalse(window._discarding_temporary)

            retained = directory / "Explicitly saved.wiresiftx"
            retained.touch()
            owned = [directory / ("Temporary project.wiresift" + suffix) for suffix in ("", "-wal", "-shm", "-journal")]
            for file in owned:
                file.touch()
            capture = window._capture = Mock(spec=CaptureClient, alive=True)

            def close_capture():
                self.assertTrue(all(file.exists() for file in owned))
                capture.alive = False

            capture.close.side_effect = close_capture
            future = Future()
            window._executor = Mock()
            window._executor.submit.return_value = future
            self.assertTrue(window._confirm_window_close(window.window, None))
            window._confirmed_window_close(dialog, window.Gtk.ResponseType.ACCEPT)
            window.window.destroy.assert_not_called()
            self.assertTrue(window._discarding_temporary)
            capture.request_close.assert_called_once_with()
            window._executor.submit.assert_called_once_with(window._discard_temporary_project, directory, capture)
            operation, *arguments = window._executor.submit.call_args.args
            future.set_result(operation(*arguments))
            self.assertTrue(future.result())
            self.assertEqual(list(directory.iterdir()), [retained])
            ready, *arguments = window.GLib.idle_add.call_args.args
            ready(*arguments)
            window.window.destroy.assert_called_once_with()

    def test_temporary_discard_failure_notifies_before_quitting(self):
        with TemporaryDirectory() as scratch:
            directory = Path(scratch)
            owned = directory / "Temporary project.wiresift"
            owned.mkdir()
            capture = Mock(spec=CaptureClient, alive=True)
            self.assertFalse(DesktopWindow._discard_temporary_project(directory, capture))
            capture.close.assert_called_once_with()
            self.assertFalse(DesktopWindow._remove_temporary_directory(directory))
            self.assertTrue(owned.exists())

            window = self._dispatch({"action": "createTemporary", "locale": "pl"}, running=False)
            window._discard_dialog = Mock()
            window.window, window.Gtk = Mock(), Mock()
            future = Future()
            future.set_result(False)
            self.assertFalse(window._discard_ready(future, "pl"))
            window.window.destroy.assert_not_called()
            error_dialog = window.Gtk.MessageDialog.return_value
            self.assertEqual(window.Gtk.MessageDialog.call_args.kwargs["text"],
                             "Nie udało się całkowicie usunąć projektu tymczasowego.")
            error_dialog.show.assert_called_once_with()
            acknowledge = error_dialog.connect.call_args.args[1]
            acknowledge(error_dialog, window.Gtk.ResponseType.CLOSE)
            window.window.destroy.assert_called_once_with()

    def test_set_locale_is_strict_and_does_not_require_a_free_project_bridge(self):
        fields = {"action": "setLocale", "locale": "pt-BR"}
        window = self._dispatch(_HISTORY)
        pending = window._pending
        message = Mock()
        message.to_json.return_value = json.dumps(fields)
        self.assertTrue(window._receive(None, message, Mock()))
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": True})
        self.assertEqual(window._dialog_locale(), "pt-BR")
        self.assertIs(window._pending, pending)

        for invalid in ({"action": "setLocale"}, {**fields, "locale": "pt"}, {**fields, "path": "/synthetic/project"}):
            message.to_json.return_value = json.dumps(invalid)
            self.assertTrue(window._receive(None, message, Mock()))
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

        window._pending = None
        window._capture = None
        message.to_json.return_value = json.dumps({"action": "createTemporary", "locale": "en"})
        self.assertTrue(window._receive(None, message, Mock()))
        window._choose_temporary_project.assert_called_once_with()
        self.assertEqual(window._dialog_locale(), "en")
        window._temporary_directory = _SYNTHETIC / "session"
        window._discard_dialog = None
        window.window, window.Gtk = Mock(), Mock()
        self.assertTrue(window._confirm_window_close(window.window, None))
        self.assertEqual(window.Gtk.MessageDialog.call_args.kwargs["text"], "Descartar o projeto temporário?")

        window.web_view.get_uri.return_value = "https://synthetic.invalid/"
        message.to_json.return_value = json.dumps({**fields, "locale": "pl"})
        self.assertTrue(window._receive(None, message, Mock()))
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})
        self.assertEqual(window._ui_locale, "pt-BR")

    def test_passive_review_requires_an_approved_closed_project(self):
        window = self._dispatch(_PASSIVE, running=False)
        window._start_worker.assert_called_once_with(_SELECTION)
        window._start_capture_worker.assert_not_called()
        self.assertEqual(window._pending.fields, _PASSIVE)

        window = self._dispatch(_PASSIVE, running=False, selected=False)
        window._start_worker.assert_not_called()
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "no_project"})

        for fields in ({"action": "passiveReview"}, {**_PASSIVE, "scopeOnly": 1}, {**_PASSIVE, "path": "/tmp/synthetic"}):
            with self.subTest(fields=fields):
                window = self._dispatch(fields, running=False)
                window._start_worker.assert_not_called()
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

    def test_passive_review_transports_only_bounded_summary_fields(self):
        finding = {"exchangeId": "42", "rule": "hsts_missing", "occurrences": 1, "source": "recorded"}
        good = {"ok": True, "version": 1, "scanned": 1, "skipped": 0, "limited": False, "findings": [finding]}
        invalid = (
            {**good, "scanned": False}, {**good, "skipped": 200}, {**good, "limited": "no"},
            {**good, "findings": [finding, finding]}, {**good, "findings": [finding, {**finding, "exchangeId": "43"}]},
            {**good, "findings": [{**finding, "occurrences": 2}]},
            {**good, "findings": [{**finding, "rule": "unknown"}]},
            {**good, "findings": [{**finding, "cookieName": "synthetic"}]},
        )
        for reply in (good, *invalid):
            with self.subTest(reply=reply), patch(
                "wiresift.linux_html._exchange_project", return_value=json.dumps(reply).encode() + b"\n",
            ) as exchange:
                result = _run_project(_SELECTION, _PASSIVE)
                arguments, command, bound = exchange.call_args.args
                self.assertEqual(arguments[-3:], ("--desktop-project-read", str(_SELECTION.path), _SELECTION.stamp))
                self.assertEqual(json.loads(command), {**_PASSIVE, "_passphrase": _SELECTION.passphrase})
                self.assertEqual(bound, 512 * 1024)
                unopened = _Selection(_SELECTION.path)
                self.assertEqual(_run_project(unopened, _PASSIVE), {"ok": False, "error": "no_project"})
                exchange.assert_called_once()
                window = self._dispatch(_PASSIVE, running=False)
                window._complete = Mock()
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: result), None)
                expected = good if reply is good else {"ok": False, "error": "passive_review_failed"}
                window._complete.assert_called_once_with(expected)

    def test_message_search_transports_only_approved_project_summary(self):
        fields = {"action": "searchMessages", "query": "synthetic", "location": "notes", "caseSensitive": False,
                  "scopeOnly": True}
        window = self._dispatch(fields, running=False)
        window._start_worker.assert_called_once_with(_SELECTION)
        window._start_capture_worker.assert_not_called()
        for running, selected, error in ((False, False, "no_project"), (True, True, "project_busy")):
            denied = self._dispatch(fields, running=running, selected=selected)
            denied._start_worker.assert_not_called()
            denied._start_capture_worker.assert_not_called()
            denied._send_reply.assert_called_once()
            self.assertEqual(denied._send_reply.call_args.args[-1], {"ok": False, "error": error})
        for update in ({"_passphrase": "synthetic"}, {"before": None}, {"before": "01"}, {"scopeOnly": 1},
                       {"query": "🙂" * 65}, {"location": []}, {"path": str(_SELECTION.path)}):
            self.assertIsNone(_parse_request(json.dumps(fields | update)))
        self.assertIsNone(_parse_request(json.dumps(fields)[:-1] + ', "query":"duplicate"}'))

        row = {"id": "42", "method": "POST", "url": "https://synthetic.invalid/", "status": 200, "fields": ["notes"]}
        good = {"ok": True, "scanned": 1, "incomplete": 0, "nextBefore": None, "rows": [row]}
        invalid = (
            {**good, "_projectStamp": "synthetic"}, {**good, "nextBefore": "42"}, {**good, "incomplete": 2},
            {**good, "scanned": 201}, {**good, "rows": [{**row, "fields": ["requestBody"]}]},
            {**good, "rows": [{**row, "fields": ["notes", "notes"]}]}, {**good, "rows": [{**row, "id": "042"}]},
            {**good, "rows": [{**row, "preview": "synthetic"}]}, {**good, "rows": [{**row, "url": "x" * 1025}]},
        )
        for reply in (good, *invalid):
            with self.subTest(reply=reply), patch(
                "wiresift.linux_html._exchange_project", return_value=json.dumps(reply).encode() + b"\n",
            ) as exchange:
                self.assertEqual(_run_project(_Selection(_SELECTION.path), fields), {"ok": False, "error": "no_project"})
                result = _run_project(_SELECTION, fields)
                arguments, command, bound = exchange.call_args.args
                self.assertEqual(arguments[-3:], ("--desktop-project-read", str(_SELECTION.path), _SELECTION.stamp))
                self.assertEqual(json.loads(command), {**fields, "_passphrase": _SELECTION.passphrase})
                self.assertEqual(bound, 512 * 1024)
                window = self._dispatch(fields, running=False)
                window._complete = Mock()
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: result))
                window._complete.assert_called_once_with(good if reply is good else {"ok": False, "error": "message_search_failed"})
                self.assertIs(window._selected, _SELECTION)

    def test_resource_summary_uses_stamped_read_and_validates_witnesses(self):
        fields = {"action": "resourceSummary", "kind": "directory", "origin": "https://fixture.test",
                  "path": "/catalog/", "scopeOnly": True}
        window = self._dispatch(fields, running=False)
        window._start_worker.assert_called_once_with(_SELECTION)
        window._start_capture_worker.assert_not_called()
        for running, selected, error in ((False, False, "no_project"), (True, True, "project_busy")):
            denied = self._dispatch(fields, running=running, selected=selected)
            denied._start_worker.assert_not_called()
            denied._start_capture_worker.assert_not_called()
            self.assertEqual(denied._send_reply.call_args.args[-1], {"ok": False, "error": error})
        for update in ({"_passphrase": "synthetic"}, {"kind": "path", "path": "/a?b"}, {"scopeOnly": 1},
                       {"path": "/catalog"}, {"path": "/" + "λ" * 4096 + "/"}, {"origin": "https://fixture.test:443"}):
            self.assertIsNone(_parse_request(json.dumps(fields | update)))
        self.assertIsNone(_parse_request(json.dumps(fields)[:-1] + ', "path":"/duplicate/"}'))
        self.assertIsNotNone(_parse_request(json.dumps(fields | {"path": "/" + "λ" * 3999 + "/"})))

        witness = {"id": "42", "path": "/catalog/list"}
        parameter = {"name": "format", "source": "query", "count": 1, "witnesses": [witness]}
        good = {"ok": True, "scanned": 2, "matched": 1, "incomplete": 0, "limited": False,
                "urlsWithParameters": 1, "urlsWithoutParameters": 0, "urlsUnknown": 0,
                "urls": [{**witness, "state": "with"}], "parameters": [parameter], "parametersOmitted": 0, "urlsOmitted": 0}
        invalid = (
            {**good, "_projectStamp": "synthetic"}, {**good, "limited": True}, {**good, "incomplete": 2},
            {**good, "urls": [{**witness, "state": "unknown"}]}, {**good, "parameters": [parameter, parameter]},
            {**good, "urls": [{**witness, "path": "/catalog/list?private=synthetic", "state": "with"}]},
            {**good, "parameters": [{**parameter, "value": "synthetic"}]},
            {**good, "parameters": [{**parameter, "witnesses": [{**witness, "id": "042"}]}]},
            {**good, "parameters": [{**parameter, "witnesses": [{**witness, "path": "/catalog/list#synthetic"}]}]},
            {**good, "parameters": [{**parameter, "witnesses": [{**witness, "path": "/" + "λ" * 256}]}]},
            {"ok": False, "error": "project_changed", "path": "synthetic"},
        )
        for reply in (good, *invalid):
            with self.subTest(reply=reply), patch(
                "wiresift.linux_html._exchange_project", return_value=json.dumps(reply).encode() + b"\n",
            ) as exchange:
                self.assertEqual(_run_project(_Selection(_SELECTION.path), fields), {"ok": False, "error": "no_project"})
                result = _run_project(_SELECTION, fields)
                arguments, command, bound = exchange.call_args.args
                self.assertEqual(arguments[-3:], ("--desktop-project-read", str(_SELECTION.path), _SELECTION.stamp))
                self.assertEqual(json.loads(command), {**fields, "_passphrase": _SELECTION.passphrase})
                self.assertEqual(bound, 512 * 1024)
                window = self._dispatch(fields, running=False)
                window._complete = Mock()
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: result))
                window._complete.assert_called_once_with(good if reply is good else {"ok": False, "error": "resource_summary_failed"})
                self.assertIs(window._selected, _SELECTION)

    def test_multibranch_analysis_rejects_duplicate_nested_fields_and_unselected_origins(self):
        extra = {"kind": "origin", "origin": "https://other.test", "path": ""}
        fields = {"action": "resourceSummary", "kind": "directory", "origin": "https://fixture.test",
                  "path": "/catalog/", "scopeOnly": True, "additionalBranches": [extra]}
        self.assertEqual(_parse_request(json.dumps(fields)), fields)
        duplicate = json.dumps(fields).replace('"path": ""', '"path": "", "path": ""')
        self.assertIsNone(_parse_request(duplicate))

        witness = {"id": "42", "path": "/catalog/list", "origin": extra["origin"]}
        good = {"ok": True, "scanned": 2, "matched": 1, "incomplete": 0, "limited": False,
                "urlsWithParameters": 1, "urlsWithoutParameters": 0, "urlsUnknown": 0,
                "urls": [{**witness, "state": "with"}], "parameters": [
                    {"name": "format", "source": "query", "count": 1, "witnesses": [witness]},
                ], "parametersOmitted": 0, "urlsOmitted": 0}
        edge_path = "/" + "x" * (511 - len(extra["origin"]))
        edge = {**good, "urls": [{**witness, "path": edge_path, "state": "with"}]}
        invalid = (
            {**good, "urls": [{"id": "42", "path": "/catalog/list", "state": "with"}]},
            {**good, "urls": [{**witness, "origin": "https://unselected.test", "state": "with"}]},
            {**good, "urls": [{**witness, "path": edge_path + "x", "state": "with"}]},
            {**good, "urls": [{**witness, "path": "/catalog/list item", "state": "with"}]},
            {**good, "parameters": [{**good["parameters"][0], "witnesses": [{**witness, "path": edge_path + "x"}]}]},
            {**good, "parameters": [{**good["parameters"][0], "witnesses": [
                {**witness, "origin": "https://unselected.test"},
            ]}]},
        )
        for reply in (good, edge, *invalid):
            window = self._dispatch(fields, running=False)
            window._complete = Mock()
            window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
            window._complete.assert_called_once_with(reply if reply in (good, edge) else {"ok": False, "error": "resource_summary_failed"})

        digest = "a" * 64
        receipt = resource_report_receipt(_SELECTION.stamp, fields, "html", digest)
        save = {**fields, "action": "resourceReportSave", "format": "html", "digest": digest, "receipt": receipt}
        changed = {**save, "additionalBranches": [{**extra, "origin": "https://unselected.test"}]}
        window = self._dispatch(changed, running=False)
        window.Gtk = Mock()
        window._complete = Mock()
        DesktopWindow._choose_evidence_destination(window)
        window.Gtk.FileChooserDialog.assert_not_called()
        window._complete.assert_called_once_with({"ok": False, "error": "evidence_changed"})

    def test_review_report_routes_through_closed_project_and_native_save(self):
        digest = "a" * 64
        save = {**_REPORT_PREVIEW, "action": "reviewReportSave", "digest": digest, "locale": "pl"}
        destination = _SYNTHETIC / "approved-report.json"
        for fields, preview in ((_REPORT_PREVIEW, True), (save, False)):
            with self.subTest(fields=fields):
                window = self._dispatch(fields, running=False)
                if preview:
                    window._start_worker.assert_called_once_with(_SELECTION)
                    window._choose_evidence_destination.assert_not_called()
                else:
                    window._choose_evidence_destination.assert_called_once_with()
                    window._start_worker.assert_not_called()
                for running, selected, error in ((True, True, "project_busy"), (False, False, "no_project")):
                    window = self._dispatch(fields, running=running, selected=selected)
                    window._start_worker.assert_not_called()
                    window._start_capture_worker.assert_not_called()
                    window._choose_evidence_destination.assert_not_called()
                    self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": error})
                with patch("wiresift.linux_html._exchange_project", return_value=b'{"ok":true}\n') as exchange:
                    self.assertEqual(_run_project(_SELECTION, fields, destination=destination), {"ok": True})
                arguments, command, bound = exchange.call_args.args
                mode = "read" if preview else "evidence-save"
                self.assertEqual(arguments[-3:], (f"--desktop-project-{mode}", str(_SELECTION.path), _SELECTION.stamp))
                expected = {key: value for key, value in fields.items() if key != "locale"}
                expected["_passphrase"] = _SELECTION.passphrase
                if not preview:
                    expected["_destination"] = str(destination)
                self.assertEqual(json.loads(command), expected)
                self.assertEqual(bound, 512 * 1024)
        for fields in (
            {**_REPORT_PREVIEW, "rule": None}, {**_REPORT_PREVIEW, "rule": "unknown"}, {**_REPORT_PREVIEW, "rule": []},
            {**_REPORT_PREVIEW, "exchangeId": "042"}, {**_REPORT_PREVIEW, "scopeOnly": 1},
            {**save, "_destination": str(destination)}, {**save, "digest": "A" * 64},
            {key: value for key, value in _REPORT_PREVIEW.items() if key != "exchangeId"},
        ):
            window = self._dispatch(fields, running=False)
            self.assertIsNone(window._pending)
            window._start_worker.assert_not_called()
            window._choose_evidence_destination.assert_not_called()
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})
        self.assertEqual(_run_project(_SELECTION, save), {"ok": False, "error": "evidence_save_failed"})

    def test_resource_report_requires_a_closed_project_and_validates_preview_and_save(self):
        preview = {"action": "resourceReportPreview", "kind": "directory", "origin": "https://fixture.test",
                   "path": "/catalog/", "scopeOnly": True, "format": "html"}
        document = "<!doctype html>\n<title>WireSift resource analysis</title>\n"
        digest = sha256(document.encode()).hexdigest()
        receipt = resource_report_receipt(_SELECTION.stamp, preview, "html", digest)
        save = {**preview, "action": "resourceReportSave", "digest": digest, "receipt": receipt, "locale": "pl"}
        destination = _SYNTHETIC / "analysis.html"
        for request in (preview, save):
            window = self._dispatch(request, running=False)
            if request is preview:
                window._start_worker.assert_called_once_with(_SELECTION)
                window._choose_evidence_destination.assert_not_called()
            else:
                window._choose_evidence_destination.assert_called_once_with()
                window._start_worker.assert_not_called()
            for running, selected, error in ((True, True, "project_busy"), (False, False, "no_project")):
                blocked = self._dispatch(request, running=running, selected=selected)
                blocked._start_worker.assert_not_called()
                blocked._choose_evidence_destination.assert_not_called()
                self.assertEqual(blocked._send_reply.call_args.args[-1], {"ok": False, "error": error})
            saved = {"ok": True, "format": "html", "digest": digest}
            actual = {**saved, "document": document, "receipt": receipt} if request is preview else saved
            with patch("wiresift.linux_html._exchange_project", return_value=json.dumps(actual).encode()) as exchange:
                result = _run_project(_SELECTION, request, destination=destination)
            arguments, command, bound = exchange.call_args.args
            mode = "read" if request is preview else "evidence-save"
            self.assertEqual(arguments[-3:], (f"--desktop-project-{mode}", str(_SELECTION.path), _SELECTION.stamp))
            expected = {key: value for key, value in request.items() if key != "locale"}
            expected["_passphrase"] = _SELECTION.passphrase
            if request is save:
                expected["_destination"] = str(destination)
            self.assertEqual(json.loads(command), expected)
            self.assertEqual(bound, 512 * 1024)
            for reply in (result, {**actual, "format": "json"}, {**actual, "_destination": str(destination)},
                          {**actual, "digest": "a" * 64}, {**actual, "receipt": "0" * 64}, {**actual, "document": "\0\n"}):
                window._complete = Mock()
                window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
                error = "resource_report_failed" if request is preview else "evidence_save_unconfirmed"
                window._complete.assert_called_once_with(result if reply is result else {"ok": False, "error": error})
        for fields in ({**save, "_destination": str(destination)}, {**save, "format": "har"},
                       {**save, "digest": "A" * 64}, {**save, "receipt": ""}, {**preview, "locale": "pl"}):
            self.assertIsNone(_parse_request(json.dumps(fields)))
        self.assertIsNone(_parse_request(json.dumps(save)[:-1] + ', "path": "/duplicate/"}'))

        window = self._dispatch(save, running=False)
        window.window = Mock()
        window.Gtk = Mock()
        window._complete = Mock()
        dialog = window.Gtk.FileChooserDialog.return_value
        DesktopWindow._choose_evidence_destination(window)
        self.assertEqual(window.Gtk.FileChooserDialog.call_args.kwargs["title"], "Zapisz raport analizy zasobów")
        dialog.set_current_name.assert_called_once_with("wiresift-resource-analysis.html")
        window._chosen_evidence_destination(dialog, window.Gtk.ResponseType.CANCEL, _SELECTION, ".html")
        window._complete.assert_called_once_with({"ok": True, "cancelled": True})

        stale = self._dispatch({**save, "receipt": "0" * 64}, running=False)
        stale.Gtk = Mock()
        stale._complete = Mock()
        DesktopWindow._choose_evidence_destination(stale)
        stale.Gtk.FileChooserDialog.assert_not_called()
        stale._complete.assert_called_once_with({"ok": False, "error": "evidence_changed"})

    def test_review_report_preview_validates_digest_schema_filter_and_size(self):
        finding = {"exchangeId": "42", "rule": "hsts_missing", "occurrences": 1, "source": "recorded"}
        report = {"format": "wiresift-passive-review", "version": 1, "scopeOnly": True,
                  "coverage": {"scanned": 1, "skipped": 0, "limited": False}, "findings": [finding]}

        def frame(document, count=1):
            return {"ok": True, "document": document, "digest": sha256(document.encode()).hexdigest(), "count": count}

        document = json.dumps(report, indent=2) + "\n"
        good = frame(document)
        for reply in (
            good, {**good, "count": True}, {**good, "digest": "a" * 64}, {**good, "_projectStamp": "private"},
            frame(document.replace('"42"', '"43"')), frame(document.replace('"hsts_missing"', '"nosniff_missing"')),
            frame(document.replace('  "scopeOnly": true,', '  "scopeOnly": "hidden",\n  "scopeOnly": true,')),
            frame(document.replace('"source":', '"address": "fixture.invalid", "source":')),
            frame(" " * (256 * 1024) + document), frame(document.rstrip()),
        ):
            window = self._dispatch(_REPORT_PREVIEW, running=False)
            window._complete = Mock()
            window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
            expected = good if reply is good else {"ok": False, "error": "review_report_failed"}
            window._complete.assert_called_once_with(expected)

    def test_review_report_save_chooser_cancellation_and_confirmation(self):
        digest = "a" * 64
        save = {**_REPORT_PREVIEW, "action": "reviewReportSave", "digest": digest, "locale": "pl"}
        window = self._dispatch(save, running=False)
        window.window = Mock()
        window.Gtk = Mock()
        dialog = window.Gtk.FileChooserDialog.return_value
        window._complete = Mock()
        DesktopWindow._choose_evidence_destination(window)
        self.assertEqual(window.Gtk.FileChooserDialog.call_args.kwargs["title"], "Zapisz raport przeglądu pasywnego")
        dialog.set_current_name.assert_called_once_with("wiresift-passive-review.json")

        window._chosen_evidence_destination(dialog, window.Gtk.ResponseType.CANCEL, _SELECTION, ".json")
        window._complete.assert_called_once_with({"ok": True, "cancelled": True})
        window._start_worker.assert_not_called()
        dialog.get_filename.assert_not_called()

        window._complete.reset_mock()
        destination = _SYNTHETIC / "chosen.json"
        dialog.get_filename.return_value = str(destination.with_suffix(""))
        window._chosen_evidence_destination(dialog, window.Gtk.ResponseType.ACCEPT, _SELECTION, ".json")
        window._start_worker.assert_called_once_with(_SELECTION, destination=destination)
        window._complete.assert_not_called()

        good = {"ok": True, "digest": digest}
        for reply in (good, {**good, "digest": "b" * 64}, {**good, "document": "private"}):
            window._complete.reset_mock()
            window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
            expected = good if reply is good else {"ok": False, "error": "evidence_save_unconfirmed"}
            window._complete.assert_called_once_with(expected)

    def test_encrypted_copy_requires_native_approval_and_a_closed_project(self):
        window = self._dispatch(_COPY, running=False)
        window._choose_encrypted_copy.assert_called_once_with()
        window._start_worker.assert_not_called()
        for running, selected, error in ((True, True, "project_busy"), (False, False, "no_project")):
            window = self._dispatch(_COPY, running=running, selected=selected)
            window._choose_encrypted_copy.assert_not_called()
            window._send_reply.assert_called_once()
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": error})
        for field in ("path", "stamp", "_destination", "_copyPassphrase", "_passphrase"):
            with self.subTest(field=field):
                window = self._dispatch({**_COPY, field: "synthetic"}, running=False)
                self.assertIsNone(window._pending)
                window._choose_encrypted_copy.assert_not_called()
                self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})
        window = self._dispatch({**_COPY, "locale": "unknown"}, running=False)
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})
        window = self._dispatch({"action": "projectEncryptedCopy"}, running=False)
        window._choose_encrypted_copy.assert_called_once_with()
        window._selected = _Selection(_SYNTHETIC / "legacy.wiresift", None, None)
        window._complete = Mock()
        DesktopWindow._choose_encrypted_copy(window)
        window._complete.assert_called_once_with({"ok": False, "error": "no_project"})

    def test_encrypted_copy_passphrases_and_destination_stay_in_private_input(self):
        destination = _SYNTHETIC / "approved-copy.wiresiftx"
        copy_passphrase = "synthetic 🔐"
        plain = _Selection(_SYNTHETIC / "approved.wiresift", _SELECTION.stamp, None)
        for selection in (_SELECTION, plain):
            with self.subTest(selection=selection.path), patch(
                "wiresift.linux_html._exchange_project", return_value=b'{"ok":true}\n',
            ) as exchange:
                self.assertEqual(_run_project(selection, _COPY, destination=destination, copy_passphrase=copy_passphrase),
                                 {"ok": True})
                arguments, command, bound = exchange.call_args.args
                self.assertEqual(arguments[-3:], ("--desktop-project-encrypted-copy", str(selection.path), selection.stamp))
                expected = {"action": _COPY["action"], "_destination": str(destination), "_copyPassphrase": copy_passphrase}
                if selection.passphrase is not None:
                    expected["_passphrase"] = selection.passphrase
                self.assertEqual(json.loads(command), expected)
                self.assertEqual(bound, 512 * 1024)
                self.assertEqual(exchange.call_args.kwargs, {"timeout": 300, "terminate_grace": 2})

    def test_encrypted_copy_uses_native_picker_and_confirms_matching_passphrases(self):
        window = self._dispatch(_COPY, running=False)
        window.window = Mock()
        window.Gtk = Mock()
        window._complete = Mock()
        chooser = window.Gtk.FileChooserDialog.return_value
        DesktopWindow._choose_encrypted_copy(window)
        self.assertEqual(window.Gtk.FileChooserDialog.call_args.kwargs["title"], "Zapisz zaszyfrowaną kopię")
        chooser.set_current_name.assert_called_once_with("WireSift-copy.wiresiftx")
        window._chosen_encrypted_copy(chooser, window.Gtk.ResponseType.CANCEL, _SELECTION, "pl")
        window._complete.assert_called_once_with({"ok": True, "cancelled": True})
        window._start_worker.assert_not_called()
        chooser.get_filename.assert_not_called()

        window._complete.reset_mock()
        destination = _SYNTHETIC / "copy.wiresiftx"
        chooser.get_filename.return_value = str(destination.with_suffix(""))
        dialog, entry, repeat = Mock(), Mock(), Mock()
        with patch("wiresift.linux_html.copy_passphrase_dialog", return_value=(dialog, entry, repeat)):
            window._chosen_encrypted_copy(chooser, window.Gtk.ResponseType.ACCEPT, _SELECTION, "pl")
        dialog.connect.assert_called_once_with("response", window._confirmed_copy_passphrase, entry, repeat, _SELECTION, destination)
        window._complete.assert_not_called()
        for choice, confirmation, expected in (
            (window.Gtk.ResponseType.CANCEL, "synthetic passphrase", {"ok": True, "cancelled": True}),
            (window.Gtk.ResponseType.ACCEPT, "different passphrase", {"ok": False, "error": "project_copy_failed"}),
            (window.Gtk.ResponseType.ACCEPT, "synthetic passphrase", None),
        ):
            window._complete.reset_mock()
            entry.set_text.reset_mock()
            repeat.set_text.reset_mock()
            entry.get_text.return_value = "synthetic passphrase"
            repeat.get_text.return_value = confirmation
            window._confirmed_copy_passphrase(dialog, choice, entry, repeat, _SELECTION, destination)
            entry.set_text.assert_called_once_with("")
            repeat.set_text.assert_called_once_with("")
            if expected is not None:
                window._complete.assert_called_once_with(expected)
                window._start_worker.assert_not_called()
            else:
                window._complete.assert_not_called()
                window._start_worker.assert_called_once_with(_SELECTION, destination=destination,
                                                              copy_passphrase="synthetic passphrase")

    def test_encrypted_copy_never_returns_destination_or_secrets_and_keeps_source(self):
        good = {"ok": True}
        durability = {"ok": False, "error": "project_copy_durability"}
        invalid = ({**good, "_projectStamp": "private"}, {**good, "_copyPassphrase": "private"},
                   {**good, "_destination": "/synthetic/copy.wiresiftx"}, {**good, "cancelled": True})
        for reply, expected in (
            (good, good), (durability, durability),
            *((reply, {"ok": False, "error": "project_copy_unconfirmed"}) for reply in invalid),
        ):
            window = self._dispatch(_COPY, running=False)
            window._complete = Mock()
            window._operation_ready(window._pending, _SELECTION, Mock(result=lambda: reply))
            window._complete.assert_called_once_with(expected)
            self.assertIs(window._selected, _SELECTION)

    def test_diagnostics_use_only_the_selected_project(self):
        window = self._dispatch({"action": "diagnostics"}, running=False, selected=True)
        window._start_worker.assert_called_once_with(_SELECTION)
        window._start_capture_worker.assert_not_called()

        window = self._dispatch({"action": "diagnostics"}, running=True, selected=True)
        window._start_capture_worker.assert_called_once_with(_SELECTION)
        window._start_worker.assert_not_called()

        for running, expected in ((False, "no_project"), (True, "capture_unconfirmed")):
            window = self._dispatch({"action": "diagnostics"}, running=running, selected=False)
            window._start_worker.assert_not_called()
            window._start_capture_worker.assert_not_called()
            self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": expected})

        window = self._dispatch({"action": "diagnostics", "path": "/synthetic/forbidden"})
        window._start_worker.assert_not_called()
        self.assertEqual(window._send_reply.call_args.args[-1], {"ok": False, "error": "invalid_request"})

    def test_diagnostics_restrict_success_to_the_fixed_event_fields(self):
        event = {"timeUtc": "2026-01-02T03:04:05.001Z", "event": "queue_dropped", "module": "capture",
                 "severity": "warning", "session": "00000000-0000-0000-0000-000000000001", "count": "9223372036854775807"}
        good = {"ok": True, "events": [event]}
        bad = [
            {"ok": True, "events": [dict(event, **fields)]} for fields in (
                {"address": "synthetic.invalid"}, {"module": "relay"}, {"event": "unknown"}, {"severity": "info"},
                {"session": "/synthetic/path"}, {"timeUtc": "2026-02-31T12:00:00.001Z"}, {"count": "01"},
                {"count": "9223372036854775808"},
            )
        ]
        bad.extend(({"ok": True, "events": [event] * 1025}, {**good, "_projectStamp": "synthetic"}))
        for reply in (good, *bad):
            with self.subTest(reply_size=len(reply.get("events", []))):
                self.assertEqual(_valid_diagnostics_reply(reply), reply is good)
        with patch("wiresift.linux_html._exchange_project", return_value=json.dumps(good).encode() + b"\n") as exchange:
            self.assertEqual(_run_project(_SELECTION, {"action": "diagnostics"}), good)
            arguments, command, bound = exchange.call_args.args
            self.assertEqual(arguments[-3:], ("--desktop-project-read", str(_SELECTION.path), _SELECTION.stamp))
            self.assertEqual(json.loads(command), {"action": "diagnostics", "_passphrase": _SELECTION.passphrase})
            self.assertEqual(bound, 512 * 1024)

    def test_valid_read_replies_and_typed_failures_keep_the_process(self):
        for fields, reply in (
            (_HISTORY, {"ok": True, "project": "approved.wiresiftx", "rows": [], "nextBefore": None}),
            ({**_HISTORY, "source": "har"}, {"ok": True, "project": "approved.wiresiftx",
             "rows": [{"id": "42", "source": "har"}], "nextBefore": None}),
            (_RESOURCES, {"ok": True, "project": "approved.wiresiftx", "rows": [], "nextBefore": None, "omittedCount": 3}),
            (_MESSAGE, _MESSAGE_REPLY),
            (_HEAD, _HEAD_REPLY),
            (_CHUNK, _CHUNK_REPLY),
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
            ({**_HISTORY, "source": "har"}, {"ok": True, "project": "approved.wiresiftx",
             "rows": [{"id": "42", "source": "recorded"}], "nextBefore": None}, "capture_unconfirmed"),
            (_HISTORY, {"ok": True, "project": "approved.wiresiftx",
             "rows": [{"id": "42", "source": "manual"}], "nextBefore": None}, "capture_unconfirmed"),
            (_MESSAGE, {**_MESSAGE_REPLY, "id": "43"}, "capture_unconfirmed"),
            (_HEAD, {**_HEAD_REPLY, "side": "request"}, "capture_unconfirmed"),
            (_CHUNK, {**_CHUNK_REPLY, "bodyBase64": "!!"}, "capture_unconfirmed"),
            (_CHUNK, {**_CHUNK_REPLY, "nextOffset": 3}, "capture_unconfirmed"),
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
        self.assertTrue(client.exchange({**_HISTORY, "query": "x" * 8192})["ok"])
        with self.assertRaisesRegex(ValueError, "Invalid capture request frame"):
            client.exchange({**_HISTORY, "query": "x" * (32 * 1024)})
        with self.assertRaisesRegex(ValueError, "Invalid capture request frame"):
            client.exchange({"action": "captureStatus", "extra": "x" * 8192})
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
