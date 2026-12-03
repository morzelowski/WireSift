"""Verify native desktop capture owns and settles the approved local project."""

from base64 import b64decode, b64encode
from contextlib import closing
from dataclasses import replace
import errno
from http.client import HTTPConnection
import json
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event as ThreadEvent, Thread
from time import monotonic, sleep
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch
from uuid import UUID

from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from tests.test_project import EXCHANGE
from wiresift import desktop_capture
from wiresift.desktop_project import read_project, save_workbench_project
from wiresift.capture import HTTP_LISTENER_LIMIT, CaptureSession, CaptureStatus, HttpListenerConfig
from wiresift.diagnostics import DiagnosticDetail, DiagnosticRecord, Event
from wiresift.listener_settings import NetworkSettings, UpstreamRule
from wiresift.native_proxy import NativeProxyUnavailable
from wiresift.project import (
    PROJECT_ERRORS, DiagnosticSaveUnconfirmed, Project, ProjectBusyError, ProjectChangedError,
    ProjectFormatError, closed_project_signature,
    save_closed_diagnostic, save_closed_listener_settings, save_closed_scope,
)
from wiresift.project_cipher import ProjectEncryptionUnavailable, require_sqlcipher

try:
    from wiresift._native_capture import Listener
except ImportError:
    Listener = None


def _stamp(path: Path) -> str:
    return ":".join(map(str, closed_project_signature(path)))


_HELPER = """
from pathlib import Path
import sys
from wiresift import l10n
from wiresift.desktop_capture import main

preferences = Path(sys.argv.pop(1))
l10n.configuration_path = lambda: preferences
main()
"""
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
    def setUp(self):
        temporary = TemporaryDirectory(prefix="wiresift-test-diagnostics-")
        self.addCleanup(temporary.cleanup)
        self.diagnostic_path = Path(temporary.name) / "diagnostics.sqlite3"
        self.helper = [sys.executable, "-c", _HELPER, str(self.diagnostic_path.with_name("preferences.json"))]

    def test_failure_details_are_project_events_without_generic_duplicates(self):
        capture = Mock()
        capture.drain_failure_details.return_value = ([{
            "code": "proxy_network_failed", "stage": "response_body_write",
            "host": "fixture.test", "reason": "client_disconnected",
        }], 2)
        diagnostics = desktop_capture._CaptureDiagnostics(capture)
        diagnostics.observe(CaptureStatus(failed=3, queue_drops=1))
        records = [call.args[0] for call in capture.record_diagnostic.call_args_list]
        self.assertEqual([record.event for record in records], [
            Event.PROXY_NETWORK_FAILED, Event.DIAGNOSTIC_DETAILS_DROPPED, Event.QUEUE_DROPPED,
        ])
        self.assertEqual(records[0].detail.stage, "response_body_write")
        self.assertEqual(records[0].detail.host, "fixture.test")
        self.assertEqual(records[1].count, 2)
        self.assertEqual(records[2].count, 1)

    def test_final_diagnostic_flush_is_bounded_and_reports_omitted_details(self):
        capture = Mock()
        capture.drain_failure_details.return_value = ([{
            "code": "proxy_network_failed", "stage": "client_response_body_write",
            "host": f"host-{number}.test", "reason": "broken_pipe",
        } for number in range(120)], 3)
        diagnostics = desktop_capture._CaptureDiagnostics(capture)
        records = diagnostics.collect(CaptureStatus(queue_drops=2), stopped=True)
        self.assertEqual(len(records), desktop_capture._FINAL_DIAGNOSTIC_LIMIT)
        self.assertEqual(records[0].detail.host, "host-59.test")
        self.assertEqual(records[-4].detail.host, "host-119.test")
        self.assertEqual(records[-3].event, Event.DIAGNOSTIC_DETAILS_DROPPED)
        self.assertEqual(records[-3].count, 62)
        self.assertEqual(records[-2].event, Event.QUEUE_DROPPED)
        self.assertEqual(records[-1].event, Event.CAPTURE_STOPPED)

    def test_capture_status_exposes_writer_diagnostic_losses(self):
        status = CaptureStatus(saved=2, diagnostic_drops=4)
        self.assertEqual(desktop_capture._status(status, ("127.0.0.1:8080",))["diagnosticDrops"], 4)

    def test_live_diagnostics_read_uses_capture_writer_project(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "approved.wiresift"
            with closing(Project(path)) as project:
                session = Mock()
                session.read_project_snapshot.side_effect = lambda operation: operation(project)
                reply = desktop_capture._read_capture_project(session, path, {"action": "diagnostics"})
                self.assertEqual(reply, {"ok": True, "events": []})
                session.read_project_snapshot.assert_called_once()
                self.assertEqual(desktop_capture._read_capture_project(session, path, {
                    "action": "diagnostics", "path": "/other.wiresift",
                }), {"ok": False, "error": "invalid_request"})

    def test_bind_failure_before_writer_start_is_saved_in_project(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "approved.wiresift"
            with closing(Project(path)):
                pass
            diagnostics = desktop_capture._CaptureDiagnostics(Mock())
            stamp = diagnostics.record_bind_failure(path, None, OSError(errno.EADDRINUSE, "synthetic bind failure"),
                                                    closed_project_signature(path))
            with closing(Project(path, create=False, read_only=True)) as project:
                [record] = project.recent_diagnostics()
            self.assertEqual(record.event, Event.PROXY_BIND_FAILED)
            self.assertEqual(record.detail.reason, "address_in_use")
            self.assertEqual(stamp, _stamp(path))
            self.assertFalse(self.diagnostic_path.exists())

    def test_closed_diagnostic_rejects_replaced_project_without_writing(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "approved.wiresift"
            replacement = path.with_name("replacement.wiresift")
            for candidate in (path, replacement):
                with closing(Project(candidate)):
                    pass
            original = closed_project_signature(path)
            replacement.replace(path)
            record = DiagnosticRecord("2026-12-03T08:15:00.000Z", Event.PROXY_BIND_FAILED,
                                      detail=DiagnosticDetail(reason="bind_failed"))
            with self.assertRaises(ProjectChangedError):
                save_closed_diagnostic(path, record, approved_signature=original)
            with self.assertRaises(ProjectChangedError):
                desktop_capture._CaptureDiagnostics(Mock()).record_bind_failure(
                    path, None, OSError(errno.EADDRINUSE, "synthetic bind failure"), original,
                )
            with closing(Project(path, create=False, read_only=True)) as project:
                self.assertEqual(project.recent_diagnostics(), [])

    def test_unconfirmed_bind_diagnostic_invalidates_selected_project(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                     "_projectPath": str(path), "_projectStamp": _stamp(path)}
            session = Mock()
            session.start.side_effect = OSError(errno.EADDRINUSE, "synthetic bind failure")
            session.status = CaptureStatus()
            session.stopped = True
            with (patch.object(sys, "argv", ["desktop_capture"]),
                  patch.object(desktop_capture, "_read_frame", return_value=start),
                  patch.object(desktop_capture, "ensure_ca"),
                  patch.object(desktop_capture, "ca_directory", return_value=Path(folder)),
                  patch.object(desktop_capture, "CaptureSession", return_value=session),
                  patch.object(desktop_capture, "save_closed_diagnostic",
                               side_effect=DiagnosticSaveUnconfirmed("synthetic unconfirmed write")),
                  patch.object(desktop_capture, "_error") as error,
                  patch.object(desktop_capture, "_reply") as reply):
                desktop_capture.main()
            error.assert_called_once_with("capture_unconfirmed")
            reply.assert_not_called()

    def test_capture_diagnostic_rechecks_project_identity_before_commit(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "approved.wiresift"
            with closing(Project(path)):
                pass
            original = closed_project_signature(path)
            record = DiagnosticRecord("2026-12-03T08:15:00.000Z", Event.PROXY_NETWORK_FAILED,
                                      detail=DiagnosticDetail(reason="client_disconnected"))
            with closing(Project(path, create=False, capture_signature=original)) as writer:
                changed = (original[0], original[1] + 1, *original[2:])
                with patch("wiresift.project._project_signature", side_effect=[original, changed]):
                    with self.assertRaises(ProjectChangedError):
                        writer.append_diagnostic(record)
                self.assertEqual(writer.recent_diagnostics(), [])
                writer.settle_capture()

    def test_diagnostic_trigger_rejects_capture_before_listener_bind(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "approved.wiresift"
            with closing(Project(path)) as project:
                project._db.execute("""
                    CREATE TRIGGER injected_diagnostic AFTER INSERT ON diagnostic_events
                    BEGIN SELECT 1; END
                """)
            signature = closed_project_signature(path)
            session = CaptureSession(path, None, project_signature=signature)
            with patch("wiresift.proxy.Proxy.start") as bind:
                with self.assertRaises(ProjectFormatError):
                    session.start()
            bind.assert_not_called()
            self.assertEqual(session.ports, ())
            self.assertEqual(closed_project_signature(path), signature)

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_final_listener_failure_is_saved_before_plain_project_closes(self):
        self._check_final_stop_detail()

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_final_listener_failure_is_saved_before_encrypted_project_closes(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        self._check_final_stop_detail("synthetic final capture phrase")

    def _check_final_stop_detail(self, password: str | None = None):
        with TemporaryDirectory() as folder:
            suffix = ".wiresiftx" if password else ".wiresift"
            path = Path(folder).resolve() / f"approved{suffix}"
            with closing(Project(path, password=password)):
                pass
            session = CaptureSession(
                path, None, http_engine="rust", password=password,
                project_signature=closed_project_signature(path), desktop_proxy=True, same_device_bind=True,
            )
            session.start()
            diagnostics = desktop_capture._CaptureDiagnostics(session)
            diagnostics.record(Event.PROXY_STARTED)
            proxy = session._listeners[0]
            original_stop = proxy.stop

            def stop_with_final_failure():
                original_stop()
                proxy._final_failure_details.append({
                    "code": "proxy_network_failed", "stage": "client_response_body_write",
                    "host": "fixture.test", "reason": "broken_pipe",
                })

            with patch.object(proxy, "stop", side_effect=stop_with_final_failure):
                self.assertTrue(desktop_capture._stop(session, diagnostics))
            with closing(Project(path, create=False, read_only=True, password=password)) as project:
                events = project.recent_diagnostics()
            self.assertEqual([record.event for record in events], [
                Event.CAPTURE_STOPPED, Event.PROXY_NETWORK_FAILED, Event.PROXY_STARTED,
            ])
            self.assertEqual(events[1].detail.stage, "client_response_body_write")
            self.assertEqual(events[1].detail.reason, "broken_pipe")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_live_snapshot_history_scroll_and_resources(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "scroll.wiresift"
            with closing(Project(path)) as project:
                ids = [project.append(replace(EXCHANGE, url=f"https://fixture.invalid/resource/{number}"))
                       for number in range(120)]
                session = Mock()
                session.read_project_snapshot.side_effect = lambda operation: operation(project)
                latest = desktop_capture._read_capture_project(session, path, {"action": "history"})
                self.assertEqual([row["id"] for row in latest["rows"]], [str(value) for value in ids[119:69:-1]])
                older = desktop_capture._read_capture_project(session, path, {
                    "action": "history", "before": latest["nextBefore"],
                })
                self.assertEqual([row["id"] for row in older["rows"]], [str(value) for value in ids[69:19:-1]])
                newer = desktop_capture._read_capture_project(session, path, {
                    "action": "history", "after": older["rows"][0]["id"], "through": latest["rows"][0]["id"],
                })
                self.assertEqual([row["id"] for row in newer["rows"]], [str(value) for value in ids[119:69:-1]])
                self.assertEqual(desktop_capture._read_capture_project(session, path, {
                    "action": "history", "before": "70", "after": "71",
                }), {"ok": False, "error": "invalid_request"})
                resources = desktop_capture._read_capture_project(session, path, {"action": "resources"})
                self.assertTrue(resources["ok"], resources)
                self.assertEqual(len(resources["rows"]), 120)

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

    def test_invalid_address_and_replaced_project_fail_before_start(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            replacement = path.with_name("replacement.wiresift")
            for candidate in (path, replacement):
                with closing(Project(candidate)):
                    pass
            stamp = _stamp(path)
            self._reject(path, stamp, "::", "invalid_request")
            replacement.replace(path)
            content = path.read_bytes()
            self._reject(path, stamp, "127.0.0.1", "project_changed")
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(set(path.parent.iterdir()), {path})

    def test_invalid_additional_listeners_fail_before_opening_project(self):
        path = self.diagnostic_path.with_name("unavailable.wiresift")
        auto = {"bindHost": "127.0.0.1", "port": 0}
        for additional in (
            None, [], {}, [auto] * HTTP_LISTENER_LIMIT,
            [dict(auto, bindHost="ff02::1")], [dict(auto, port=True)], [dict(auto, port=-1)],
            [dict(auto, port=65536)], [dict(auto, origin="http://127.0.0.1")],
            [{"bindHost": "::1"}], [{"bindHost": "::1", "port": 8080}],
        ):
            with self.subTest(additional=additional):
                self._reject(path, "synthetic-stamp", "127.0.0.1", "invalid_request",
                             port=8080, additionalListeners=additional)
        self.assertFalse(self.diagnostic_path.exists())

    def test_network_route_comes_from_the_approved_project(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            settings = json.dumps({
                "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 0}], "autoStart": False,
                "network": {"dnsPreference": "ipv6", "upstream": {"host": "[::1]", "port": 3128}},
            })
            previous = _stamp(path)
            save_closed_listener_settings(path, settings, expected_stamp=previous)
            start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                     "_projectPath": str(path), "_projectStamp": _stamp(path)}

            with (patch.object(sys, "argv", ["desktop_capture"]),
                  patch.object(desktop_capture, "_read_frame", return_value=start),
                  patch.object(desktop_capture, "CaptureSession", side_effect=NativeProxyUnavailable) as session,
                  patch.object(desktop_capture, "_error") as error):
                desktop_capture.main()
            self.assertEqual(session.call_args.kwargs["network"], NetworkSettings("ipv6", ("::1", 3128)))
            error.assert_called_once_with("capture_unavailable")
            self._reject(path, previous, "127.0.0.1", "project_changed")
            self._reject(path, _stamp(path), "127.0.0.1", "invalid_request", network={})

    def test_ordered_upstream_rules_reach_the_native_capture_from_the_project(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "ordered.wiresift"
            with closing(Project(path)):
                pass
            settings = json.dumps({
                "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 0}], "autoStart": False,
                "network": {"dnsPreference": "system", "upstream": None,
                            "upstreamRules": [{"destinationHost": "private.invalid", "proxy": None,
                                               "description": "Direct"},
                                              {"destinationHost": "*", "proxy": {"host": "127.0.0.1", "port": 3128},
                                               "description": "Gateway"}]},
            })
            save_closed_listener_settings(path, settings, expected_stamp=_stamp(path))
            start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                     "_projectPath": str(path), "_projectStamp": _stamp(path)}
            with (patch.object(sys, "argv", ["desktop_capture"]),
                  patch.object(desktop_capture, "_read_frame", return_value=start),
                  patch.object(desktop_capture, "CaptureSession", side_effect=NativeProxyUnavailable) as session,
                  patch.object(desktop_capture, "_error") as error):
                desktop_capture.main()
            self.assertEqual(session.call_args.kwargs["network"].upstream_rules,
                             (UpstreamRule("private.invalid", None, "Direct"),
                              UpstreamRule("*", ("127.0.0.1", 3128), "Gateway")))
            error.assert_called_once_with("capture_unavailable")

    def test_tls_inspection_is_enabled_by_saved_project_and_ensures_ca_on_start(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            settings = json.dumps({
                "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 0}], "autoStart": False,
                "network": {"dnsPreference": "system", "upstream": None, "tlsInspection": True},
            })
            save_closed_listener_settings(path, settings, expected_stamp=_stamp(path))
            start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                     "_projectPath": str(path), "_projectStamp": _stamp(path)}
            ca_dir = Path(folder) / "private-ca"
            with (patch.object(sys, "argv", ["desktop_capture"]),
                  patch.object(desktop_capture, "_read_frame", return_value=start),
                  patch.object(desktop_capture, "ensure_ca") as ensure,
                  patch.object(desktop_capture, "ca_directory", return_value=ca_dir),
                  patch.object(desktop_capture, "CaptureSession", side_effect=NativeProxyUnavailable) as session,
                  patch.object(desktop_capture, "_error") as error):
                desktop_capture.main()
            ensure.assert_called_once_with()
            self.assertEqual(session.call_args.kwargs["network"], NetworkSettings(tls_inspection=True))
            self.assertEqual(session.call_args.kwargs["ca_directory"], ca_dir)
            error.assert_called_once_with("capture_unavailable")

    def test_network_route_read_rechecks_the_project_before_binding(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            replacement = path.with_name("replacement.wiresift")
            with closing(Project(replacement)):
                pass
            start = {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                     "_projectPath": str(path), "_projectStamp": _stamp(path)}
            close = Project.close

            def replace_after_close(project):
                close(project)
                replacement.replace(path)

            with (patch.object(sys, "argv", ["desktop_capture"]),
                  patch.object(desktop_capture, "_read_frame", return_value=start),
                  patch.object(Project, "close", replace_after_close),
                  patch.object(desktop_capture, "CaptureSession") as session,
                  patch.object(desktop_capture, "_error") as error):
                desktop_capture.main()
            session.assert_not_called()
            error.assert_called_once_with("project_changed")

    def test_failed_listener_group_discards_exchanges_received_during_bind(self):
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            signature = closed_project_signature(path)
            session = CaptureSession(
                path, None, project_signature=signature, port=8080,
                additional_http_listeners=(HttpListenerConfig(port=8081),),
            )
            early_write = ThreadEvent()
            append_batch = Project.append_http_batch

            def commit(project, *args):
                append_batch(project, *args)
                early_write.set()

            def fail_second_bind():
                session._record(EXCHANGE)
                early_write.wait(timeout=0.25)
                raise OSError("synthetic additional listener bind failure")

            binds = iter((lambda: 8080, fail_second_bind))
            with (patch("wiresift.proxy.Proxy.start", side_effect=lambda: next(binds)()),
                  patch("wiresift.proxy.Proxy.stop") as stop,
                  patch.object(Project, "append_http_batch", autospec=True, side_effect=commit)):
                with self.assertRaisesRegex(OSError, "synthetic additional listener"):
                    session.start()
                self.assertTrue(session._drained.wait(timeout=3))
                stop.assert_called_once_with()
            self.assertFalse(early_write.is_set())
            self.assertEqual(session.ports, ())
            self.assertEqual(closed_project_signature(path), signature)
            with closing(Project(path, create=False, read_only=True)) as project:
                self.assertEqual(len(project.history()), 0)

    def _reject(self, path: Path, stamp: str, host: str, error: str, *, port=0, expect_stamp=False, **fields):
        frame = {"action": "captureStart", "bindHost": host, "port": port,
                 "_projectPath": str(path), "_projectStamp": stamp, **fields}
        result = subprocess.run(
            self.helper, input=json.dumps(frame).encode() + b"\n", capture_output=True, timeout=12, check=True,
        )
        expected = {"ok": False, "error": error}
        if expect_stamp:
            expected["_projectStamp"] = _stamp(path)
        reply = json.loads(result.stdout)
        self.assertEqual(reply, expected)
        self.assertEqual(result.stderr, b"")
        return reply

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_listener_bind_failure_records_only_the_typed_diagnostic(self):
        with TemporaryDirectory() as folder, socket.socket() as listener:
            path = Path(folder).resolve() / "approved private fixture.wiresift"
            with closing(Project(path)):
                pass
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            failed = self._reject(path, _stamp(path), "127.0.0.1", "capture_start_failed", port=port,
                                  expect_stamp=True)
            with closing(Project(path, create=False, read_only=True)) as project:
                [diagnostic] = project.recent_diagnostics()
            self.assertEqual(diagnostic.event, Event.PROXY_BIND_FAILED)
            self.assertEqual(str(UUID(diagnostic.session)), diagnostic.session)
            self.assertEqual(diagnostic.detail.stage, "listener_bind")
            self.assertFalse(self.diagnostic_path.exists())
            listener.close()
            with subprocess.Popen(self.helper, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                started = _exchange(child, {
                    "action": "captureStart", "bindHost": "127.0.0.1", "port": port,
                    "_projectPath": str(path), "_projectStamp": failed["_projectStamp"],
                })
                self.assertTrue(started["ok"], started)
                self.assertEqual(_exchange(child, {"action": "captureStop"})["ok"], True)

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_encrypted_occupied_listener_records_failure_without_exposing_password(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        with TemporaryDirectory() as folder, socket.socket() as listener:
            path = Path(folder).resolve() / "approved.wiresiftx"
            password = "synthetic private diagnostics passphrase"
            with closing(Project(path, password=password)):
                pass
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            self._reject(path, _stamp(path), "127.0.0.1", "capture_start_failed",
                         port=listener.getsockname()[1], _passphrase=password, expect_stamp=True)
            with closing(Project(path, create=False, read_only=True, password=password)) as project:
                [diagnostic] = project.recent_diagnostics()
            self.assertEqual(diagnostic.event, Event.PROXY_BIND_FAILED)
            self.assertEqual(diagnostic.detail.stage, "listener_bind")
            self.assertNotIn(password.encode(), path.read_bytes())
            self.assertFalse(self.diagnostic_path.exists())

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_multiple_listener_status_and_stop_keep_all_endpoints_in_order(self):
        with TemporaryDirectory() as folder, serve_origin() as origin:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            start = {
                "action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                "additionalListeners": [{"bindHost": "0.0.0.0", "port": 0}],
                "_projectPath": str(path), "_projectStamp": _stamp(path),
            }
            with subprocess.Popen(self.helper, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    ready = _exchange(child, start)
                    self.assertTrue(ready["ok"], ready)
                    expected = ready["capture"]["addresses"]
                    self.assertEqual(ready["capture"]["address"], expected[0])
                    self.assertEqual(len(set(expected)), 2)
                    ports = []
                    for address, expected_host in zip(expected, ("127.0.0.1", "0.0.0.0"), strict=True):
                        host, port = address.rsplit(":", 1)
                        self.assertEqual(host, expected_host)
                        ports.append(int(port))
                        self.assertEqual(request_through_proxy(int(port), origin), (201, RESPONSE_BODY))
                        if callable(getattr(Listener, "from_desktop_proxy", None)):
                            with closing(HTTPConnection("127.0.0.1", int(port), timeout=5)) as client:
                                authority = f"127.0.0.1:{port}"
                                client.request("CONNECT", authority, headers={"Host": authority})
                                with client.getresponse() as response:
                                    self.assertEqual(response.status, 403)
                    status = _exchange(child, {"action": "captureStatus"})
                    self.assertTrue(status["ok"], status)
                    self.assertEqual(status["capture"]["addresses"], expected)
                    output, error = child.communicate(b'{"action":"captureStop"}\n', timeout=10)
                    self.assertEqual(child.returncode, 0)
                    self.assertEqual(error, b"")
                    stopped = json.loads(output)
                finally:
                    if child.poll() is None:
                        child.kill()
            self.assertTrue(stopped["ok"], stopped)
            self.assertEqual(stopped["capture"]["addresses"], expected)
            self.assertEqual(stopped["capture"]["saved"], 2)
            self.assertEqual(stopped["_projectStamp"], _stamp(path))
            for port in ports:
                with closing(socket.socket()) as connection:
                    self.assertNotEqual(connection.connect_ex(("127.0.0.1", port)), 0)
            with closing(Project(path, create=False, read_only=True)) as project:
                self.assertEqual([row.url for row in project.history()], [f"{origin}{REQUEST_PATH}"] * 2)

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

    @skipUnless(Listener is not None, "Requires the native Rust capture runtime")
    def test_replay_uses_active_capture_snapshot_then_project_reopens(self):
        with TemporaryDirectory() as folder, serve_origin() as origin:
            path = Path(folder).resolve() / "approved.wiresift"
            with closing(Project(path)):
                pass
            stamp = _stamp(path)
            with subprocess.Popen(self.helper, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    ready = _exchange(child, {"action": "captureStart", "bindHost": "127.0.0.1", "port": 0,
                                              "_projectPath": str(path), "_projectStamp": stamp})
                    self.assertTrue(ready["ok"], ready)
                    port = int(ready["capture"]["address"].rsplit(":", 1)[1])
                    self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
                    deadline = monotonic() + 4
                    while _exchange(child, {"action": "captureStatus"})["capture"]["saved"] < 1:
                        self.assertLess(monotonic(), deadline)
                        sleep(0.02)
                    head = _exchange(child, {"action": "messageHead", "id": "1", "side": "response"})
                    self.assertTrue(head["headComplete"])
                    self.assertTrue(head["firstLine"].startswith("HTTP/1.1 201"))
                    chunk = _exchange(child, {"action": "messageChunk", "id": "1", "side": "response",
                                              "offset": 0, "limit": 32768})
                    self.assertEqual(b64decode(chunk["bodyBase64"]), RESPONSE_BODY)
                    self.assertTrue(chunk["complete"])
                    self.assertEqual(_exchange(child, {"action": "workbenchLoad"}), {"ok": True, "snapshot": ""})
                    prepared = _exchange(child, {"action": "replayPrepare", "id": "1"})
                    self.assertEqual(prepared["id"], "1")
                    self.assertTrue(prepared["ok"], prepared)
                    command = {"action": "replay", "id": "1", "origin": origin, "method": "POST",
                               "path": REQUEST_PATH, "contentType": "application/json",
                               "bodyBase64": b64encode(REQUEST_BODY).decode("ascii"),
                               "headers": [["X-Fixture", "replay"]], "_liveSettings": prepared["settings"]}
                    sent = subprocess.run(
                        [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-replay-live",
                         str(path), stamp], input=json.dumps(command).encode(), capture_output=True,
                        timeout=12, check=True,
                    )
                    reply = json.loads(sent.stdout)
                    self.assertEqual(reply["status"], 201)
                    self.assertEqual(b64decode(reply["bodyBase64"]), RESPONSE_BODY)
                    self.assertEqual(_exchange(child, {"action": "captureStatus"})["capture"]["state"], "running")
                    self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
                    stopped = _exchange(child, {"action": "captureStop"})
                    self.assertTrue(stopped["ok"], stopped)
                    self.assertEqual(stopped["capture"]["saved"], 2)
                    self.assertEqual(child.wait(timeout=10), 0)
                finally:
                    if child.poll() is None:
                        child.kill()
            with closing(Project(path, create=False, read_only=True)) as reopened:
                self.assertEqual(len(reopened.history()), 2)
            snapshot = json.dumps({"version": 1, "active": "replay", "drafts": [{"id": "replay", "response": reply}]})
            saved = save_workbench_project(path, {"action": "workbenchSave", "snapshot": snapshot},
                                           expected_stamp=stopped["_projectStamp"])
            self.assertTrue(saved["ok"], saved)
            self.assertEqual(read_project(path, {"action": "workbenchLoad"},
                                          expected_stamp=saved["_projectStamp"]), {"ok": True, "snapshot": snapshot})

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
            scope = json.dumps({"version": 1, "rules": [
                {"kind": "include", "prefix": origin, "subdomains": False, "enabled": True},
            ]})
            save_closed_scope(path, scope, expected_stamp=_stamp(path), password=password)
            stamp = _stamp(path)
            if password is not None:
                self._reject(path, stamp, "127.0.0.1", "unlock_failed", _passphrase=password.strip())
            with subprocess.Popen(
                self.helper, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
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
                    started = _exchange(child, {"action": "diagnostics"})
                    self.assertTrue(started["ok"], started)
                    self.assertEqual(started["events"][0]["event"], Event.PROXY_STARTED.value)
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
                    self._check_running_resources(child, origin)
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
                "skipped": 0, "failed": 0, "writerFailed": False, "diagnosticDrops": 0,
            })
            self.assertNotEqual(stamp, stopped["_projectStamp"])
            self.assertEqual(_stamp(path), stopped["_projectStamp"])
            with closing(Project(path, create=False, read_only=True, password=password)) as project:
                [ended, began] = project.recent_diagnostics()
            self.assertEqual([ended.event, began.event], [Event.CAPTURE_STOPPED, Event.PROXY_STARTED])
            self.assertEqual(ended.session, began.session)
            self.assertFalse(self.diagnostic_path.exists())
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

    def _check_running_resources(self, child, origin: str):
        for invalid in ({"scopeOnly": 1}, {"before": "0053"}, {"query": "saved"}):
            self.assertEqual(_exchange(child, {"action": "resources", **invalid}),
                             {"ok": False, "error": "invalid_request"})

        latest = _exchange(child, {"action": "resources", "before": None})
        self.assertTrue(latest["ok"], latest)
        self.assertEqual(len(latest["rows"]), 53)
        self.assertEqual(latest["rows"][0]["origin"], origin)
        self.assertEqual(latest["rows"][0]["path"], REQUEST_PATH)
        self.assertEqual(latest["omittedCount"], 0)
        self.assertIsNone(latest["nextBefore"])

        earlier = _exchange(child, {"action": "resources", "before": "53"})
        self.assertEqual(len(earlier["rows"]), 52)
        self.assertEqual(earlier["rows"][0]["id"], "52")

        scoped = _exchange(child, {"action": "resources", "scopeOnly": True})
        self.assertEqual([row["id"] for row in scoped["rows"]], ["53"])
        self.assertEqual(_exchange(child, {"action": "captureStatus"})["capture"]["state"], "running")
