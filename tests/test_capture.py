"""Exercise configured loopback listeners and the shared project writer."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import socket
import threading
import time
import unittest

from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, SyntheticOrigin, request_through_proxy, serve_origin
from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin
from wiresift.capture import CaptureSession, HTTP_LISTENER_LIMIT, HTTP_LISTENER_ORIGIN_LIMIT, HttpListenerConfig
from wiresift.diagnostics import DiagnosticRecord, Event
from wiresift.model import Exchange
from wiresift.project import Project
from wiresift.proxy import normalize_bind_host

try:
    from wiresift._native_capture import Listener
except ImportError:
    Listener = None


def reserve_port() -> socket.socket:
    reserved = socket.socket()
    try:
        reserved.bind(("127.0.0.1", 0))
    except OSError:
        reserved.close()
        raise
    return reserved


class ListenerConfigTest(unittest.TestCase):
    def test_listener_options_follow_loopback_policy_and_bound_the_session(self):
        origin = "http://127.0.0.1:8000"
        for invalid in ("http://192.0.2.1:8000", "http://127.0.0.1/path", "file:///tmp/fixture", ""):
            with self.subTest(origin=invalid), self.assertRaises(ValueError):
                HttpListenerConfig(invalid)
        self.assertIsNone(HttpListenerConfig().origin)
        with self.assertRaises(ValueError):
            HttpListenerConfig(bind_host="192.0.2.1")
        for port in (-1, 65536, True, "8080"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                HttpListenerConfig(origin, port)
        extra = HttpListenerConfig(origin)
        with self.assertRaises(ValueError):
            CaptureSession(Path("unused"), origin, additional_http_listeners=(extra,) * HTTP_LISTENER_LIMIT)
        with self.assertRaises(ValueError):
            CaptureSession(Path("unused"), origin, port=8001, additional_http_listeners=(HttpListenerConfig(origin, 8001),))
        with self.assertRaises(ValueError):
            CaptureSession(Path("unused"), "127.0.0.1:8000", relay=True, additional_http_listeners=(extra,))

    def test_listener_origin_length_is_bounded_even_for_equivalent_ports(self):
        prefix, port = "http://127.0.0.1:", "8000"
        padding = "0" * (HTTP_LISTENER_ORIGIN_LIMIT - len(prefix) - len(port))
        self.assertEqual(HttpListenerConfig(prefix + padding + port).origin, prefix + padding + port)
        with self.assertRaises(ValueError):
            HttpListenerConfig(prefix + padding + "0" + port)

    def test_listener_bind_hosts_are_exact_numeric_unicast_addresses(self):
        origin = "http://127.0.0.1:8000"
        self.assertEqual(HttpListenerConfig(origin).bind_host, "127.0.0.1")
        self.assertEqual(HttpListenerConfig(origin, bind_host="0:0:0:0:0:0:0:1").bind_host, "::1")
        self.assertEqual(normalize_bind_host("192.0.2.1"), "192.0.2.1")
        for invalid in (
            "", " 127.0.0.1", "127.0.0.1\n", "localhost", "127.0.0.1:8000", "[::1]", "::1%1",
            "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "::ffff:0.0.0.0", "::ffff:127.0.0.1",
            "1" * 1000, None, 127,
        ):
            with self.subTest(bind_host=invalid), self.assertRaises(ValueError):
                HttpListenerConfig(origin, bind_host=invalid)
        with self.assertRaises(ValueError):
            CaptureSession(Path("unused"), "127.0.0.1:8000", relay=True, bind_host="::1")


class CaptureSessionTest(unittest.TestCase):
    engine = "python"

    def setUp(self):
        work = TemporaryDirectory(prefix="wiresift-listeners-")
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.path = self.directory / "capture.wiresift"
        Project(self.path).close()

    def session(self, origin: str, **options) -> CaptureSession:
        return CaptureSession(self.path, origin, http_engine=self.engine, **options)

    def wait_for(self, condition, message: str) -> None:
        deadline = time.monotonic() + 5
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(condition(), message)

    def stop(self, session: CaptureSession) -> None:
        session.stop()
        self.wait_for(lambda: session.stopped, "All listeners and the writer must stop")
        self.assertEqual(session.ports, ())

    def test_stop_flushes_final_listener_diagnostics_before_writer_closes(self):
        session = self.session("http://127.0.0.1:8000")
        record = DiagnosticRecord(
            datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            Event.CAPTURE_STOPPED,
        )
        written = []

        def final_records():
            self.assertEqual(session.ports, ())
            return [record]

        with patch.object(Project, "append_diagnostic", side_effect=written.append, create=True):
            session.start()
            session.stop(on_listeners_stopped=final_records)
            self.wait_for(lambda: session.stopped, "Final diagnostic must drain through project writer")
        self.assertEqual(written, [record])

    def test_final_diagnostic_flush_has_one_total_queue_deadline(self):
        session = self.session("http://127.0.0.1:8000")
        session._ports = (1234,)
        session._writer_started = True
        record = DiagnosticRecord(
            datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            Event.CAPTURE_STOPPED,
        )
        for _ in range(session._pending.maxsize):
            session._pending.put_nowait(record)
        started = time.monotonic()
        with patch.object(session, "_close_ports", return_value=((), 0)):
            session._on_listeners_stopped = lambda: [record] * 128
            session._stop_listeners()
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(session.drain_failure_details(), ([], 128))
        self.assertEqual(session.status.diagnostic_drops, 128)

    @contextmanager
    def start(self, session: CaptureSession):
        try:
            yield session.start()
        finally:
            self.stop(session)

    def test_two_listeners_capture_to_one_writer_and_stop_drains_both(self):
        with serve_origin() as first, serve_origin() as second:
            with closing(reserve_port()) as reserved:
                fixed = reserved.getsockname()[1]
            session = self.session(first, additional_http_listeners=(HttpListenerConfig(second, fixed),))
            self.assertEqual(session.ports, ())
            bind_order = []

            def observe_start(listener):
                start = listener.start

                def tracked():
                    port = start()
                    bind_order.append(port)
                    return port

                return patch.object(listener, "start", side_effect=tracked)

            with (
                observe_start(session._listeners[0]), observe_start(session._listeners[1]),
                patch("wiresift.capture.Project", wraps=Project) as writer, self.start(session) as primary,
            ):
                self.assertEqual(session.start(), primary)
                first_port, second_port = active = session.ports
                self.assertEqual(first_port, primary)
                self.assertEqual(second_port, fixed)
                self.assertNotEqual(primary, fixed)
                self.assertEqual(bind_order, [fixed, primary])
                with ThreadPoolExecutor(max_workers=2) as clients:
                    responses = [clients.submit(request_through_proxy, port, origin)
                                 for port, origin in ((first_port, first), (second_port, second))]
                    self.assertEqual([response.result(timeout=5) for response in responses], [(201, RESPONSE_BODY)] * 2)
            writer.assert_called_once()
        self.assertEqual((session.status.saved, session.status.failed, session.status.skipped), (2, 0, 0))
        with closing(Project(self.path, create=False)) as reopened:
            exchanges = {row.url: reopened.get(row.id) for row in reopened.history()}
            self.assertEqual(set(exchanges), {first + REQUEST_PATH, second + REQUEST_PATH})
            for origin, port in zip((first, second), active, strict=True):
                self.assertEqual(exchanges[origin + REQUEST_PATH].client_socket.listener_endpoint, f"127.0.0.1:{port}")

    def test_stop_after_parallel_client_completions_persists_every_full_message(self):
        count = 64
        with serve_origin() as origin:
            session = self.session(origin)
            port = session.start()
            with ThreadPoolExecutor(max_workers=4) as clients:
                responses = list(clients.map(
                    lambda index: request_through_proxy(port, origin, fixture=f"load-{index}"), range(count),
                ))
            self.stop(session)
        self.assertEqual(responses, [(201, RESPONSE_BODY)] * count)
        self.assertEqual((session.status.saved, session.status.failed, session.status.skipped), (count, 0, 0))
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            rows = reopened.history(limit=count)
            self.assertEqual(len(rows), count)
            for row in rows:
                request = reopened.get_exchange_body_chunk(row.id, "request", 0, len(REQUEST_BODY))
                response = reopened.get_exchange_body_chunk(row.id, "response", 0, len(RESPONSE_BODY))
                self.assertEqual((request.data, request.complete), (REQUEST_BODY, True))
                self.assertEqual((response.data, response.complete), (RESPONSE_BODY, True))

    def test_request_selected_listener_uses_two_routes_and_checks_authority(self):
        with serve_origin() as first, serve_origin() as second:
            session = self.session(None)
            with self.start(session) as port:
                for origin in (first, second.replace("127.0.0.1", "localhost")):
                    self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
                cases = (
                    ("GET", f"{first}/", {"Host": second.removeprefix("http://")}, 403),
                    ("GET", f"http://127.0.0.1:{port}/", {}, 403),
                    ("GET", "http://outside.example.invalid/", {}, 400),
                    ("GET", "http://[::1]wrong/", {"Host": "[::1]"}, 400),
                    ("GET", "/", {}, 400),
                    ("CONNECT", "127.0.0.1:443", {"Host": "127.0.0.1:443"}, 405),
                )
                for method, target, headers, expected in cases:
                    with self.subTest(target=target), closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                        client.request(method, target, headers=headers)
                        with client.getresponse() as response:
                            self.assertEqual(response.status, expected)
        self.assertEqual(session.status.saved, 2)
        with closing(Project(self.path, create=False)) as reopened:
            expected = {first + REQUEST_PATH, second.replace("127.0.0.1", "localhost") + REQUEST_PATH}
            self.assertEqual({row.url for row in reopened.history()}, expected)

    def check_explicit_bind_host(self, host, family, *, primary):
        with closing(socket.socket(family)) as probe:
            try:
                probe.bind((host, 0))
            except OSError as error:
                self.skipTest(f"Loopback address {host} is unavailable: {error}")
        with serve_origin() as first, serve_origin() as second, closing(reserve_port()) as default_address:
            # The same port is reserved on the default address. The selected address must bind separately.
            default_address.listen()
            port = default_address.getsockname()[1]
            if primary:
                session = self.session(first, bind_host=host, port=port,
                                       additional_http_listeners=(HttpListenerConfig(second),))
                origin, slot = first, 0
            else:
                session = self.session(first, additional_http_listeners=(HttpListenerConfig(second, port, host),))
                origin, slot = second, 1
            with self.start(session):
                self.assertEqual(session.ports[slot], port)
                with closing(HTTPConnection(host, port, timeout=5)) as client:
                    client.connect()
                    client_host, client_port = client.sock.getsockname()[:2]
                    client.request("POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY)
                    with client.getresponse() as response:
                        self.assertEqual((response.status, response.read()), (201, RESPONSE_BODY))
            with closing(Project(self.path, create=False)) as reopened:
                (record,) = reopened.history()
                exchange = reopened.get(record.id)
                self.assertEqual(exchange.url, origin + REQUEST_PATH)
                if family == socket.AF_INET6:
                    host, client_host = f"[{host}]", f"[{client_host}]"
                self.assertEqual(exchange.client_socket.listener_endpoint, f"{host}:{port}")
                self.assertEqual(exchange.client_socket.client_endpoint, f"{client_host}:{client_port}")

    def test_explicit_ipv4_primary_binds_and_records_selected_address(self):
        self.check_explicit_bind_host("127.0.0.2", socket.AF_INET, primary=True)

    def test_explicit_ipv6_additional_binds_and_records_bracketed_addresses(self):
        self.check_explicit_bind_host("::1", socket.AF_INET6, primary=False)

    def test_second_bind_failure_releases_primary_and_can_retry(self):
        with closing(reserve_port()) as primary, closing(reserve_port()) as occupied:
            first, second = primary.getsockname()[1], occupied.getsockname()[1]
            occupied.listen()
            primary.close()
            origin = "http://127.0.0.1:8000"
            session = self.session(origin, port=first, additional_http_listeners=(HttpListenerConfig(origin, second),))
            secondary_start = session._listeners[1].start

            def start_with_pending_record():
                session._record(Exchange(1, 0, "GET", origin + "/synthetic/startup", 200, (), (), b"", b"", 0, 0))
                return secondary_start()

            with (
                patch.object(session._listeners[0], "start", wraps=session._listeners[0].start) as primary_start,
                patch.object(session._listeners[1], "start", side_effect=start_with_pending_record),
            ):
                with self.assertRaises(OSError):
                    session.start()
                primary_start.assert_called_once()
            self.assertEqual(session.ports, ())
            with closing(socket.socket()) as released:
                released.bind(("127.0.0.1", first))
            occupied.close()
            with self.start(session) as port:
                self.assertEqual(port, first)
                self.assertEqual(session.ports, (first, second))
        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.history(), [])

    def test_writer_start_failure_releases_both_sockets(self):
        with closing(reserve_port()) as primary, closing(reserve_port()) as extra:
            ports = (primary.getsockname()[1], extra.getsockname()[1])
        origin = "http://127.0.0.1:8000"
        session = self.session(origin, port=ports[0], additional_http_listeners=(HttpListenerConfig(origin, ports[1]),))
        start = threading.Thread.start
        launched_writers = []

        def fail_writer(thread):
            if thread.name == "project-writer":
                launched_writers.append(thread)
                start(thread)
                raise RuntimeError("synthetic writer startup error after scheduling")
            return start(thread)

        try:
            with (
                patch.object(threading.Thread, "start", fail_writer),
                patch("wiresift.capture.Project", wraps=Project) as writer,
            ):
                with self.assertRaisesRegex(OSError, "project writer"):
                    session.start()
                for thread in launched_writers:
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive(), "A writer from a failed start must exit")
                writer.assert_not_called()
            self.assertEqual(session.ports, ())
            for port in ports:
                with closing(socket.socket()) as released:
                    released.bind(("127.0.0.1", port))
        finally:
            self.stop(session)

    def test_failed_stop_keeps_open_slot_and_retries_only_that_listener(self):
        origin = "http://127.0.0.1:8000"
        session = self.session(origin, additional_http_listeners=(HttpListenerConfig(origin),))
        primary, secondary = session._listeners
        primary_stop = primary.stop
        retry_started, retry_done = threading.Event(), threading.Event()
        attempts = 0

        def stop_primary():
            nonlocal attempts
            attempts += 1
            if attempts <= 2:
                raise OSError("synthetic close error")
            retry_started.set()
            if not retry_done.wait(5):
                raise OSError("synthetic close retry timed out")
            primary_stop()

        with self.start(session) as primary_port:
            try:
                with patch.object(primary, "stop", side_effect=stop_primary), patch.object(
                    secondary, "stop", wraps=secondary.stop,
                ) as secondary_stop:
                    session.stop()
                    self.wait_for(lambda: session.stop_failed, "Retain the listener which could not be closed")
                    self.assertFalse(session.stopped)
                    self.assertEqual(session.ports, (primary_port, 0))
                    self.assertEqual(session.status.failed, 2)
                    with closing(socket.socket()) as occupied, self.assertRaises(OSError):
                        occupied.bind(("127.0.0.1", primary_port))
                    session._record(Exchange(1, 0, "GET", origin + "/synthetic/stopping", 200, (), (), b"", b"", 0, 0))
                    session.stop()
                    self.assertTrue(retry_started.wait(5), "An explicit stop must retry the remaining port")
                    self.assertFalse(session.stop_failed)
                    self.assertFalse(session.stopped)
                    retry_done.set()
                    self.wait_for(lambda: session.stopped, "Active listener released and writer drained")
                    secondary_stop.assert_called_once()
            finally:
                retry_done.set()
        self.assertEqual(attempts, 3)
        self.assertEqual(session.status.saved, 0)
        with closing(socket.socket()) as released:
            released.bind(("127.0.0.1", primary_port))

    def test_failed_start_retains_unclosed_port_without_recording_and_allows_stop_retry(self):
        with closing(reserve_port()) as primary, closing(reserve_port()) as occupied:
            first, second = primary.getsockname()[1], occupied.getsockname()[1]
            occupied.listen()
            primary.close()
            origin = "http://127.0.0.1:8000"
            session = self.session(origin, port=first, additional_http_listeners=(HttpListenerConfig(origin, second),))
            try:
                with patch.object(session._listeners[0], "stop", side_effect=OSError("synthetic close error")) as stop:
                    with self.assertRaises(OSError):
                        session.start()
                    self.assertEqual(stop.call_count, 2)
                    self.assertTrue(session.stop_failed)
                    self.assertFalse(session.stopped)
                    self.assertEqual(session.ports, (first, 0))
                    session._record(Exchange(1, 0, "GET", origin + "/synthetic/startup", 200, (), (), b"", b"", 0, 0))
                    self.assertTrue(session._pending.empty())
                    with self.assertRaises(OSError):
                        session.start()
            finally:
                self.stop(session)
            with closing(socket.socket()) as released:
                released.bind(("127.0.0.1", first))
        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.history(), [])

    @unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic TLS fixture")
    def test_secondary_tls_failure_is_counted_without_inheriting_primary_ca(self):
        material = local_tls_material(self.directory / "tls")
        with serve_tls_origin(material, SyntheticOrigin) as origin:
            session = self.session(origin, ca_file=material.ca_pem, additional_http_listeners=(HttpListenerConfig(origin),))
            with self.start(session) as primary:
                self.assertEqual(request_through_proxy(primary, origin), (201, RESPONSE_BODY))
                self.assertEqual(request_through_proxy(session.ports[1], origin), (502, b""))
        self.assertEqual((session.status.saved, session.status.failed, session.status.tls_failed), (1, 1, 1))


@unittest.skipUnless(Listener is not None, "Optional Rust capture engine unavailable")
class NativeCaptureSessionTest(CaptureSessionTest):
    engine = "rust"
