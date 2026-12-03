"""Exercise the optional Rust listener through the shared project writer."""

import hashlib
import os
import socket
import ssl
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from tests.http_fixture import (
    REQUEST_BODY,
    REQUEST_PATH,
    RESPONSE_BODY,
    NumericHTTPServer,
    SyntheticOrigin,
    request_through_proxy,
    serve_origin,
)
from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin
from wiresift.capture import CaptureSession
from wiresift.listener_settings import DnsOverride, NetworkSettings, UpstreamRule
from wiresift.model import HttpClientSocket
from wiresift.native_proxy import NativeProxy, NativeProxyUnavailable
from wiresift.project import Project, ProjectEncryptionUnavailable
from wiresift.project_cipher import require_sqlcipher


class NativeCaptureBridgeTests(unittest.TestCase):
    def test_failure_detail_drain_survives_listener_stop(self):
        failures = iter((
            ([("proxy_network_failed", "client_response_body_write", "buy-eu.piano.io", "broken_pipe")], 2),
            ([], 0),
        ))
        native = SimpleNamespace(
            port=4321, receive=lambda: None, stop=lambda: None,
            counts=lambda: (0, 1, 0, 0), drain_failure_details=lambda: next(failures),
        )
        listener = SimpleNamespace(from_desktop_proxy=Mock(return_value=native))
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=listener)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True)
            proxy.start()
            proxy.stop()
        self.assertEqual(proxy.drain_failure_details(), ([{
            "code": "proxy_network_failed", "stage": "client_response_body_write",
            "host": "buy-eu.piano.io", "reason": "broken_pipe",
        }], 2))
        self.assertEqual(proxy.drain_failure_details(), ([], 0))

    def test_desktop_proxy_prefers_the_desktop_constructor_when_available(self):
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        modern = SimpleNamespace(from_desktop_proxy=Mock(return_value=native), from_request=Mock(), from_local_interfaces=Mock())
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            proxy = NativeProxy(None, lambda _: None, bind_host="0.0.0.0", desktop_proxy=True)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        modern.from_desktop_proxy.assert_called_once_with(0, "0.0.0.0")
        modern.from_request.assert_not_called()
        modern.from_local_interfaces.assert_not_called()

    def test_desktop_proxy_preserves_older_native_routes_and_classic_capture(self):
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        legacy = SimpleNamespace(from_request=Mock(return_value=native), from_local_interfaces=Mock(return_value=native))
        modern = SimpleNamespace(from_desktop_proxy=Mock(), from_request=legacy.from_request)
        for module, host, desktop in ((legacy, "127.0.0.1", True), (legacy, "0.0.0.0", True), (modern, "::1", False)):
            with (self.subTest(host=host, desktop=desktop),
                  patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=module)})):
                proxy = NativeProxy(None, lambda _: None, bind_host=host, desktop_proxy=desktop)
                try:
                    self.assertEqual(proxy.start(), 4321)
                finally:
                    proxy.stop()
        self.assertEqual([call.args for call in legacy.from_request.call_args_list], [(0, "127.0.0.1"), (0, "::1")])
        legacy.from_local_interfaces.assert_called_once_with(0, "0.0.0.0")
        modern.from_desktop_proxy.assert_not_called()

    def test_desktop_proxy_passes_supported_network_options(self):
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        modern = SimpleNamespace(SUPPORTS_NETWORK_SETTINGS=True, from_desktop_proxy=Mock(return_value=native))
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True,
                                network=NetworkSettings("ipv6", ("::1", 3128)))
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        modern.from_desktop_proxy.assert_called_once_with(
            0, "127.0.0.1", upstream_host="::1", upstream_port=3128, dns_preference="ipv6",
        )

    def test_desktop_proxy_does_not_bypass_configured_network_on_an_older_runtime(self):
        legacy = SimpleNamespace(from_desktop_proxy=Mock(), from_request=Mock(), from_local_interfaces=Mock())
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=legacy)}):
            for network in (NetworkSettings("ipv4"), NetworkSettings(upstream=("gateway.test", 3128))):
                with self.subTest(network=network), self.assertRaises(NativeProxyUnavailable):
                    NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)
        legacy.from_desktop_proxy.assert_not_called()
        legacy.from_request.assert_not_called()
        legacy.from_local_interfaces.assert_not_called()

    def test_dns_overrides_require_capability_and_pass_only_enabled_rules(self):
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        modern = SimpleNamespace(SUPPORTS_NETWORK_SETTINGS=True, SUPPORTS_DNS_OVERRIDES=True,
                                 from_desktop_proxy=Mock(return_value=native))
        network = NetworkSettings(dns_overrides=(DnsOverride("active.example", "127.0.0.1"),
                                                 DnsOverride("inactive.example", "::1", False)))
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        modern.from_desktop_proxy.assert_called_once_with(
            0, "127.0.0.1", upstream_host=None, upstream_port=None, dns_preference="system",
            dns_overrides=[("active.example", "127.0.0.1")],
        )
        modern.SUPPORTS_DNS_OVERRIDES = False
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            with self.assertRaises(NativeProxyUnavailable):
                NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)

        disabled = NetworkSettings(dns_overrides=(DnsOverride("inactive.example", "::1", False),))
        self.assertFalse(disabled.configured)
        legacy = SimpleNamespace(from_request=Mock(return_value=native))
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=legacy)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True, network=disabled)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        legacy.from_request.assert_called_once_with(0, "127.0.0.1")

    def test_upstream_rules_require_capability_and_keep_direct_exceptions(self):
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        modern = SimpleNamespace(SUPPORTS_NETWORK_SETTINGS=True, SUPPORTS_UPSTREAM_RULES=True,
                                 from_desktop_proxy=Mock(return_value=native))
        network = NetworkSettings(upstream_rules=(UpstreamRule("private.invalid", None),
                                                  UpstreamRule("*", ("gateway.invalid", 3128))))
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        modern.from_desktop_proxy.assert_called_once_with(
            0, "127.0.0.1", upstream_host=None, upstream_port=None, dns_preference="system",
            upstream_rules=[("private.invalid", None), ("*", ("gateway.invalid", 3128))],
        )
        modern.SUPPORTS_UPSTREAM_RULES = False
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            with self.assertRaises(NativeProxyUnavailable):
                NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)

    def test_tls_inspection_requires_new_engine_and_passes_private_ca_directory(self):
        ca_directory = Path("/private/fixture/inspection-ca")
        native = SimpleNamespace(port=4321, receive=lambda: None, stop=lambda: None, counts=lambda: (0, 0, 0, 0))
        modern = SimpleNamespace(SUPPORTS_NETWORK_SETTINGS=True, SUPPORTS_TLS_INSPECTION=True,
                                 from_desktop_proxy=Mock(return_value=native))
        network = NetworkSettings(tls_inspection=True)
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            proxy = NativeProxy(None, lambda _: None, desktop_proxy=True, network=network, ca_directory=ca_directory)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
        modern.from_desktop_proxy.assert_called_once_with(
            0, "127.0.0.1", upstream_host=None, upstream_port=None, dns_preference="system",
            inspect_tls=True, ca_directory=ca_directory,
        )
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=modern)}):
            with self.assertRaises(ValueError):
                NativeProxy(None, lambda _: None, desktop_proxy=True, network=network)
            modern.SUPPORTS_TLS_INSPECTION = False
            with self.assertRaises(NativeProxyUnavailable):
                NativeProxy(None, lambda _: None, desktop_proxy=True, network=network, ca_directory=ca_directory)

    def test_legacy_native_records_leave_client_socket_unavailable(self):
        records = []
        legacy_module = SimpleNamespace(Listener=object)
        with patch.dict(sys.modules, {"wiresift._native_capture": legacy_module}):
            proxy = NativeProxy("http://127.0.0.1:8080", records.append)
        legacy_record = (
            1, 2, "GET", "http://127.0.0.1:8080/fixture", 200,
            [("Host", "127.0.0.1:8080")], [], b"", b"fixture", 0, 7, None,
        )
        proxy._receive(SimpleNamespace(receive=iter((legacy_record, None)).__next__))
        (exchange,) = records
        self.assertEqual(exchange.response_preview, b"fixture")
        self.assertIsNone(exchange.client_socket)

    def test_legacy_native_listener_keeps_default_bind_and_requires_upgrade_for_explicit_host(self):
        calls = []

        class LegacyListener:
            def __init__(self, scheme, host, port, listen_port, ca_file):
                self.port = listen_port
                calls.append((scheme, host, port, listen_port, ca_file))

            def receive(self):
                return None

            def counts(self):
                return 0, 0, 0, 0

            def stop(self):
                pass

        origin = "http://127.0.0.1:8080"
        with patch.dict(sys.modules, {"wiresift._native_capture": SimpleNamespace(Listener=LegacyListener)}):
            proxy = NativeProxy(origin, lambda _: None, port=4321)
            try:
                self.assertEqual(proxy.start(), 4321)
            finally:
                proxy.stop()
            with self.assertRaisesRegex(NativeProxyUnavailable, "does not support a custom listener address"):
                NativeProxy(origin, lambda _: None, bind_host="::1")
            with self.assertRaisesRegex(NativeProxyUnavailable, "does not support request-selected routing"):
                NativeProxy(None, lambda _: None)
        self.assertEqual(calls, [("http", "127.0.0.1", 8080, 4321, None)])


@unittest.skipUnless(
    find_spec("wiresift._native_capture") is not None or os.environ.get("WIRESIFT_TEST_HTTP_ENGINE") == "rust",
    "The optional Rust capture extension is unavailable",
)
class NativeCaptureProjectTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="wiresift-native-capture-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.path = self.directory / "capture.wiresift"
        Project(self.path).close()

    def wait_for(self, condition, message):
        deadline = time.monotonic() + 5
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(condition(), message)

    @contextmanager
    def capture(self, origin, **options):
        session = CaptureSession(self.path, origin, **options)
        port = session.start()
        try:
            yield session, port
        finally:
            session.stop()
            self.wait_for(lambda: session.stopped, "The capture and project writer did not stop")

    def record_exchange(self, origin, **options):
        with self.capture(origin, **options) as (session, port):
            self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
            self.wait_for(lambda: session.status.saved == 1, "The exchange was not saved")
        self.assertEqual((session.status.failed, session.status.skipped), (0, 0))

    def assert_exchange(self, exchange, origin):
        self.assertIsNotNone(exchange)
        self.assertEqual((exchange.method, exchange.url, exchange.status), ("POST", origin + REQUEST_PATH, 201))
        self.assertEqual((exchange.request_preview, exchange.response_preview), (REQUEST_BODY, RESPONSE_BODY))
        self.assertEqual((exchange.request_bytes, exchange.response_bytes), (len(REQUEST_BODY), len(RESPONSE_BODY)))

    def test_native_http_project_can_be_reopened_and_extended_with_default_capture(self):
        with serve_origin() as origin:
            self.record_exchange(origin, http_engine="rust")
            with closing(Project(self.path, create=False)) as reopened:
                (record,) = reopened.history("inventory-check")
                original = reopened.get(record.id)
                self.assert_exchange(original, origin)
                self.assertIsNone(original.tls)

            self.record_exchange(origin)

        with closing(Project(self.path, create=False)) as reopened:
            latest, earlier = reopened.history("inventory-check")
            self.assertEqual(earlier.id, record.id)
            self.assertEqual(reopened.get(earlier.id), original)
            self.assert_exchange(reopened.get(latest.id), origin)

    def test_native_and_python_capture_persist_complete_large_messages(self):
        payload = bytes(range(256)) * 600

        class Echo(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with NumericHTTPServer(("127.0.0.1", 0), Echo) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                for engine in ("rust", "python"):
                    with self.capture(origin, http_engine=engine) as (session, port):
                        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                            client.request("POST", f"{origin}/echo", payload)
                            with client.getresponse() as response:
                                self.assertEqual((response.status, response.read()), (200, payload))
                        self.wait_for(lambda: session.status.saved == 1, "The full exchange was not saved")
            finally:
                server.shutdown()
                worker.join()
            with closing(Project(self.path, create=False, read_only=True)) as reader:
                self.assertEqual(len(reader.history()), 2)
                for row in reader.history():
                    for direction in ("request", "response"):
                        first_line, headers, head_complete = reader.get_exchange_message_head(row.id, direction)
                        self.assertTrue(head_complete)
                        self.assertEqual(dict(headers).get("Connection"), "close")
                        self.assertIn("HTTP/1.1", first_line)
                        recovered = bytearray()
                        while len(recovered) < len(payload):
                            part = reader.get_exchange_body_chunk(row.id, direction, len(recovered), 32768)
                            self.assertTrue(part.complete)
                            self.assertTrue(part.data)
                            recovered.extend(part.data)
                        self.assertEqual(recovered, payload)

    def test_request_selected_native_capture_routes_two_owned_services(self):
        from wiresift._native_capture import Listener

        with self.assertRaisesRegex(OSError, "requires a loopback listener"):
            Listener.from_request(0, "192.0.2.1")
        with serve_origin() as first, serve_origin() as other, self.capture(None, http_engine="rust") as (session, port):
            second = other.replace("127.0.0.1", "localhost")
            for origin in (first, second):
                self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
            for method, target, status in (
                ("GET", f"http://localhost:{port}/owned", 403),
                ("GET", "/owned", 400),
                ("CONNECT", "localhost:443", 405),
                ("GET", "https://localhost/owned", 405),
            ):
                with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    client.request(method, target)
                    with client.getresponse() as response:
                        self.assertEqual(response.status, status)
            self.wait_for(lambda: session.status.saved == 2, "Both local origins were not saved")
        self.assertEqual((session.status.saved, session.status.failed), (2, 4))
        with closing(Project(self.path, create=False)) as reopened:
            records = {row.url: row.id for row in reopened.history()}
            self.assertEqual(set(records), {first + REQUEST_PATH, second + REQUEST_PATH})
            for origin in (first, second):
                self.assert_exchange(reopened.get(records[origin + REQUEST_PATH]), origin)

    def test_native_desktop_proxy_uses_project_dns_override_for_http(self):
        with serve_origin() as origin:
            mapped_origin = origin.replace("127.0.0.1", "fixture.invalid")
            network = NetworkSettings(dns_overrides=(DnsOverride("fixture.invalid", "127.0.0.1"),))
            with self.capture(None, http_engine="rust", desktop_proxy=True, network=network) as (session, port):
                self.assertEqual(request_through_proxy(port, mapped_origin), (201, RESPONSE_BODY))
                self.wait_for(lambda: session.status.saved == 1, "The overridden exchange was not saved")
        self.assertEqual((session.status.failed, session.status.skipped), (0, 0))
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            (row,) = reopened.history("fixture.invalid")
            self.assertEqual(row.url, mapped_origin + REQUEST_PATH)
            first_line, headers, complete = reopened.get_exchange_message_head(row.id, "request")
            self.assertTrue(complete)
            self.assertEqual(first_line, f"POST {REQUEST_PATH} HTTP/1.1")
            self.assertIn(("Host", f"fixture.invalid:{origin.rsplit(':', 1)[1]}"), headers)

    def test_stop_drains_completed_exchange_while_another_connection_is_idle(self):
        with serve_origin() as origin, closing(socket.socket()) as idle:
            idle.settimeout(3)
            with self.capture(origin, http_engine="rust") as (session, port):
                idle.connect(("127.0.0.1", port))
                idle.sendall(b"GET /pending")
                self.assertEqual(request_through_proxy(port, origin), (201, RESPONSE_BODY))
            self.assertEqual(session.status.saved, 1)

        with closing(Project(self.path, create=False)) as reopened:
            (record,) = reopened.history()
            self.assert_exchange(reopened.get(record.id), origin)

    def test_native_listener_preserves_legacy_receive_tuple(self):
        from wiresift._native_capture import Listener

        with serve_origin() as origin, ThreadPoolExecutor(max_workers=1) as reader:
            listener = Listener("http", "127.0.0.1", urlsplit(origin).port, 0)
            pending = reader.submit(listener.receive)
            try:
                self.assertEqual(request_through_proxy(listener.port, origin), (201, RESPONSE_BODY))
                record = pending.result(timeout=5)
            finally:
                listener.stop()

        self.assertEqual(len(record), 12)
        self.assertEqual(record[3], origin + REQUEST_PATH)
        self.assertEqual(record[8], RESPONSE_BODY)

    def test_native_client_socket_records_accepted_endpoints_and_persists(self):
        with serve_origin() as origin, self.capture(origin, http_engine="rust") as (session, port):
            before_connect = time.time_ns()
            with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                client.connect()
                self.assertIsNotNone(client.sock)
                client_host, client_port = client.sock.getsockname()
                listener_host, listener_port = client.sock.getpeername()
                client.request("POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY)
                with client.getresponse() as response:
                    self.assertEqual((response.status, response.read()), (201, RESPONSE_BODY))
            self.wait_for(lambda: session.status.saved == 1, "The exchange was not saved")

        with closing(Project(self.path, create=False)) as reopened:
            (record,) = reopened.history()
            exchange = reopened.get(record.id)
            self.assert_exchange(exchange, origin)
            accepted = exchange.client_socket
            self.assertIsInstance(accepted, HttpClientSocket)
            self.assertEqual(accepted.client_endpoint, f"{client_host}:{client_port}")
            self.assertEqual(accepted.listener_endpoint, f"{listener_host}:{listener_port}")
            self.assertLessEqual(before_connect, accepted.accepted_ns)
            self.assertLessEqual(accepted.accepted_ns, exchange.started_ns)

    def test_native_and_python_capture_share_an_encrypted_project(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable:
            self.skipTest("The optional SQLCipher runtime is unavailable")
        self.path = self.directory / "capture.wiresiftx"
        password = "Disposable Rust project — ż"
        Project(self.path, password=password).close()

        with serve_origin() as origin:
            self.record_exchange(origin, http_engine="rust", password=password)
            self.record_exchange(origin, password=password)

        with closing(Project(self.path, create=False, password=password)) as reopened:
            rows = reopened.history("inventory-check")
            self.assertEqual(len(rows), 2)
            for record in rows:
                self.assert_exchange(reopened.get(record.id), origin)
        self.assertNotIn(REQUEST_BODY, self.path.read_bytes())

    @unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic HTTPS fixture")
    def test_verified_native_https_persists_metadata_and_rejects_wrong_identity(self):
        material = local_tls_material(self.directory / "tls")
        with serve_tls_origin(material, SyntheticOrigin) as origin:
            invalid_origin = origin.replace("localhost", "127.0.0.1")
            with self.capture(invalid_origin, http_engine="rust", ca_file=material.ca_pem) as (session, port):
                self.assertEqual(request_through_proxy(port, invalid_origin), (502, b""))
                self.wait_for(lambda: session.status.tls_failed == 1, "The failed handshake was not reported")
            self.assertEqual((session.status.failed, session.status.saved), (1, 0))
            with closing(Project(self.path, create=False)) as reopened:
                self.assertEqual(reopened.history(), [])

            self.record_exchange(origin, http_engine="rust", ca_file=material.ca_pem)

        with closing(Project(self.path, create=False)) as reopened:
            (record,) = reopened.history("inventory-check")
            exchange = reopened.get(record.id)
            self.assert_exchange(exchange, origin)
            tls = exchange.tls
            self.assertIsNotNone(tls)
            self.assertIn(tls.protocol, ("TLSv1.2", "TLSv1.3"))
            self.assertTrue(tls.cipher)
            peer_der = ssl.PEM_cert_to_DER_cert(material.cert_pem.read_text(encoding="ascii"))
            self.assertEqual(tls.peer_sha256, hashlib.sha256(peer_der).hexdigest())
            self.assertIsNotNone(tls.not_after_ns)
            self.assertGreater(tls.not_after_ns, time.time_ns())
