"""Exercise the optional Rust listener through the shared project writer."""

import hashlib
import os
import socket
import ssl
import time
import unittest
from contextlib import closing, contextmanager
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.http_fixture import (
    REQUEST_BODY,
    REQUEST_PATH,
    RESPONSE_BODY,
    SyntheticOrigin,
    request_through_proxy,
    serve_origin,
)
from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin
from wiresift.capture import CaptureSession
from wiresift.project import Project, ProjectEncryptionUnavailable
from wiresift.project_cipher import require_sqlcipher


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
