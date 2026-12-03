"""Exercise the local HTTP proxy's verified HTTPS origin with synthetic traffic."""

import hashlib
import os
import queue
import socket
import ssl
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlsplit

from tests.http_fixture import NumericHTTPServer
from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin
from wiresift.proxy import Proxy, TrustAnchorError


_REQUEST = b"synthetic TLS request"
_RESPONSE = b"synthetic TLS response"


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.rfile.read(int(self.headers["Content-Length"])) != _REQUEST:
            self.send_error(400)
            return
        self.send_response_only(201)
        self.send_header("Content-Length", str(len(_RESPONSE)))
        self.send_header("X-Synthetic-Host", self.headers["Host"])
        if isinstance(self.connection, ssl.SSLSocket):
            self.send_header("X-Synthetic-TLS-Protocol", self.connection.version())
            self.send_header("X-Synthetic-TLS-Cipher", self.connection.cipher()[0])
        self.end_headers()
        self.wfile.write(_RESPONSE)


@unittest.skipUnless(openssl_path(), "OpenSSL is required to generate temporary TLS fixtures")
class TlsProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="wiresift-tls-")
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        cls.dns_identity = local_tls_material(cls.directory / "dns")
        cls.ip_identity = local_tls_material(cls.directory / "ip", subject_alt_names="IP:127.0.0.1")

    @contextmanager
    def proxy(self, origin, ca_file=None):
        records = queue.Queue()
        proxy = Proxy(origin, records.put_nowait, ca_file=ca_file)
        port = proxy.start()
        try:
            yield proxy, port, records
        finally:
            proxy.stop()

    def request(self, port, origin, *, target="/sample?q=%C5%BC", method="POST"):
        client = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            headers = {"Host": urlsplit(origin).netloc}
            client.request(method, target, _REQUEST if method == "POST" else None, headers)
            with client.getresponse() as response:
                return response.status, response.getheaders(), response.read()
        finally:
            client.close()

    def test_trusts_explicit_ca_and_keeps_https_url_in_history(self):
        requested_names = queue.Queue()
        peer_der = ssl.PEM_cert_to_DER_cert(self.dns_identity.cert_pem.read_text(encoding="ascii"))
        expected_digest = hashlib.sha256(peer_der).hexdigest()
        end_date = subprocess.check_output(
            [openssl_path(), "x509", "-in", str(self.dns_identity.cert_pem), "-noout", "-enddate"],
            encoding="ascii", timeout=10,
        ).strip().removeprefix("notAfter=")
        expected_expiry = ssl.cert_time_to_seconds(end_date) * 1_000_000_000

        def remember_name(_connection, name, _context):
            requested_names.put_nowait(name)

        with serve_tls_origin(self.dns_identity, _OriginHandler, server_name_callback=remember_name) as origin:
            with self.proxy(origin, self.dns_identity.ca_pem) as (proxy, port, records):
                for target in ("/sample?q=%C5%BC", f"{origin}/sample?q=%C5%BC"):
                    with self.subTest(target=target):
                        status, headers, body = self.request(port, origin, target=target)
                        self.assertEqual((status, body), (201, _RESPONSE))
                        self.assertEqual(dict(headers)["X-Synthetic-Host"], urlsplit(origin).netloc)
                        exchange = records.get(timeout=5)
                        self.assertEqual(exchange.url, f"{origin}/sample?q=%C5%BC")
                        self.assertEqual(exchange.request_preview, _REQUEST)
                        self.assertEqual(exchange.response_preview, _RESPONSE)
                        self.assertIsNotNone(exchange.tls)
                        metadata = exchange.tls
                        self.assertEqual(metadata.protocol, dict(headers)["X-Synthetic-TLS-Protocol"])
                        self.assertEqual(metadata.cipher, dict(headers)["X-Synthetic-TLS-Cipher"])
                        self.assertEqual(metadata.peer_sha256, expected_digest)
                        self.assertEqual(metadata.not_after_ns, expected_expiry)
                        self.assertEqual(requested_names.get(timeout=5), "localhost")
                self.assertEqual(proxy.failed_connections, 0)
                self.assertEqual(proxy.tls_failed_connections, 0)

    def test_bad_expiry_conversion_keeps_verified_transport_metadata(self):
        with serve_tls_origin(self.dns_identity, _OriginHandler) as origin:
            with self.proxy(origin, self.dns_identity.ca_pem) as (_, port, records):
                for conversion in ({"side_effect": ValueError}, {"return_value": 1 << 63}):
                    with self.subTest(conversion=conversion), patch.object(ssl, "cert_time_to_seconds", **conversion):
                        self.assertEqual(self.request(port, origin)[0], 201)
                        exchange = records.get(timeout=5)
                        self.assertIsNotNone(exchange.tls)
                        self.assertIsNone(exchange.tls.not_after_ns)

    def test_plain_http_has_no_verified_transport_metadata(self):
        with NumericHTTPServer(("127.0.0.1", 0), _OriginHandler) as server:
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            worker.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                with self.proxy(origin) as (_, port, records):
                    self.assertEqual(self.request(port, origin)[0], 201)
                    self.assertIsNone(records.get(timeout=5).tls)
            finally:
                server.shutdown()
                worker.join()

    def test_verifies_ip_subject_alternative_name(self):
        requested_names = queue.Queue()

        def remember_name(_connection, name, _context):
            requested_names.put_nowait(name)

        with serve_tls_origin(
            self.ip_identity, _OriginHandler, host="127.0.0.1", server_name_callback=remember_name,
        ) as origin:
            with self.proxy(origin, self.ip_identity.ca_pem) as (proxy, port, records):
                status, _, body = self.request(port, origin)
                self.assertEqual((status, body), (201, _RESPONSE))
                self.assertEqual(records.get(timeout=5).url, f"{origin}/sample?q=%C5%BC")
                self.assertIsNone(requested_names.get(timeout=5))
                self.assertEqual(proxy.tls_failed_connections, 0)

    def test_rejects_unknown_signer_wrong_anchor_and_mismatched_host(self):
        with serve_tls_origin(self.dns_identity, _OriginHandler) as origin:
            cases = (
                (origin, None),
                (origin, self.ip_identity.ca_pem),
                (origin.replace("localhost", "127.0.0.1"), self.dns_identity.ca_pem),
            )
            for url, ca in cases:
                with self.subTest(url=url, custom_ca=ca is not None):
                    with self.proxy(url, ca) as (proxy, port, records):
                        status, headers, body = self.request(port, url)
                        self.assertEqual((status, body), (502, b""))
                        self.assertEqual(dict(headers), {"Connection": "close", "Content-Length": "0"})
                        self.assertTrue(records.empty())
                    self.assertEqual(proxy.failed_connections, 1)
                    self.assertEqual(proxy.tls_failed_connections, 1)

    def test_default_roots_and_no_tls_keylog_even_when_environment_requests_it(self):
        keylog = self.directory / "should-not-exist.log"
        environment = {"SSL_CERT_FILE": str(self.dns_identity.ca_pem), "SSLKEYLOGFILE": str(keylog)}
        with patch.dict(os.environ, environment), serve_tls_origin(self.dns_identity, _OriginHandler) as origin:
            with self.proxy(origin) as (proxy, port, records):
                self.assertEqual(self.request(port, origin)[0], 201)
                self.assertEqual(records.get(timeout=5).status, 201)
                self.assertEqual(proxy.failed_connections, 0)
        self.assertFalse(keylog.exists())

    def test_refuses_connect_and_scheme_mismatch(self):
        with serve_tls_origin(self.dns_identity, _OriginHandler) as origin:
            with self.proxy(origin, self.dns_identity.ca_pem) as (proxy, port, records):
                self.assertEqual(self.request(port, origin, target=urlsplit(origin).netloc, method="CONNECT")[0], 405)
                # A rejected POST leaves its body unread. Windows can reset that socket
                # during close before the client receives the 403 response.
                self.assertEqual(self.request(port, origin, target=origin.replace("https", "http"), method="GET")[0], 403)
                self.assertEqual(proxy.failed_connections, 2)
                self.assertEqual(proxy.tls_failed_connections, 0)
                self.assertTrue(records.empty())

    def test_stop_interrupts_stalled_handshake(self):
        with socket.socket() as stalled:
            stalled.bind(("127.0.0.1", 0))
            stalled.listen(1)
            stalled.settimeout(2)
            origin = f"https://localhost:{stalled.getsockname()[1]}"
            with self.proxy(origin, self.dns_identity.ca_pem) as (proxy, port, records):
                with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
                    request = f"GET / HTTP/1.1\r\nHost: {urlsplit(origin).netloc}\r\n\r\n"
                    client.sendall(request.encode("ascii"))
                    peer, _ = stalled.accept()
                    with peer:
                        peer.settimeout(2)
                        # The peer observed a ClientHello but deliberately sends no handshake response.
                        self.assertTrue(peer.recv(100))
                        proxy.stop()
                        self.assertEqual(client.recv(1), b"")
                        self.assertTrue(records.empty())

    def test_rejects_malformed_or_unreadable_trust_anchor(self):
        bad = self.directory / "unusable.pem"
        bad.write_text("synthetic invalid PEM", encoding="ascii")
        for path in (bad, self.directory / "missing.pem"):
            with self.subTest(path=path.name), self.assertRaises(TrustAnchorError):
                Proxy("https://localhost", lambda _record: None, ca_file=path)
        with self.assertRaises(TrustAnchorError):
            Proxy("http://localhost", lambda _record: None, ca_file=self.dns_identity.ca_pem)

    def test_rejects_non_loopback_and_userinfo(self):
        for origin in ("https://192.0.2.1:8080", "https://example.org", "https://user@localhost"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                Proxy(origin, lambda _record: None)
