"""Exercise the local HTTP proxy with synthetic traffic and real sockets."""

import queue
import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler
from unittest.mock import patch

from tests.http_fixture import NumericHTTPServer
from wiresift.model import BodyChunk, Exchange
from wiresift.proxy import CHUNK_SIZE, HEADER_LIMIT, PREVIEW_LIMIT, Proxy


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/chunked", "/chunked-truncated"):
            self.send_response_only(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close, X-Hop")
            self.send_header("X-Hop", "upstream-only")
            self.end_headers()
            self.wfile.write(b"3\r\nabc\r\n4\r\n\x00xyz\r\n")
            if self.path == "/chunked":
                self.wfile.write(b"0\r\n\r\n")
            return
        if self.path == "/large-headers":
            self.send_response_only(200)
            self.send_header("X-One", "a" * (HEADER_LIMIT // 2))
            self.send_header("X-Two", "a" * (HEADER_LIMIT // 2))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/truncated":
            self.send_response_only(200)
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"short")
            return
        body = self.path.encode("ascii")
        self._reply(body)

    def do_HEAD(self):
        self._reply(b"synthetic metadata")

    def do_POST(self):
        self.server.arrivals.put((self.path, tuple(self.headers.items())))
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if len(body) == int(self.headers["Content-Length"]):
            self._reply(body)

    def _reply(self, body):
        self.send_response_only(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Set-Cookie", "synthetic_a=1")
        self.send_header("Set-Cookie", "synthetic_b=2")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class ProxyTests(unittest.TestCase):
    def setUp(self):
        self.origin = NumericHTTPServer(("127.0.0.1", 0), _OriginHandler)
        self.origin.arrivals = queue.Queue()
        self.origin_url = f"http://127.0.0.1:{self.origin.server_port}"
        self.records = queue.Queue()
        self.proxy = Proxy(self.origin_url, self.records.put_nowait)
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, kwargs={"poll_interval": 0.02})
        self.origin_thread.start()
        self.addCleanup(self.close_origin)
        self.addCleanup(self.proxy.stop)
        self.port = self.proxy.start()

    def close_origin(self):
        self.origin.shutdown()
        self.origin.server_close()
        self.origin_thread.join()

    def request(self, method, path, *, body=None, headers=None):
        client = HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            client.request(method, self.origin_url + path, body=body, headers=headers or {})
            with client.getresponse() as response:
                return response.status, response.getheaders(), response.read()
        finally:
            client.close()

    def test_records_http_exchange_and_preserves_duplicate_headers(self):
        status, headers, body = self.request("GET", "/sample?q=%C5%BC")
        self.assertEqual((status, body), (200, b"/sample?q=%C5%BC"))
        self.assertEqual([value for name, value in headers if name == "Set-Cookie"],
                         ["synthetic_a=1", "synthetic_b=2"])
        exchange = self.records.get(timeout=2)
        self.assertEqual((exchange.method, exchange.url, exchange.status),
                         ("GET", self.origin_url + "/sample?q=%C5%BC", 200))
        self.assertEqual(exchange.response_preview, body)
        self.assertEqual(exchange.response_bytes, len(body))
        self.assertEqual(exchange.request_bytes, 0)
        self.assertGreaterEqual(exchange.duration_ns, 0)

    def test_streams_binary_body_and_bounds_previews(self):
        payload = b"\x00\x01\xff\xfe" * (PREVIEW_LIMIT + 50)
        headers = {"Connection": "X-Hop", "X-Hop": "discard", "Proxy-Authorization": "Synthetic discard"}
        status, _, body = self.request("POST", "/echo", headers=headers, body=payload)
        self.assertEqual((status, body), (200, payload))
        _, request_headers = self.origin.arrivals.get(timeout=2)
        self.assertNotIn("X-Hop", dict(request_headers))
        self.assertNotIn("Proxy-Authorization", dict(request_headers))
        exchange = self.records.get(timeout=2)
        self.assertEqual((exchange.request_bytes, exchange.response_bytes), (len(payload), len(payload)))
        self.assertEqual(exchange.request_preview, payload[:PREVIEW_LIMIT])
        self.assertEqual(exchange.response_preview, payload[:PREVIEW_LIMIT])

    def test_recording_mode_emits_every_body_fragment_with_offsets(self):
        self.proxy.stop()
        events = queue.Queue()
        recording = Proxy(self.origin_url, events.put_nowait, record_bodies=True)
        self.addCleanup(recording.stop)
        self.port = recording.start()
        body = b"\x00\xffsynthetic" * 8000
        status, _, response = self.request("POST", "/echo", body=body)
        self.assertEqual((status, response), (200, body))
        chunks = {"request": [], "response": []}
        while True:
            event = events.get(timeout=2)
            if isinstance(event, Exchange):
                self.assertIsNotNone(event.capture_token)
                break
            self.assertIsInstance(event, BodyChunk)
            chunks[event.direction].append(event)
        for direction in ("request", "response"):
            self.assertEqual([chunk.offset for chunk in chunks[direction]],
                             [sum(len(previous.data) for previous in chunks[direction][:index])
                              for index in range(len(chunks[direction]))])
            self.assertEqual(b"".join(chunk.data for chunk in chunks[direction]), body)

    def test_stop_drains_response_forwarding_before_closing_active_socket(self):
        self.proxy.stop()
        entered, release = threading.Event(), threading.Event()
        events = queue.Queue()

        def record(event):
            if isinstance(event, BodyChunk) and event.direction == "response" and event.offset == 0:
                entered.set()
                release.wait(2)
            events.put_nowait(event)

        recording = Proxy(self.origin_url, record, record_bodies=True)
        self.addCleanup(recording.stop)
        self.port = recording.start()
        body = b"x" * (CHUNK_SIZE * 2)
        with ThreadPoolExecutor(max_workers=1) as clients:
            response = clients.submit(self.request, "POST", "/echo", body=body)
            self.assertTrue(entered.wait(2), "The first response fragment reached the recorder")
            stopping = threading.Thread(target=recording.stop)
            stopping.start()
            try:
                deadline = time.monotonic() + 2
                while not recording._server._closing and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(recording._server._closing)
            finally:
                release.set()
            status, _, received = response.result(timeout=3)
            self.assertEqual((status, received), (200, body))
            stopping.join(3)
            self.assertFalse(stopping.is_alive())
        self.assertTrue(any(isinstance(events.get_nowait(), Exchange) for _ in range(events.qsize())))

    def test_dechunks_response_and_retains_bodyless_head(self):
        status, headers, body = self.request("GET", "/chunked")
        self.assertEqual((status, body), (200, b"abc\x00xyz"))
        self.assertEqual(dict(headers)["Transfer-Encoding"], "chunked")
        self.assertNotIn("X-Hop", dict(headers))
        self.assertEqual(self.records.get(timeout=2).response_preview, body)
        status, headers, body = self.request("HEAD", "/sample")
        self.assertEqual((status, dict(headers)["Content-Length"], body), (200, "18", b""))
        self.assertEqual(self.records.get(timeout=2).response_bytes, 0)

    def test_incomplete_response_is_unrecorded_and_visible_to_client(self):
        for path in ("/truncated", "/chunked-truncated"):
            with self.subTest(path=path), self.assertRaises(IncompleteRead):
                self.request("GET", path)
        self.assertTrue(self.records.empty())
        self.assertEqual(self.proxy.failed_connections, 2)

    def test_refuses_a_different_local_origin(self):
        with NumericHTTPServer(("127.0.0.1", 0), _OriginHandler) as other:
            client = HTTPConnection("127.0.0.1", self.port, timeout=2)
            try:
                client.request("GET", f"http://127.0.0.1:{other.server_port}/")
                with client.getresponse() as response:
                    self.assertEqual(response.status, 403)
            finally:
                client.close()
        self.assertTrue(self.records.empty())
        self.assertEqual(self.proxy.failed_connections, 1)

    def test_origin_requires_loopback_http_and_origin_form(self):
        for value in ("http://192.0.2.1:8080", "ftp://127.0.0.1", "http://127.0.0.1/path",
                      "http://user@127.0.0.1", "http://127.0.0.1:0", "http://localhost?", "http://[::1]:"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Proxy(value, self.records.put_nowait)

    def test_bounds_request_and_response_headers(self):
        headers = {name: "a" * (HEADER_LIMIT // 2) for name in ("X-One", "X-Two")}
        self.assertEqual(self.request("GET", "/sample", headers=headers)[0], 431)
        self.assertEqual(self.request("GET", "/large-headers")[0], 502)
        self.assertTrue(self.records.empty())
        self.assertEqual(self.proxy.failed_connections, 2)

    def restart_with_one_worker(self, queue_timeout=2):
        self.proxy.stop()
        with patch.multiple("wiresift.proxy", WORKER_LIMIT=1, PENDING_LIMIT=1, QUEUE_TIMEOUT=queue_timeout):
            self.port = self.proxy.start()

    def begin_partial_post(self):
        client = HTTPConnection("127.0.0.1", self.port, timeout=2)
        self.addCleanup(client.close)
        client.putrequest("POST", f"{self.origin_url}/echo")
        client.putheader("Content-Length", "1")
        client.endheaders()
        self.origin.arrivals.get(timeout=2)
        return client

    def assert_connection_closed(self, client):
        try:
            self.assertEqual(client.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_queued_connection_runs_when_worker_frees_and_next_connection_is_dropped(self):
        self.restart_with_one_worker()
        first = self.begin_partial_post()
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=2)) as queued:
            queued.request("GET", f"{self.origin_url}/queued")
            with socket.create_connection(("127.0.0.1", self.port), timeout=2) as overflow:
                self.assert_connection_closed(overflow)
            first.send(b"x")
            with first.getresponse() as response:
                self.assertEqual((response.status, response.read()), (200, b"x"))
            with queued.getresponse() as response:
                self.assertEqual((response.status, response.read()), (200, b"/queued"))
        self.assertEqual(self.records.get(timeout=2).url, f"{self.origin_url}/echo")
        self.assertEqual(self.records.get(timeout=2).url, f"{self.origin_url}/queued")
        self.assertEqual(self.proxy.dropped_connections, 1)

    def test_queue_timeout_drops_partial_queued_request(self):
        self.restart_with_one_worker(queue_timeout=0.2)
        first = self.begin_partial_post()
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as queued:
            queued.sendall(b"GET /partial")
            self.assert_connection_closed(queued)
        first.send(b"x")
        with first.getresponse() as response:
            self.assertEqual((response.status, response.read()), (200, b"x"))
        self.assertEqual(self.records.get(timeout=2).url, f"{self.origin_url}/echo")
        self.assertTrue(self.records.empty())
        self.assertEqual(self.proxy.dropped_connections, 1)

    def test_stop_disposes_queued_and_active_partial_requests(self):
        self.restart_with_one_worker()
        first = self.begin_partial_post()
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as queued:
            queued.sendall(b"GET /partial")
            with socket.create_connection(("127.0.0.1", self.port), timeout=2) as overflow:
                self.assert_connection_closed(overflow)
            self.proxy.stop()
            self.assert_connection_closed(first.sock)
            self.assert_connection_closed(queued)
        self.assertTrue(self.records.empty())
        self.assertEqual(self.proxy.dropped_connections, 2)

    def test_worker_startup_failure_allows_retry(self):
        self.proxy.stop()
        original_start = threading.Thread.start

        def start_worker(thread):
            if thread.name == "WireSift HTTP worker 2":
                raise RuntimeError("Synthetic worker startup failure")
            original_start(thread)

        with patch.object(threading.Thread, "start", start_worker), self.assertRaises(OSError):
            self.proxy.start()
        self.assertFalse(any(thread.name == "WireSift HTTP worker 1" for thread in threading.enumerate()))
        self.port = self.proxy.start()
        self.assertEqual(self.request("GET", "/sample")[0], 200)
        self.assertEqual(self.records.get(timeout=2).url, f"{self.origin_url}/sample")

    def test_absolute_lifetime_ends_partial_request(self):
        self.proxy.stop()
        with patch("wiresift.proxy.CONNECTION_LIFETIME", 0.2):
            self.port = self.proxy.start()
            with socket.create_connection(("127.0.0.1", self.port), timeout=2) as client:
                client.sendall(b"GET /partial")
                self.assertEqual(client.recv(1), b"")
        self.assertTrue(self.records.empty())
