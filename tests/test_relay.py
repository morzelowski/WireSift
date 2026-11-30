"""Exercise TCP directions, limits and half-closes with local sockets."""

import queue
import socket
import threading
import unittest
from unittest.mock import patch

from wiresift.relay import CONNECT_TIMEOUT, PREVIEW_LIMIT, Relay


def _read_to_eof(peer):
    chunks = []
    while chunk := peer.recv(64 * 1024):
        chunks.append(chunk)
    return b"".join(chunks)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.records = queue.Queue()

    def listener(self, host="127.0.0.1", *, listen=True):
        family = socket.AF_INET6 if host == "::1" else socket.AF_INET
        service = socket.socket(family, socket.SOCK_STREAM)
        self.addCleanup(service.close)
        service.bind((host, 0))
        if listen:
            service.listen(2)
            service.settimeout(2)
        return service

    def start_relay(self, service, *, listen_ipv6=False):
        host, port = service.getsockname()[:2]
        endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        relay = Relay(endpoint, self.records.put_nowait, listen_ipv6=listen_ipv6)
        self.addCleanup(relay.stop)
        return relay, relay.start(), endpoint

    def client(self, port, host="127.0.0.1"):
        client = socket.create_connection((host, port), timeout=2)
        self.addCleanup(client.close)
        return client

    def upstream(self, service):
        peer, _ = service.accept()
        self.addCleanup(peer.close)
        peer.settimeout(2)
        return peer

    def test_client_fin_allows_upstream_reply_and_previews_are_bounded(self):
        service = self.listener()
        relay, port, endpoint = self.start_relay(service)
        client = self.client(port)
        upstream = self.upstream(service)
        request = b"\x00\x01\xff\xfe" * (PREVIEW_LIMIT + 50)
        reply = b"\xff\x8c\x00\x01" * (PREVIEW_LIMIT + 78)
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(upstream), request)
        upstream.sendall(reply)
        upstream.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(client), reply)
        record = self.records.get(timeout=2)
        self.assertEqual(record.client_endpoint, f"127.0.0.1:{client.getsockname()[1]}")
        self.assertEqual(record.upstream_endpoint, endpoint)
        self.assertEqual((record.client_bytes, record.upstream_bytes), (len(request), len(reply)))
        self.assertEqual(record.client_preview, request[:PREVIEW_LIMIT])
        self.assertEqual(record.upstream_preview, reply[:PREVIEW_LIMIT])
        self.assertEqual((record.outcome, record.client_eof, record.upstream_eof), ("complete", True, True))
        self.assertGreaterEqual(record.duration_ns, 0)
        self.assertEqual(relay.failed_connections, 0)

    def test_upstream_fin_preserves_local_client_write_direction(self):
        service = self.listener()
        _, port, _ = self.start_relay(service)
        client = self.client(port)
        upstream = self.upstream(service)
        upstream.sendall(b"first synthetic banner\x00")
        upstream.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(client), b"first synthetic banner\x00")
        client.sendall(b"client speaks after receiving EOF")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(upstream), b"client speaks after receiving EOF")
        record = self.records.get(timeout=2)
        self.assertEqual((record.outcome, record.client_eof, record.upstream_eof), ("complete", True, True))

    def test_ipv6_listener_and_destination(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 is unavailable")
        try:
            service = self.listener("::1")
        except OSError as error:
            self.skipTest(f"IPv6 loopback is unavailable: {error}")
        _, port, endpoint = self.start_relay(service, listen_ipv6=True)
        client = self.client(port, "::1")
        upstream = self.upstream(service)
        client.sendall(b"synthetic IPv6")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(upstream), b"synthetic IPv6")
        upstream.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(client), b"")
        record = self.records.get(timeout=2)
        self.assertEqual(record.client_endpoint, f"[::1]:{client.getsockname()[1]}")
        self.assertEqual(record.upstream_endpoint, endpoint)
        self.assertEqual(record.outcome, "complete")

    def test_invalid_destinations_never_start(self):
        for destination in ("", "localhost:80", "192.0.2.1:80", "0.0.0.0:80", "[2001:db8::1]:80",
                            "[::1%1]:80", "::1:80", "[127.0.0.1]:80", "127.0.0.1:000080",
                            "127.0.0.1:0", "127.0.0.1:65536", "http://127.0.0.1:80"):
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                Relay(destination, self.records.put_nowait)

    def test_connect_failure_keeps_an_empty_record_and_counts_failure(self):
        service = self.listener(listen=False)
        relay, port, endpoint = self.start_relay(service)
        # Release the reserved port after the relay has bound its own socket.
        service.close()
        client = self.client(port)
        client.settimeout(CONNECT_TIMEOUT + 2)
        self.assertEqual(_read_to_eof(client), b"")
        record = self.records.get(timeout=2)
        self.assertEqual(record.outcome, "connect_error")
        self.assertEqual(record.upstream_endpoint, endpoint)
        self.assertEqual((record.client_bytes, record.upstream_bytes), (0, 0))
        self.assertEqual((record.client_eof, record.upstream_eof), (False, False))
        self.assertEqual(relay.failed_connections, 1)

    def test_idle_deadline_records_timeout(self):
        service = self.listener()
        with patch("wiresift.relay.IDLE_TIMEOUT", 0.2):
            relay, port, _ = self.start_relay(service)
            client = self.client(port)
            self.upstream(service)
            self.assertEqual(_read_to_eof(client), b"")
            record = self.records.get(timeout=2)
        self.assertEqual(record.outcome, "timeout")
        self.assertEqual(relay.failed_connections, 1)

    def test_absolute_lifetime_ends_connection_before_idle_deadline(self):
        service = self.listener()
        with patch("wiresift.relay.CONNECTION_LIFETIME", 0.2):
            relay, port, _ = self.start_relay(service)
            client = self.client(port)
            self.upstream(service)
            self.assertEqual(_read_to_eof(client), b"")
            record = self.records.get(timeout=2)
        self.assertEqual(record.outcome, "timeout")
        self.assertEqual(relay.failed_connections, 1)

    def test_startup_worker_failure_allows_retry(self):
        service = self.listener()
        relay = Relay(f"127.0.0.1:{service.getsockname()[1]}", self.records.put_nowait)
        self.addCleanup(relay.stop)
        original_start = threading.Thread.start

        def fail_second_worker(thread):
            if thread.name == "WireSift TCP worker 2":
                raise RuntimeError("Synthetic worker startup failure")
            original_start(thread)

        with patch.object(threading.Thread, "start", fail_second_worker), self.assertRaises(OSError):
            relay.start()
        self.assertFalse(any(thread.name == "WireSift TCP worker 1" for thread in threading.enumerate()))
        client = self.client(relay.start())
        upstream = self.upstream(service)
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(upstream), b"")
        upstream.shutdown(socket.SHUT_WR)
        self.assertEqual(_read_to_eof(client), b"")
        self.assertEqual(self.records.get(timeout=2).outcome, "complete")

    def test_worker_limit_counts_drops_and_stop_records_cancellation(self):
        service = self.listener()
        with patch("wiresift.relay.WORKER_LIMIT", 1):
            relay, port, _ = self.start_relay(service)
            client = self.client(port)
            self.upstream(service)
            overflow = self.client(port)
            try:
                self.assertEqual(_read_to_eof(overflow), b"")
            except ConnectionResetError:
                pass
        relay.stop()
        self.assertEqual(_read_to_eof(client), b"")
        self.assertEqual(relay.dropped_connections, 1)
        self.assertEqual(relay.failed_connections, 0)
        self.assertEqual(self.records.get(timeout=2).outcome, "cancelled")
        self.assertTrue(self.records.empty())
