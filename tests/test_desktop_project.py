"""Exercise the local HTML workspace bridge with disposable projects."""

from base64 import b64decode
from contextlib import closing
from dataclasses import replace
import errno
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from ipaddress import IPv6Address, ip_address
import json
import os
from pathlib import Path
import select
import socket
import ssl
import sqlite3
import stat
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from tests.test_project import EXCHANGE
from tests.http_fixture import NumericHTTPServer
from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin
from wiresift import project_cipher
from wiresift.diagnostics import DiagnosticDetail, DiagnosticRecord, Event
from wiresift.desktop_project import (
    _REPLY_BYTES, annotate_project, ca_action_project, create_project, read_project, replay_project,
    save_listener_settings_project,
    save_organizer_project, save_scope_project, save_workbench_project,
)
from wiresift.listener_settings import (
    DEFAULT_LISTENER_SETTINGS, NEW_PROJECT_LISTENER_SETTINGS, DNS_OVERRIDE_LIMIT, LISTENER_SETTINGS_BYTES,
    UPSTREAM_RULE_LIMIT, DnsOverride, NetworkSettings, UpstreamRule, encode_listener_settings,
    listener_network_settings, selected_upstream,
)
from wiresift.model import Annotation, BodyChunk, ImportedHarExchange
from wiresift.project import (
    APPLICATION_ID, NOTE_LIMIT, SCHEMA_VERSION, WORKBENCH_SNAPSHOT_LIMIT, Project, closed_project_signature,
    save_closed_har_import,
)
from wiresift.project_copy import create_encrypted_copy
from wiresift.project_file import publish_project
from wiresift.resource_map import HTTP_RESOURCE_PAGE_SIZE, SCOPE_DOCUMENT_BYTES


class _ReplayOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        records = getattr(self.server, "records", None)
        if records is not None:
            records.append((self.requestline, tuple(self.headers.items()), self.rfile.read(length)))
        else:
            self.rfile.read(length)
        body = b"edited response"
        self.send_response(201)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class _ReplayConnectGateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        self.server.records.append(self.path)
        if self.path in getattr(self.server, "reject", ()):
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with closing(HTTPConnection("127.0.0.1", self.server.target_port, timeout=5)) as origin:
            target = urlsplit(self.path)
            origin.putrequest("POST", target.path + (f"?{target.query}" if target.query else ""),
                              skip_host=True, skip_accept_encoding=True)
            origin.putheader("Host", target.netloc)
            for name, value in self.headers.items():
                if name.lower() != "host":
                    origin.putheader(name, value)
            origin.endheaders(body)
            with closing(origin.getresponse()) as response:
                content = response.read()
                self.send_response_only(response.status, response.reason)
                for name, value in response.getheaders():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(content)

    def do_CONNECT(self) -> None:
        self.server.records.append(self.path)
        self.server.connect_headers.append(self.headers.get("Host"))
        if self.path in getattr(self.server, "reject", ()):
            self.connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        with socket.create_connection(("127.0.0.1", self.server.target_port), timeout=5) as target:
            self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            sockets = (self.connection, target)
            while True:
                readable, _, _ = select.select(sockets, (), (), 5)
                if not readable:
                    return
                for source in readable:
                    try:
                        data = source.recv(8192)
                    except ConnectionResetError:
                        return
                    if not data:
                        return
                    destination = target if source is self.connection else self.connection
                    destination.sendall(data)

    def log_message(self, *_: object) -> None:
        pass


class DesktopProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "Inventory współpraca.wiresift"

    def test_diagnostics_follow_approved_project_and_stale_stamp(self) -> None:
        other = self.path.with_name("other.wiresift")
        record = DiagnosticRecord(
            "2026-12-03T08:15:00.000Z", Event.PROXY_NETWORK_FAILED,
            "11111111-1111-1111-1111-111111111111",
            detail=DiagnosticDetail("proxy_network_failed", "response_body_write", "fixture.test", "client_disconnected"),
        )
        with closing(Project(self.path)) as writer:
            writer.append_diagnostic(record)
        first_stamp = ":".join(map(str, closed_project_signature(self.path)))
        with closing(Project(other)):
            pass
        second_stamp = ":".join(map(str, closed_project_signature(other)))
        command = {"action": "diagnostics"}
        self.assertEqual(read_project(self.path, command), {"ok": False, "error": "invalid_request"})
        self.assertEqual(read_project(other, command, expected_stamp=second_stamp), {"ok": True, "events": []})
        self.assertEqual(read_project(self.path, command, expected_stamp="stale"),
                         {"ok": False, "error": "project_changed"})
        self.assertEqual(read_project(self.path, command, expected_stamp=first_stamp), {"ok": True, "events": [{
            "timeUtc": record.time_utc, "event": record.event.value, "module": "proxy", "severity": "warning",
            "session": record.session, "count": "1", "detail": {
                "code": "proxy_network_failed", "stage": "response_body_write", "host": "fixture.test",
                "reason": "client_disconnected",
            },
        }]})
        self.assertEqual(set(self.path.parent.iterdir()), {self.path, other})

    def test_open_migrates_v10_before_diagnostics_read(self) -> None:
        with closing(Project(self.path)) as project:
            project._db.execute("DROP TABLE diagnostic_events")
            project._db.execute("PRAGMA user_version = 10")
        opened = read_project(self.path, {"action": "open"})
        self.assertTrue(opened["ok"], opened)
        self.assertEqual(read_project(self.path, {"action": "diagnostics"}, expected_stamp=opened["_projectStamp"]),
                         {"ok": True, "events": []})
        with closing(Project(self.path, create=False, read_only=True)) as project:
            self.assertEqual(project._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_encrypted_diagnostics_remain_inside_project_after_v10_migration(self) -> None:
        self.require_cipher()
        encrypted = self.path.with_suffix(".wiresiftx")
        password = "synthetic diagnostics passphrase"
        with closing(Project(encrypted, password=password)) as project:
            project._db.execute("DROP TABLE diagnostic_events")
            project._db.execute("PRAGMA user_version = 10")
        opened = read_project(encrypted, {"action": "open", "_passphrase": password})
        self.assertTrue(opened["ok"], opened)
        record = DiagnosticRecord("2026-12-03T08:15:00.000Z", Event.PROXY_NETWORK_FAILED,
                                  detail=DiagnosticDetail(reason="client_disconnected", host="private.fixture.test"))
        with closing(Project(encrypted, create=False, password=password)) as project:
            project.append_diagnostic(record)
        stamp = ":".join(map(str, closed_project_signature(encrypted)))
        rows = read_project(encrypted, {"action": "diagnostics", "_passphrase": password}, expected_stamp=stamp)
        self.assertTrue(rows["ok"], rows)
        self.assertEqual(rows["events"][0]["detail"]["host"], "private.fixture.test")
        self.assertNotIn(b"private.fixture.test", encrypted.read_bytes())
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])

    def test_message_head_and_chunk_read_full_recorded_body(self) -> None:
        body = bytes(range(256)) * 300
        token = "fedcba9876543210fedcba9876543210"
        headers = tuple((f"X-Item-{index}", str(index)) for index in range(25))
        fixture = replace(EXCHANGE, response_headers=headers, response_preview=body[:16 * 1024],
                          response_bytes=len(body), capture_token=token,
                          response_first_line="HTTP/1.1 203 Synthetic")
        with closing(Project(self.path)) as writer:
            for offset in range(0, len(body), 64 * 1024):
                writer.append_body_chunk(BodyChunk(token, "response", offset, body[offset:offset + 64 * 1024]))
            identifier = str(writer.append(fixture))
        preview = read_project(self.path, {"action": "message", "id": identifier})
        self.assertEqual(preview["response"]["bodyAvailableBytes"], len(body))
        self.assertTrue(preview["response"]["bodyComplete"])
        head = read_project(self.path, {"action": "messageHead", "id": identifier, "side": "response"})
        self.assertTrue(head["headComplete"])
        self.assertEqual(head["firstLine"], "HTTP/1.1 203 Synthetic")
        self.assertEqual(len(head["headers"]), len(headers))
        self.assertEqual(head["headers"][-1], {"name": "X-Item-24", "value": "24"})
        rebuilt = bytearray()
        while len(rebuilt) < len(body):
            response = read_project(self.path, {"action": "messageChunk", "id": identifier,
                                                "side": "response", "offset": len(rebuilt), "limit": 32 * 1024})
            self.assertTrue(response["complete"])
            rebuilt.extend(b64decode(response["bodyBase64"], validate=True))
            self.assertEqual(response["nextOffset"], len(rebuilt))
        self.assertEqual(rebuilt, body)
        self.assertEqual(read_project(self.path, {"action": "messageChunk", "id": identifier,
                                                      "side": "response", "offset": 0, "limit": 32769})["error"],
                         "invalid_request")
        self.assertEqual(read_project(self.path, {"action": "messageChunk", "id": identifier,
                                                      "side": "response", "offset": len(body) + 1,
                                                      "limit": 1})["error"], "invalid_request")

    def test_legacy_message_head_and_body_report_missing_capture_bytes(self) -> None:
        with closing(Project(self.path)) as writer:
            identifier = str(writer.append(EXCHANGE))
        head = read_project(self.path, {"action": "messageHead", "id": identifier, "side": "response"})
        self.assertEqual(head["firstLine"], "HTTP 203")
        self.assertFalse(head["headComplete"])
        message = read_project(self.path, {"action": "message", "id": identifier})
        self.assertEqual((message["response"]["bodyAvailableBytes"], message["response"]["bodyBytes"]),
                         (len(EXCHANGE.response_preview), EXCHANGE.response_bytes))
        self.assertFalse(message["response"]["bodyComplete"])

    def test_message_head_keeps_all_valid_large_headers_after_json_escaping(self) -> None:
        value = "\\" * (32 * 1024)
        fixture = replace(EXCHANGE, response_headers=(("X-Large", value),),
                          response_first_line="HTTP/1.1 203 Synthetic")
        with closing(Project(self.path)) as writer:
            identifier = str(writer.append(fixture))
        head = read_project(self.path, {"action": "messageHead", "id": identifier, "side": "response"})
        self.assertTrue(head["headComplete"])
        self.assertEqual(head["headers"], [{"name": "X-Large", "value": value}])

    def replay_origin(self, handler: type[BaseHTTPRequestHandler] = _ReplayOrigin) -> NumericHTTPServer:
        origin = NumericHTTPServer(("127.0.0.1", 0), handler)
        origin.records = []
        origin.connect_headers = []
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(origin.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(origin.shutdown)
        return origin

    @staticmethod
    def replay_dns(names: dict[str, str | tuple[str, ...]]):
        original = socket.getaddrinfo

        def resolve(host, port, *args, **kwargs):
            if host in names:
                addresses = names[host]
                if isinstance(addresses, str):
                    addresses = (addresses,)
                answers = []
                for address in addresses:
                    ipv6 = isinstance(ip_address(address), IPv6Address)
                    answers.append((socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM,
                                    socket.IPPROTO_TCP, "", (address, port, 0, 0) if ipv6 else (address, port)))
                return answers
            return original(host, port, *args, **kwargs)

        return patch("wiresift.desktop_project.socket.getaddrinfo", side_effect=resolve)

    def invoke_create(self, command):
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-create", str(self.path)],
            input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertNotIn(os.fsencode(self.path.parent), result.stdout)
        return json.loads(result.stdout)

    def test_request_preview_marks_a_clipped_method_or_target(self) -> None:
        short = "http://127.0.0.1/fixture"
        urls = [short + "/" + "x" * length for length in (1200, 9000)]
        complete = replace(EXCHANGE, response_bytes=len(EXCHANGE.response_preview))
        fixtures = [replace(complete, url=short, method="X" * 81)]
        fixtures.extend(replace(complete, url=url + suffix) for url in urls for suffix in ("a", "b"))
        with closing(Project(self.path)) as writer:
            ids = [writer.append(exchange) for exchange in fixtures]
        messages = [read_project(self.path, {"action": "message", "id": str(record)}) for record in ids]

        for message in messages:
            self.assertTrue(message["request"]["previewTruncated"])
            self.assertFalse(message["response"]["previewTruncated"])
        for left, right in ((messages[1], messages[2]), (messages[3], messages[4])):
            for mode in ("raw", "hex"):
                self.assertEqual(left["request"][mode], right["request"][mode])

    def test_message_search_matches_literal_recorded_parts_and_reports_partial_sources(self) -> None:
        fixture = replace(
            EXCHANGE, request_headers=(("X-Test", "Straße[.]"),), request_preview=b"\xffSTRASSE[.]",
            request_bytes=11, response_headers=(("X-Other", "STRAßE[.]"),),
            response_preview="Straße[.]\ufffd".encode(), response_bytes=50,
        )
        with closing(Project(self.path)) as writer:
            original_id = writer.append(fixture)
            writer.save_annotation(original_id, Annotation("straße[.]: review", bookmarked=True))
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        archive = ImportedHarExchange(replace(fixture, response_preview=b"", response_bytes=0), 1, True, False)
        imported_stamp, _, _ = save_closed_har_import(self.path, "a" * 64, "Fixture.har", [archive], expected_stamp=stamp)
        stamp = ":".join(map(str, imported_stamp))
        original = self.path.read_bytes()
        command = {"action": "searchMessages", "query": "strasse[.]", "location": "all", "caseSensitive": False,
                   "scopeOnly": False}
        actual = read_project(self.path, command, expected_stamp=stamp)
        self.assertEqual(actual, {
            "ok": True, "scanned": 2, "incomplete": 2, "nextBefore": None, "rows": [
                {"id": "2", "method": fixture.method, "url": fixture.url, "status": fixture.status,
                 "fields": ["requestHeaders", "requestBody", "responseHeaders"]},
                {"id": str(original_id), "method": fixture.method, "url": fixture.url, "status": fixture.status,
                 "fields": ["requestHeaders", "requestBody", "responseHeaders", "responseBody", "notes"]},
            ],
        })
        strict = read_project(self.path, dict(command, location="requestBody", caseSensitive=True), expected_stamp=stamp)
        self.assertEqual(strict, {"ok": True, "rows": [], "nextBefore": None, "scanned": 2, "incomplete": 1})
        replacement = read_project(self.path, dict(command, query="\ufffd"), expected_stamp=stamp)
        self.assertEqual([(row["id"], row["fields"]) for row in replacement["rows"]], [(str(original_id), ["responseBody"])])
        notes = read_project(self.path, dict(command, location="notes"), expected_stamp=stamp)
        self.assertEqual(notes["incomplete"], 0)
        self.assertEqual([row["fields"] for row in notes["rows"]], [["notes"]])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_message_search_paginates_matches_and_advances_through_sparse_scope(self) -> None:
        fixture = replace(EXCHANGE, url="https://in.example.test/", request_headers=(("X-Test", "fixture"),))
        with closing(Project(self.path)) as writer:
            writer.append_http_batch([fixture] * 51 + [replace(fixture, url="https://out.example.test/")] * 200)
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        scope = json.dumps({"version": 1, "rules": [
            {"kind": "include", "prefix": "in.example.test", "subdomains": False, "enabled": True},
        ]})
        saved = save_scope_project(self.path, {"action": "scopeSave", "scope": scope}, expected_stamp=stamp)
        stamp = saved["_projectStamp"]
        command = {"action": "searchMessages", "query": "fixture", "location": "requestHeaders", "caseSensitive": True,
                   "scopeOnly": True}
        empty_page = read_project(self.path, command, expected_stamp=stamp)
        self.assertEqual(empty_page, {"ok": True, "rows": [], "nextBefore": "52", "scanned": 200, "incomplete": 0})
        match_page = read_project(self.path, dict(command, before=empty_page["nextBefore"]), expected_stamp=stamp)
        self.assertEqual([row["id"] for row in match_page["rows"]], list(map(str, range(51, 1, -1))))
        self.assertEqual((match_page["scanned"], match_page["nextBefore"], match_page["incomplete"]), (50, "2", 0))
        final_page = read_project(self.path, dict(command, before=match_page["nextBefore"]), expected_stamp=stamp)
        self.assertEqual([row["id"] for row in final_page["rows"]], ["1"])
        self.assertEqual((final_page["scanned"], final_page["nextBefore"]), (1, None))

    def test_message_search_preserves_matches_from_other_areas_of_a_partial_record(self) -> None:
        fixture = replace(EXCHANGE, response_headers=(("X-Test", "fixture"),))
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(fixture)
            writer.save_annotation(exchange_id, Annotation("fixture", bookmarked=False))
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("UPDATE exchanges SET request_headers = ? WHERE id = ?", ('{"fixture":"malformed"}', exchange_id))
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        command = {"action": "searchMessages", "query": "fixture", "location": "all", "caseSensitive": True,
                   "scopeOnly": False}
        result = read_project(self.path, command, expected_stamp=stamp)
        self.assertEqual(result["incomplete"], 1)
        self.assertEqual([(row["id"], row["fields"]) for row in result["rows"]], [(str(exchange_id), ["responseHeaders", "notes"])])
        notes = read_project(self.path, dict(command, location="notes"), expected_stamp=stamp)
        self.assertEqual(notes["incomplete"], 0)
        self.assertEqual([row["fields"] for row in notes["rows"]], [["notes"]])

    def test_message_search_bounds_headers_notes_and_retains_matches_with_empty_summaries(self) -> None:
        oversize = "fixture" + "x" * (512 * 1024)
        fixture = replace(EXCHANGE, request_headers=(("X-Test", oversize),), response_headers=(("X-Test", "fixture"),))
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(fixture)
            writer.save_annotation(exchange_id, Annotation("fixture", bookmarked=False))
            without_url = writer.append(replace(fixture, url=""))
            without_method = writer.append(replace(fixture, method=""))
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("UPDATE exchange_annotations SET note = ? WHERE exchange_id = ?", (oversize, exchange_id))
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        command = {"action": "searchMessages", "query": "fixture", "location": "all", "caseSensitive": True,
                   "scopeOnly": False}
        self.assertEqual(read_project(self.path, command, expected_stamp=stamp), {
            "ok": True, "scanned": 3, "incomplete": 3, "nextBefore": None, "rows": [
                {"id": str(without_method), "method": "", "url": fixture.url,
                 "status": fixture.status, "fields": ["responseHeaders"]},
                {"id": str(without_url), "method": fixture.method, "url": "",
                 "status": fixture.status, "fields": ["responseHeaders"]},
                {"id": str(exchange_id), "method": fixture.method, "url": fixture.url,
                 "status": fixture.status, "fields": ["responseHeaders"]},
            ],
        })

    def test_message_search_requires_a_stamp_and_validates_the_request(self) -> None:
        with closing(Project(self.path)):
            pass
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        command = {"action": "searchMessages", "query": "ż" * 128, "location": "all", "caseSensitive": True,
                   "scopeOnly": False}
        invalid = {"ok": False, "error": "invalid_request"}
        self.assertEqual(read_project(self.path, command), invalid)
        self.assertEqual(read_project(self.path, command, expected_stamp="unsaved"), {"ok": False, "error": "project_changed"})
        self.assertTrue(read_project(self.path, command, expected_stamp=stamp)["ok"])
        for update in ({"query": "ż" * 129}, {"query": " \t"}, {"query": "\u0000"}, {"query": "\ud800"},
                       {"location": []}, {"caseSensitive": 0}, {"scopeOnly": 1}, {"before": None},
                       {"before": "01"}, {"before": str(2**63)}, {"path": "synthetic"}):
            with self.subTest(update=update):
                self.assertEqual(read_project(self.path, command | update, expected_stamp=stamp), invalid)
        output = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path), stamp],
            input=(json.dumps(command)[:-1] + ', "query":"synthetic"}').encode(),
            capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(json.loads(output.stdout), invalid)

    def test_create_cli_publishes_an_empty_project_with_a_stable_stamp(self) -> None:
        self.assertEqual(self.invoke_create({"action": "create", "path": str(self.path)}),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(list(self.path.parent.iterdir()), [])
        created = self.invoke_create({"action": "create"})
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        self.assertEqual(created, {
            "ok": True, "project": self.path.name, "rows": [], "nextBefore": None, "_projectStamp": stamp,
        })
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(read_project(self.path, {"action": "open"}), created)
        self.assertEqual(read_project(self.path, {"action": "history"}, expected_stamp=stamp)["rows"], [])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

        with closing(Project(self.path, create=False)) as writer:
            self.assertEqual(writer._db.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
            self.assertEqual(writer._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(writer.history(), [])
            exchange_id = writer.append(EXCHANGE)
        self.assertEqual(read_project(self.path, {"action": "history"}, expected_stamp=stamp),
                         {"ok": False, "error": "project_changed"})
        reopened = read_project(self.path, {"action": "open"})
        self.assertEqual([row["id"] for row in reopened["rows"]], [str(exchange_id)])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_preserves_existing_destination_and_stale_sidecars(self) -> None:
        marker = b"synthetic existing project file"
        for suffix in ("", "-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                occupied = self.path.with_name(self.path.name + suffix)
                occupied.write_bytes(marker)
                self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
                self.assertEqual(occupied.read_bytes(), marker)
                self.assertEqual(list(self.path.parent.iterdir()), [occupied])
                occupied.unlink()
        if os.name == "posix":
            target = self.path.with_stem("missing")
            self.path.symlink_to(target)
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
            self.assertEqual(self.path.readlink(), target)
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_preserves_a_file_claimed_at_publication(self) -> None:
        marker = b"synthetic competing destination"

        def claim_destination(stage, destination):
            destination.write_bytes(marker)
            publish_project(stage, destination)

        with patch("wiresift.desktop_project.publish_project", side_effect=claim_destination) as publication:
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_exists"})
            publication.assert_called_once()
        self.assertEqual(self.path.read_bytes(), marker)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_create_cleans_staging_on_initialization_or_file_sync_failure(self) -> None:
        for target in ("wiresift.project.Project._initialize", "wiresift.desktop_project.os.fsync"):
            with self.subTest(target=target), patch(target, side_effect=OSError(errno.ENOSPC, "synthetic write failure")):
                self.assertEqual(create_project(self.path), {"ok": False, "error": "project_create_failed"})
                self.assertEqual(list(self.path.parent.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires directory fsync publication")
    def test_create_keeps_a_reopenable_project_when_directory_sync_fails(self) -> None:
        sync = os.fsync

        def fail_on_directory(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EIO, "synthetic directory sync failure")
            sync(descriptor)

        with patch("wiresift.project_file.os.fsync", side_effect=fail_on_directory):
            self.assertEqual(create_project(self.path), {"ok": False, "error": "project_created_unavailable"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        reopened = read_project(self.path, {"action": "open"})
        self.assertTrue(reopened["ok"])
        self.assertEqual(reopened["rows"], [])
        with closing(Project(self.path, create=False)) as writer:
            self.assertEqual(writer.history(), [])

    def _invoke_annotation(self, path: Path, stamp: str, command: dict) -> dict:
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-annotate", str(path), stamp],
            input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=8,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertNotIn(os.fsencode(path.parent), result.stdout)
        self.assertNotIn(b"secret annotation fixture", result.stdout)
        return json.loads(result.stdout)

    def test_annotation_cli_updates_existing_exchange_and_returns_fresh_stamp(self) -> None:
        with closing(Project(self.path)) as writer:
            other = writer.append(EXCHANGE)
            exchange_id = writer.append(EXCHANGE)
            writer.save_annotation(other, Annotation("Retained annotation", True))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        query = {"action": "message", "id": str(exchange_id)}
        self.assertEqual(read_project(self.path, query, expected_stamp=stamp)["annotation"],
                         {"note": "", "bookmarked": False})
        note = "  Review żółć 🧪\r\n<note>  "
        request = {"action": "annotate", "id": str(exchange_id), "note": note, "bookmarked": True}
        result = self._invoke_annotation(self.path, stamp, request)
        self.assertTrue(result["ok"], result)
        fresh = result.pop("_projectStamp")
        self.assertEqual(fresh, ":".join(map(str, closed_project_signature(self.path))))
        self.assertNotEqual(fresh, stamp)
        self.assertEqual(result, {"ok": True, "id": str(exchange_id), "annotation": {"note": note, "bookmarked": True}})
        self.assertEqual(read_project(self.path, query, expected_stamp=fresh)["annotation"], result["annotation"])
        self.assertTrue(read_project(self.path, {"action": "history"}, expected_stamp=fresh)["rows"][0]["bookmarked"])
        self.assertEqual(self._invoke_annotation(self.path, stamp, request), {"ok": False, "error": "project_changed"})
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation(note, True))
            self.assertEqual(reopened.annotation(other), Annotation("Retained annotation", True))
            self.assertEqual(reopened.get(exchange_id), EXCHANGE)
        cleared = self._invoke_annotation(self.path, fresh, dict(request, note="", bookmarked=False))
        self.assertEqual(cleared["annotation"], {"note": "", "bookmarked": False})
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation())
            self.assertEqual(reopened.annotation(other), Annotation("Retained annotation", True))
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_annotation_cli_refuses_busy_writer_and_replaced_file(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        request = {"action": "annotate", "id": str(exchange_id), "note": "Draft note", "bookmarked": True}
        with closing(Project(self.path, create=False)) as writer:
            writer._db.execute("BEGIN IMMEDIATE")
            try:
                self.assertEqual(self._invoke_annotation(self.path, stamp, request),
                                 {"ok": False, "error": "project_busy"})
            finally:
                writer._db.rollback()
            self.assertEqual(writer.annotation(exchange_id), Annotation())
        replacement = self.path.with_stem("Replacement")
        with closing(Project(replacement)) as writer:
            writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Retained replacement", False))
        replacement.replace(self.path)
        before = self.path.read_bytes()
        self.assertEqual(self._invoke_annotation(self.path, stamp, request), {"ok": False, "error": "project_changed"})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    @unittest.skipUnless(os.name == "posix", "Exercise a rename while the original file descriptor is open")
    def test_annotation_detects_a_replacement_after_opening_connection(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        replacement = self.path.with_stem("Replacement")
        with closing(Project(replacement)) as writer:
            writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Retained replacement", False))
        original_connection = sqlite3.connect
        replacement_content = replacement.read_bytes()

        def open_before_replacement(*args, **kwargs):
            connection = original_connection(*args, **kwargs)
            replacement.replace(self.path)
            return connection

        with patch("wiresift.project.sqlite3.connect", side_effect=open_before_replacement):
            result = annotate_project(self.path, {
                "action": "annotate", "id": str(exchange_id), "note": "Uncommitted note", "bookmarked": True,
            }, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        self.assertEqual(self.path.read_bytes(), replacement_content)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_annotation_cli_refuses_malformed_input_and_preserves_existing_note(self) -> None:
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
            writer.save_annotation(exchange_id, Annotation("Preserve me", True))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        command = {"action": "annotate", "id": str(exchange_id), "note": "List", "bookmarked": False}
        before = self.path.read_bytes()
        for fields in ({"bookmarked": 1}, {"bookmarked": "false"}, {"id": "01"}, {"note": None},
                       {"note": "\0"}, {"note": "\ud800"}, {"note": "🧪" * (NOTE_LIMIT + 1)},
                       {"path": str(self.path)}, {"_passphrase": "forbidden"}):
            with self.subTest(fields=tuple(fields)):
                self.assertEqual(self._invoke_annotation(self.path, stamp, command | fields),
                                 {"ok": False, "error": "invalid_request"})
        self.assertFalse(self._invoke_annotation(self.path, stamp, dict(command, id="9223372036854775807"))["ok"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_invalid_stored_note_remains_read_only_and_message_stays_visible(self) -> None:
        stored = "n" * (NOTE_LIMIT + 1)
        with closing(Project(self.path)) as writer:
            exchange_id = writer.append(EXCHANGE)
            with writer._db:
                writer._db.execute("INSERT INTO exchange_annotations VALUES (?, ?, 1)", (exchange_id, stored))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        message = read_project(self.path, {"action": "message", "id": str(exchange_id)}, expected_stamp=stamp)
        self.assertTrue(message["ok"])
        self.assertIsNone(message["annotation"])
        self.assertTrue(message["response"]["raw"])
        before = self.path.read_bytes()
        result = self._invoke_annotation(self.path, stamp, {
            "action": "annotate", "id": str(exchange_id), "note": "", "bookmarked": False,
        })
        self.assertEqual(result, {"ok": False, "error": "annotation_save_failed"})
        self.assertEqual(self.path.read_bytes(), before)

    def test_annotation_refuses_unexpected_schema_effects(self) -> None:
        fixtures = (
            ("trigger", ("""CREATE TRIGGER annotation_test AFTER INSERT ON exchange_annotations BEGIN
                                 SELECT 1;
                             END""",)),
            ("extra-column", ("ALTER TABLE exchange_annotations ADD COLUMN phase TEXT DEFAULT 'review'",)),
            ("extra-index", ("CREATE INDEX annotation_note_test ON exchange_annotations(note)",)),
            ("different-predicate", (
                "DROP INDEX bookmarked_exchanges",
                "CREATE INDEX bookmarked_exchanges ON exchange_annotations(exchange_id) WHERE bookmarked = 0",
            )),
        )
        for name, statements in fixtures:
            with self.subTest(name=name):
                path = self.path.with_stem(name)
                with closing(Project(path)) as writer:
                    exchange_id = writer.append(EXCHANGE)
                    with writer._db:
                        for statement in statements:
                            writer._db.execute(statement)
                stamp = read_project(path, {"action": "open"})["_projectStamp"]
                before = path.read_bytes()
                result = self._invoke_annotation(path, stamp, {
                    "action": "annotate", "id": str(exchange_id), "note": "Test annotation", "bookmarked": True,
                })
                self.assertEqual(result, {"ok": False, "error": "annotation_save_failed"})
                self.assertEqual(path.read_bytes(), before)

    def test_annotation_cli_preserves_encryption_and_accepts_expanded_private_input(self) -> None:
        self.require_cipher()
        path = self.path.with_suffix(".wiresiftx")
        label = "  secret annotation fixture 🧪 "
        password = label + "\x01" * (1024 - len(label.encode("utf-8")))
        secret = {"_passphrase": password}
        with closing(Project(path, password=password)) as writer:
            exchange_id = writer.append(EXCHANGE)
        stamp = read_project(path, {"action": "open", **secret})["_projectStamp"]
        label = "  Synthetic annotated observation żółć 🧪\r\n"
        note = label + "\x01" * (NOTE_LIMIT - len(label))
        command = {"action": "annotate", "id": str(exchange_id), "note": note, "bookmarked": True}
        before = path.read_bytes()
        self.assertEqual(self._invoke_annotation(path, stamp, dict(command, _passphrase=password.strip())),
                         {"ok": False, "error": "unlock_failed"})
        self.assertEqual(path.read_bytes(), before)
        result = self._invoke_annotation(path, stamp, command | secret)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["annotation"], {"note": note, "bookmarked": True})
        self.assertNotIn(label.encode("utf-8"), path.read_bytes())
        self.assertFalse(path.read_bytes().startswith(b"SQLite format 3\0"))
        with closing(Project(path, create=False, read_only=True, password=password)) as reopened:
            self.assertEqual(reopened.annotation(exchange_id), Annotation(note, True))
        self.assertEqual(list(self.path.parent.iterdir()), [path])

    def test_workbench_round_trips_the_maximum_snapshot_between_helper_processes(self) -> None:
        opened = create_project(self.path)
        stamp = opened["_projectStamp"]
        before = self.path.read_bytes()
        load = {"action": "workbenchLoad"}
        self.assertEqual(read_project(self.path, load, expected_stamp=stamp), {"ok": True, "snapshot": ""})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(read_project(self.path, load), {"ok": False, "error": "invalid_request"})

        prefix, suffix = '{"version":1,"active":"1","drafts":[{"id":"1","name":"Żółć","body":"', '"}]}'
        pairs, remainder = divmod(WORKBENCH_SNAPSHOT_LIMIT - len((prefix + suffix).encode()), 2)
        snapshot = prefix + "\\\\" * pairs + "x" * remainder + suffix
        save = {"action": "workbenchSave", "snapshot": snapshot}

        def invoke(mode: str, message: dict, approved_stamp: str) -> dict:
            result = subprocess.run(
                [sys.executable, "-m", "wiresift.desktop_project", mode, str(self.path), approved_stamp],
                input=json.dumps(message, ensure_ascii=False).encode(), capture_output=True, check=True, timeout=8,
            )
            self.assertEqual(result.stderr, b"")
            return json.loads(result.stdout)

        oversized = dict(save, snapshot=snapshot + " ")
        self.assertEqual(save_workbench_project(self.path, oversized, expected_stamp=stamp),
                         {"ok": False, "error": "invalid_request"})
        saved = invoke("--desktop-project-workbench-save", save, stamp)
        self.assertTrue(saved["ok"], saved)
        self.assertEqual(read_project(self.path, load, expected_stamp=stamp), {"ok": False, "error": "project_changed"})
        self.assertEqual(save_workbench_project(self.path, save, expected_stamp=stamp),
                         {"ok": False, "error": "project_changed"})
        loaded = invoke("--desktop-project-read", load, saved["_projectStamp"])
        self.assertTrue(loaded["ok"], loaded.get("error"))
        self.assertTrue(loaded["snapshot"] == snapshot)
        with closing(Project(self.path, create=False, read_only=True)) as reopened:
            self.assertEqual(reopened._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_workbench_declines_invalid_snapshots_and_unexpected_schema(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        good = {"action": "workbenchSave", "snapshot": '{"version":1,"active":null,"drafts":[]}'}
        baseline = self.path.read_bytes()
        for snapshot in ('{"version":true,"active":null,"drafts":[]}',
                         '{"version":1,"active":null,"drafts":[{"name":NaN}]}',
                         json.dumps({"version": 1, "active": None, "drafts": [{}] * 13})):
            self.assertEqual(save_workbench_project(self.path, dict(good, snapshot=snapshot), expected_stamp=stamp),
                             {"ok": False, "error": "invalid_request"})
        self.assertEqual(self.path.read_bytes(), baseline)
        self.assertTrue(save_workbench_project(self.path, good, expected_stamp=stamp)["ok"])

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TRIGGER workbench_probe AFTER UPDATE ON workbench_snapshot BEGIN SELECT 1; END")
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        baseline = self.path.read_bytes()
        self.assertEqual(read_project(self.path, {"action": "workbenchLoad"}, expected_stamp=stamp),
                         {"ok": False, "error": "workbench_load_failed"})
        self.assertEqual(save_workbench_project(self.path, good, expected_stamp=stamp),
                         {"ok": False, "error": "workbench_save_failed"})
        self.assertEqual(self.path.read_bytes(), baseline)

    def test_workbench_snapshot_survives_encrypted_copy(self) -> None:
        self.require_cipher()
        encrypted = self.path.with_suffix(".wiresiftx")
        password = "synthetic Workbench copy password"
        name = "Synthetic fixed draft label Żółć 🧪"
        snapshot = json.dumps({"version": 1, "active": "1", "drafts": [{"id": "1", "name": name}]}, ensure_ascii=False)
        stamp = create_project(self.path)["_projectStamp"]
        self.assertTrue(save_workbench_project(self.path, {"action": "workbenchSave", "snapshot": snapshot},
                                              expected_stamp=stamp)["ok"])
        create_encrypted_copy(self.path, encrypted, source_password=None, destination_password=password)
        self.assertNotIn(name.encode(), encrypted.read_bytes())
        stamp = read_project(encrypted, {"action": "open", "_passphrase": password})["_projectStamp"]
        self.assertEqual(read_project(encrypted, {"action": "workbenchLoad", "_passphrase": password}, expected_stamp=stamp),
                         {"ok": True, "snapshot": snapshot})

    def test_scope_applies_to_history_and_resource_rows_before_pagination(self) -> None:
        inside = [f"https://inc.SCOPE.test/a%2FB/{index}?not-a-rule=1" for index in range(HTTP_RESOURCE_PAGE_SIZE + 1)]
        outside = [
            "https://bad-scope.test/a%2FB", "https://inc.scope.test:4430/a%2FB", "http://inc.scope.test:443/a%2FB",
            "https://scope.test/a%2fb", "https://inc.scope.test/a%2FB/private", "https://scope.test/a%2FB/" + "x" * 32768,
        ]
        with closing(Project(self.path)) as project:
            project.append_http_batch([replace(EXCHANGE, url=url) for url in inside + outside * 40])
        opened = read_project(self.path, {"action": "open"})
        original_stamp = opened["_projectStamp"]
        original = self.path.read_bytes()
        self.assertEqual(read_project(self.path, {"action": "scopeLoad"}, expected_stamp=original_stamp),
                         {"ok": True, "scope": ""})
        self.assertEqual(read_project(self.path, {"action": "history", "scopeOnly": True},
                                      expected_stamp=original_stamp)["rows"], [])
        self.assertEqual(self.path.read_bytes(), original)

        rules = [
            {"kind": "include", "prefix": "https://scope.test:443/a%2FB", "subdomains": True, "enabled": True},
            {"kind": "exclude", "prefix": "inc.SCOPE.test/a%2FB/private", "subdomains": False, "enabled": True},
            {"kind": "exclude", "prefix": "scope.test", "subdomains": True, "enabled": False},
        ]
        scope = json.dumps({"version": 1, "rules": rules})
        saved = save_scope_project(self.path, {"action": "scopeSave", "scope": scope}, expected_stamp=original_stamp)
        self.assertTrue(saved["ok"], saved)
        self.assertEqual(saved["scope"], scope)
        stamp = saved["_projectStamp"]
        for action, page_size in (("history", 50), ("resources", HTTP_RESOURCE_PAGE_SIZE)):
            with self.subTest(action=action):
                scoped = {"action": action, "scopeOnly": True}
                first = read_project(self.path, scoped, expected_stamp=stamp)
                expected = list(map(str, range(len(inside), 0, -1)))
                self.assertEqual([row["id"] for row in first["rows"]], expected[:page_size])
                self.assertEqual(first["nextBefore"], expected[page_size - 1])
                second = read_project(self.path, dict(scoped, before=first["nextBefore"]), expected_stamp=stamp)
                self.assertEqual([row["id"] for row in second["rows"]], expected[page_size:2 * page_size])
                self.assertEqual(read_project(self.path, dict(scoped, scopeOnly=1), expected_stamp=stamp),
                                 {"ok": False, "error": "invalid_request"})
        self.assertEqual(read_project(self.path, {"action": "history"}, expected_stamp=stamp)["rows"][0]["id"],
                         str(len(inside) + len(outside) * 40))
        self.assertEqual(save_scope_project(self.path, {"action": "scopeSave", "scope": scope}, expected_stamp=original_stamp),
                         {"ok": False, "error": "project_changed"})

    def test_scope_cli_bounds_input_and_declines_bad_prefixes_and_unexpected_schema(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        for prefix in ("http://user@scope.test/path", "scope.test/?q", "scope.test/#section", "*.scope.test",
                       "ftp://scope.test", "scope.test:65536", "scope.test/" + "ą" * 507):
            rule = {"kind": "include", "prefix": prefix, "subdomains": False, "enabled": True}
            scope = json.dumps({"version": 1, "rules": [rule]}, ensure_ascii=False)
            self.assertEqual(save_scope_project(self.path, {"action": "scopeSave", "scope": scope}, expected_stamp=stamp),
                             {"ok": False, "error": "invalid_scope"}, prefix[:100])
        rule = {"kind": "include", "prefix": "scope.test/@team", "subdomains": False, "enabled": True}
        scope = json.dumps({"version": 1, "rules": [rule]}).ljust(SCOPE_DOCUMENT_BYTES)
        request = {"action": "scopeSave", "scope": scope}
        self.assertEqual(save_scope_project(self.path, dict(request, scope=scope + " "), expected_stamp=stamp),
                         {"ok": False, "error": "invalid_scope"})
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-scope-save", str(self.path), stamp],
            input=json.dumps(request).encode(), capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        saved = json.loads(result.stdout)
        self.assertTrue(saved["ok"], saved.get("error"))
        self.assertTrue(saved["scope"] == scope)
        self.assertEqual(read_project(self.path, {"action": "scopeLoad"}, expected_stamp=saved["_projectStamp"]),
                         {"ok": True, "scope": scope})
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TRIGGER scope_probe AFTER UPDATE ON project_scope BEGIN SELECT 1; END")
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        before = self.path.read_bytes()
        self.assertEqual(read_project(self.path, {"action": "scopeLoad"}, expected_stamp=stamp),
                         {"ok": False, "error": "scope_load_failed"})
        self.assertEqual(save_scope_project(self.path, request, expected_stamp=stamp), {"ok": False, "error": "scope_save_failed"})
        self.assertEqual(self.path.read_bytes(), before)

    def test_encrypted_scope_reopens_and_filters_without_leaving_sidecars(self) -> None:
        self.require_cipher()
        path = self.path.with_suffix(".wiresiftx")
        passphrase = "synthetic scope fixture password"
        private = {"_passphrase": passphrase}
        with closing(Project(path, password=passphrase)) as project:
            selected = project.append(replace(EXCHANGE, url="https://encrypted-scope.test/local"))
            project.append(replace(EXCHANGE, url="https://another.test/local"))
        stamp = read_project(path, {"action": "open", **private})["_projectStamp"]
        rule = {"kind": "include", "prefix": "encrypted-scope.test", "subdomains": False, "enabled": True}
        scope = json.dumps({"version": 1, "rules": [rule]})
        saved = save_scope_project(path, {"action": "scopeSave", "scope": scope, **private}, expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        self.assertNotIn(b"encrypted-scope.test", path.read_bytes())
        stamp = saved["_projectStamp"]
        self.assertEqual(read_project(path, {"action": "scopeLoad", **private}, expected_stamp=stamp),
                         {"ok": True, "scope": scope})
        for action in ("history", "resources"):
            filtered = read_project(path, {"action": action, "scopeOnly": True, **private}, expected_stamp=stamp)
            self.assertEqual([row["id"] for row in filtered["rows"]], [str(selected)])
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_listener_settings_default_validation_and_stamped_cli_save(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        load = {"action": "listenerSettingsLoad"}
        self.assertEqual(read_project(self.path, load), {"ok": False, "error": "invalid_request"})
        self.assertEqual(read_project(self.path, load, expected_stamp=stamp),
                         {"ok": True, "settings": NEW_PROJECT_LISTENER_SETTINGS})
        self.assertTrue(listener_network_settings(NEW_PROJECT_LISTENER_SETTINGS).tls_inspection)
        valid = {"version": 1, "listeners": [{"bindHost": "0.0.0.0", "port": 8081},
                                            {"bindHost": "2001:db8::1", "port": 0}], "autoStart": True,
                 "network": {"dnsPreference": "ipv4", "upstream": {"host": "Gateway.example.", "port": 3128}}}
        document = json.dumps(valid, indent=2).ljust(LISTENER_SETTINGS_BYTES)
        save = {"action": "listenerSettingsSave", "settings": document}
        before = self.path.read_bytes()
        for invalid in (
            json.dumps(dict(valid, version=True)),
            json.dumps(dict(valid, autoStart="true")),
            json.dumps(dict(valid, listeners=[])),
            json.dumps(dict(valid, listeners=[valid["listeners"][1]] * 9)),
            json.dumps(dict(valid, listeners=[{"bindHost": "::", "port": 8081}])),
            json.dumps(dict(valid, listeners=[{"bindHost": "127.0.0.1", "port": True}])),
            json.dumps(dict(valid, listeners=[valid["listeners"][0]] * 2)),
            json.dumps(dict(valid, network=None)),
            json.dumps(dict(valid, network={"dnsPreference": "automatic", "upstream": None})),
            json.dumps(dict(valid, network={"dnsPreference": "system", "upstream": None, "tlsInspection": "true"})),
            json.dumps(dict(valid, network={"dnsPreference": "system", "upstream": None, "tlsInspection": None})),
            json.dumps(dict(valid, network={"dnsPreference": "system", "upstream": {"host": "::1", "port": True}})),
            *(json.dumps(dict(valid, network={"dnsPreference": "system", "upstream": {"host": host, "port": 3128}}))
              for host in ("https://gateway", "login@gateway", "*.example", "0x7f.0.0.0x1", "127.001",
                           "0.0.0.0", "::ffff:127.0.0.1", "fe80::1%en0", "ff02::1", "255.255.255.255")),
            json.dumps(valid).replace('"version": 1,', '"version": 1, "version": 1,'),
            document + " ",
        ):
            self.assertEqual(save_listener_settings_project(self.path, dict(save, settings=invalid), expected_stamp=stamp),
                             {"ok": False, "error": "invalid_listener_settings"})
        self.assertEqual(self.path.read_bytes(), before)
        arguments = [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-listener-settings-save",
                     str(self.path), stamp]
        result = subprocess.run(arguments, input=json.dumps(save).encode(), capture_output=True, check=True, timeout=5)
        self.assertEqual(result.stderr, b"")
        saved = json.loads(result.stdout)
        self.assertEqual(saved, {"ok": True, "settings": document,
                                 "_projectStamp": ":".join(map(str, closed_project_signature(self.path)))})
        self.assertEqual(read_project(self.path, load, expected_stamp=saved["_projectStamp"]),
                         {"ok": True, "settings": document})
        self.assertEqual(save_listener_settings_project(self.path, save, expected_stamp=stamp),
                         {"ok": False, "error": "project_changed"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_tls_inspection_is_opt_in_for_existing_listener_documents(self) -> None:
        with closing(Project(self.path)):
            pass
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        self.assertEqual(read_project(self.path, {"action": "listenerSettingsLoad"}, expected_stamp=stamp),
                         {"ok": True, "settings": DEFAULT_LISTENER_SETTINGS})
        legacy = {"version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
                  "network": {"dnsPreference": "system", "upstream": None}}
        self.assertEqual(listener_network_settings(json.dumps(legacy)), NetworkSettings())
        legacy["network"]["tlsInspection"] = True
        self.assertEqual(listener_network_settings(json.dumps(legacy)), NetworkSettings(tls_inspection=True))

    def test_ordered_upstream_rules_validate_reopen_and_select_before_dns(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        settings = {"version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}],
                    "autoStart": False, "network": {"dnsPreference": "system", "upstream": None,
                    "upstreamRules": [
                        {"destinationHost": "private.example", "proxy": None, "description": "Direct exception"},
                        {"destinationHost": "*.example", "proxy": {"host": "GATEWAY.example.", "port": 3128},
                         "description": "Team gateway"},
                        {"destinationHost": "*", "proxy": {"host": "127.0.0.1", "port": 8081},
                         "description": "Fallback"}]}}
        document = json.dumps(settings)
        network = listener_network_settings(document)
        self.assertEqual(network.upstream_rules[0], UpstreamRule("private.example", None, "Direct exception"))
        self.assertIsNone(selected_upstream(network, "PRIVATE.EXAMPLE"))
        self.assertEqual(selected_upstream(network, "a.example"), ("gateway.example.", 3128))
        self.assertEqual(selected_upstream(network, "other.test"), ("127.0.0.1", 8081))
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": document},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        reopened = read_project(self.path, {"action": "listenerSettingsLoad"}, expected_stamp=saved["_projectStamp"])
        self.assertEqual(listener_network_settings(reopened["settings"]), network)
        legacy = NetworkSettings(upstream=("gateway.example", 3128))
        self.assertEqual(selected_upstream(legacy, "any.test"), legacy.upstream)
        for invalid_rules in (
            [{"destinationHost": "*", "proxy": None, "description": ""}] * (UPSTREAM_RULE_LIMIT + 1),
            [{"destinationHost": "bad..name", "proxy": None, "description": ""}],
            [{"destinationHost": "*.example", "proxy": {"host": "x", "port": 0}, "description": ""}],
            [{"destinationHost": "*", "proxy": None, "description": "x" * 161}],
        ):
            settings["network"]["upstreamRules"] = invalid_rules
            with self.subTest(invalid_rules=invalid_rules), self.assertRaises(ValueError):
                encode_listener_settings(json.dumps(settings))
        settings["network"]["upstreamRules"] = []
        settings["network"]["upstream"] = {"host": "gateway.example", "port": 3128}
        with self.assertRaises(ValueError):
            encode_listener_settings(json.dumps(settings))

    def test_dns_overrides_validate_and_reopen_from_project(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        settings = {"version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}],
                    "autoStart": False, "network": {"dnsPreference": "system", "upstream": None,
                    "dnsOverrides": [{"hostname": "Fixture.Example.", "address": "127.0.0.1", "enabled": True},
                                     {"hostname": "other.example", "address": "::1", "enabled": False}]}}
        document = json.dumps(settings)
        self.assertEqual(listener_network_settings(document).dns_overrides,
                         (DnsOverride("fixture.example", "127.0.0.1"), DnsOverride("other.example", "::1", False)))
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": document},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        self.assertEqual(read_project(self.path, {"action": "listenerSettingsLoad"},
                                      expected_stamp=saved["_projectStamp"])["settings"], document)
        for invalid_rules in (
            [{"hostname": "fixture.example", "address": "127.0.0.1", "enabled": True},
             {"hostname": "FIXTURE.EXAMPLE.", "address": "::1", "enabled": False}],
            [{"hostname": "fixture.example", "address": "not-an-ip", "enabled": True}],
            [{"hostname": "127.0.0.1", "address": "127.0.0.1", "enabled": True}],
            [{"hostname": "fixture.example", "address": "0.0.0.0", "enabled": True}],
            [{"hostname": "fixture.example", "address": "ff02::1", "enabled": True}],
            [{"hostname": "fixture.example", "address": "127.0.0.1", "enabled": 1}],
            [{"hostname": f"fixture-{number}.example", "address": "127.0.0.1", "enabled": True}
             for number in range(DNS_OVERRIDE_LIMIT + 1)],
        ):
            with self.subTest(invalid_rules=invalid_rules):
                settings["network"]["dnsOverrides"] = invalid_rules
                with self.assertRaises(ValueError):
                    encode_listener_settings(json.dumps(settings))

    def test_ca_actions_require_an_approved_project_and_export_only_public_pem(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        public = self.path.with_name("source-cert.pem")
        public.write_text("-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n", encoding="ascii")
        destination = self.path.with_name("exported-cert.pem")
        fingerprint = "a" * 64
        with patch("wiresift.desktop_project.ca_status", return_value=None) as status, \
             patch("wiresift.desktop_project.ensure_ca", return_value=(public, fingerprint)) as ensure:
            self.assertEqual(read_project(self.path, {"action": "caStatus"}), {"ok": False, "error": "invalid_request"})
            self.assertEqual(read_project(self.path, {"action": "caStatus"}, expected_stamp=stamp),
                             {"ok": True, "present": False})
            ensure.assert_not_called()
            self.assertEqual(ca_action_project(self.path, {"action": "caEnsure"}, expected_stamp="stale"),
                             {"ok": False, "error": "project_changed"})
            self.assertEqual(ca_action_project(self.path, {"action": "caEnsure"}, expected_stamp=stamp),
                             {"ok": True, "present": True, "sha256": fingerprint})
            ensure.assert_called_once_with()
            status.return_value = (public, fingerprint)
            self.assertEqual(ca_action_project(self.path, {"action": "caExport", "_destination": str(destination)},
                                               expected_stamp=stamp), {"ok": True, "sha256": fingerprint})
            self.assertEqual(ca_action_project(self.path, {"action": "caExport", "_destination": str(destination)},
                                               expected_stamp=stamp), {"ok": False, "error": "ca_exists"})
        self.assertEqual(destination.read_bytes(), public.read_bytes())

    def test_ca_cli_modes_validate_action_and_project_stamp_before_side_effects(self) -> None:
        create_project(self.path)
        export = self.path.with_name("unused-cert.pem")
        cases = (
            ("--desktop-project-ca-ensure", {"action": "caEnsure"}, "project_changed"),
            ("--desktop-project-ca-export", {"action": "caExport", "_destination": str(export)}, "project_changed"),
            ("--desktop-project-ca-ensure", {"action": "caExport", "_destination": str(export)}, "invalid_request"),
        )
        for mode, command, expected in cases:
            with self.subTest(mode=mode, action=command["action"]):
                result = subprocess.run(
                    [sys.executable, "-m", "wiresift.desktop_project", mode, str(self.path), "stale"],
                    input=json.dumps(command).encode(), capture_output=True, check=True, timeout=5,
                )
                self.assertEqual(result.stderr, b"")
                self.assertEqual(json.loads(result.stdout), {"ok": False, "error": expected})
        self.assertFalse(export.exists())

    def test_listener_settings_remain_in_encrypted_project_copies(self) -> None:
        self.require_cipher()
        source = self.path.with_suffix(".wiresiftx")
        destination = self.path.with_name("Encrypted copy.wiresiftx")
        passphrase = "synthetic listener fixture"
        private = {"_passphrase": passphrase}
        with closing(Project(source, password=passphrase)):
            pass
        stamp = read_project(source, {"action": "open", **private})["_projectStamp"]
        settings = json.dumps({"version": 1, "listeners": [{"bindHost": "::1", "port": 48123}], "autoStart": True,
                               "network": {"dnsPreference": "ipv6", "upstream": {"host": "[::1]", "port": 3128}}})
        saved = save_listener_settings_project(
            source, {"action": "listenerSettingsSave", "settings": settings, **private}, expected_stamp=stamp,
        )
        self.assertTrue(saved["ok"], saved)
        self.assertNotIn(settings.encode(), source.read_bytes())
        create_encrypted_copy(source, destination, source_password=passphrase, destination_password="synthetic copy fixture",
                              expected_source_signature=closed_project_signature(source))
        with closing(Project(destination, create=False, read_only=True, password="synthetic copy fixture")) as copy:
            self.assertEqual(copy.listener_settings(), settings)
        self.assertEqual(set(source.parent.iterdir()), {source, destination})

    def test_new_project_https_default_survives_encrypted_copy(self) -> None:
        self.require_cipher()
        created = create_project(self.path)
        self.assertTrue(created["ok"], created)
        destination = self.path.with_suffix(".wiresiftx")
        create_encrypted_copy(
            self.path, destination, source_password=None, destination_password="synthetic HTTPS default fixture",
            expected_source_signature=closed_project_signature(self.path),
        )
        with closing(Project(destination, create=False, read_only=True,
                             password="synthetic HTTPS default fixture")) as copied:
            self.assertEqual(copied.listener_settings(), NEW_PROJECT_LISTENER_SETTINGS)
            self.assertTrue(listener_network_settings(copied.listener_settings()).tls_inspection)

    def test_organizer_keeps_copies_when_metadata_moves_and_drops_unreferenced_exchange(self) -> None:
        captured = b"synthetic initial captured response"
        with closing(Project(self.path)) as writer:
            exchange_id = str(writer.append(replace(EXCHANGE, response_preview=captured, response_bytes=len(captured))))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        load = {"action": "organizerLoad"}
        before = self.path.read_bytes()
        self.assertEqual(read_project(self.path, load, expected_stamp=stamp), {"ok": True, "organizer": ""})
        self.assertEqual(self.path.read_bytes(), before)
        item = {"id": "1", "exchangeId": exchange_id, "collection": "inbox", "status": "new", "note": "Check żółć"}
        metadata = {"version": 1, "active": "inbox", "collections": [{"id": "1", "name": "Review"}], "items": [item]}

        def save(approved: str) -> dict:
            return save_organizer_project(self.path, {"action": "organizerSave", "organizer": json.dumps(metadata)},
                                          expected_stamp=approved)

        initial = save(stamp)
        self.assertTrue(initial["ok"], initial)
        self.assertEqual(save(stamp), {"ok": False, "error": "project_changed"})
        evidence = json.loads(initial["organizer"])["snapshots"][exchange_id]
        self.assertEqual(set(evidence), {"id", "method", "url", "status", "request", "response"})
        self.assertIn(captured.decode(), evidence["response"]["raw"])
        self.assertIn("73 79 6e 74", evidence["response"]["hex"])
        self.assertEqual(evidence["response"]["bodyBytes"], len(captured))

        changed = b"synthetic source changed outside Organizer"
        with closing(Project(self.path, create=False)) as writer, writer._db:
            writer._db.execute("UPDATE exchanges SET response_preview = ?, response_bytes = ? WHERE id = ?",
                               (changed, len(changed), int(exchange_id)))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        self.assertIn(changed.decode(), read_project(self.path, {"action": "message", "id": exchange_id},
                                                     expected_stamp=stamp)["response"]["raw"])
        item.update(collection="1", status="done")
        metadata["active"] = "1"
        moved = save(stamp)
        self.assertTrue(moved["ok"], moved)
        reopened = read_project(self.path, load, expected_stamp=moved["_projectStamp"])
        self.assertEqual(reopened["organizer"], moved["organizer"])
        state = json.loads(reopened["organizer"])
        self.assertEqual(state["items"], [item])
        self.assertEqual(state["snapshots"], {exchange_id: evidence})
        metadata["items"].clear()
        removed = save(moved["_projectStamp"])
        self.assertTrue(removed["ok"], removed)
        self.assertEqual(json.loads(removed["organizer"])["snapshots"], {})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_organizer_refuses_forged_evidence_invalid_membership_and_missing_exchanges(self) -> None:
        stamp = create_project(self.path)["_projectStamp"]
        before = self.path.read_bytes()
        item = {"id": "1", "exchangeId": "99", "collection": "inbox", "status": "review", "note": "A note"}
        metadata = {"version": 1, "active": "inbox", "collections": [], "items": [item]}

        def save(data: dict) -> dict:
            return save_organizer_project(self.path, {"action": "organizerSave", "organizer": json.dumps(data)},
                                          expected_stamp=stamp)

        for invalid in (dict(metadata, snapshots={}), dict(metadata, active="2"), dict(metadata, items=[item, item]),
                        dict(metadata, items=[dict(item, collection="2")]), dict(metadata, items=[dict(item, id="01")])):
            self.assertEqual(save(invalid), {"ok": False, "error": "invalid_organizer"})
        self.assertEqual(save(metadata), {"ok": False, "error": "not_found"})
        self.assertEqual(self.path.read_bytes(), before)

    def test_encrypted_organizer_cli_reopens_without_plaintext_or_sidecars(self) -> None:
        self.require_cipher()
        path = self.path.with_suffix(".wiresiftx")
        password = "synthetic Organizer fixture password"
        captured = b"synthetic encrypted Organizer evidence"
        note = "Encrypted synthetic Organizer note żółć"
        with closing(Project(path, password=password)) as writer:
            exchange_id = str(writer.append(replace(EXCHANGE, response_preview=captured, response_bytes=len(captured))))
        stamp = read_project(path, {"action": "open", "_passphrase": password})["_projectStamp"]
        metadata = {"version": 1, "active": "inbox", "collections": [], "items": [
            {"id": "1", "exchangeId": exchange_id, "collection": "inbox", "status": "new", "note": note},
        ]}
        request = {"action": "organizerSave", "organizer": json.dumps(metadata), "_passphrase": password}
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-organizer-save", str(path), stamp],
            input=json.dumps(request).encode(), capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(password.encode(), result.stdout)
        saved = json.loads(result.stdout)
        self.assertTrue(saved["ok"], saved.get("error"))
        loaded = read_project(path, {"action": "organizerLoad", "_passphrase": password}, expected_stamp=saved["_projectStamp"])
        self.assertEqual(loaded, {"ok": True, "organizer": saved["organizer"]})
        self.assertIn(captured.decode(), json.loads(loaded["organizer"])["snapshots"][exchange_id]["response"]["raw"])
        self.assertNotIn(captured, path.read_bytes())
        self.assertNotIn(note.encode(), path.read_bytes())
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_history_scrolls_back_to_newer_rows_without_live_insertions(self) -> None:
        with closing(Project(self.path)) as project:
            ids = [project.append(replace(EXCHANGE, url=f"https://fixture.invalid/history/{number}")) for number in range(125)]
        newest = read_project(self.path, {"action": "history", "query": "history"})
        anchor = newest["rows"][0]["id"]
        older = read_project(self.path, {"action": "history", "query": "history", "before": newest["nextBefore"], "through": anchor})
        self.assertEqual([row["id"] for row in older["rows"]], [str(id) for id in ids[25:75][::-1]])
        with closing(Project(self.path, create=False)) as project:
            project.append(replace(EXCHANGE, url="https://fixture.invalid/history/live"))
        reverse = read_project(self.path, {"action": "history", "query": "history", "after": older["rows"][0]["id"], "through": anchor})
        self.assertEqual([row["id"] for row in reverse["rows"]], [str(id) for id in ids[75:125][::-1]])
        self.assertIsNone(reverse["nextBefore"])
        self.assertEqual(read_project(self.path, {"action": "history", "before": "10", "after": "9"}),
                         {"ok": False, "error": "invalid_request"})

    def test_existing_project_history_pagination_and_message_modes(self) -> None:
        exchange = replace(
            EXCHANGE, url="https://inventory.test/orders?", request_preview=b'{"sku":12,"sku":1e2}',
            response_preview=b"\x00<example>\xff", request_bytes=20, response_bytes=11,
        )
        exchange = replace(exchange, request_bytes=len(exchange.request_preview), response_bytes=len(exchange.response_preview))
        with closing(Project(self.path)) as project:
            first = project.append(exchange)
            for index in range(50):
                project.append(replace(exchange, url=f"https://inventory.test/part/{index}"))
        before = self.path.read_bytes()
        directory = set(self.path.parent.iterdir())

        opened = read_project(self.path, {"action": "open"})
        self.assertTrue(opened["ok"])
        self.assertEqual(opened["project"], self.path.name)
        self.assertEqual(len(opened["rows"]), 50)
        earlier = read_project(self.path, {"action": "history", "before": opened["nextBefore"]})
        self.assertEqual([row["id"] for row in earlier["rows"]], [str(first)])
        filtered = read_project(self.path, {"action": "history", "query": "ORDERS?"})
        (listed,) = filtered["rows"]
        self.assertEqual((listed["host"], listed["path"], listed["bodyBytes"]), ("inventory.test", "/orders?", 11))

        message = read_project(self.path, {"action": "message", "id": str(first)})
        self.assertTrue(message["ok"])
        self.assertIn('"sku": 1e2', message["request"]["pretty"])
        self.assertIn('{"sku":12,"sku":1e2}', message["request"]["raw"])
        self.assertIn("00 3c 65 78", message["response"]["hex"])
        self.assertIn("ff", message["response"]["hex"])
        self.assertIn("<example>", message["response"]["raw"])
        self.assertEqual(b64decode(message["request"]["bodyBase64"], validate=True), exchange.request_preview)
        self.assertEqual(b64decode(message["response"]["bodyBase64"], validate=True), exchange.response_preview)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(set(self.path.parent.iterdir()), directory)

    def test_selected_exchange_reports_ordered_http_details_and_raw_decode_provenance(self) -> None:
        form = b"item=one&item=%C5%BC%C3%B3%C5%82%C4%87&blank=&flag&broken=%GG"
        expires = "Wed, 21 Oct 2015 07:28:00 GMT"
        request_headers = (("Cookie", 'sid=old; q="v;w"; invalid'), ("Cookie", "sid=new; blank="),
                           ("Content-Type", 'application/x-www-form-urlencoded; charset="UTF-8"'),
                           ("Content-Length", str(len(form))))
        response_headers = (("Set-Cookie", f"sid=1; Path=/; Expires={expires}; HttpOnly; Path=/later"),
                            ("Set-Cookie", "sid=2; Path=/test; Secure"))
        fixture = replace(
            EXCHANGE, method="POST", url="https://inventory.test/%2F/orders?ref=one&ref=two+words&flag&blank=&bad=%ZZ&byte=%FF",
            request_headers=request_headers, response_headers=response_headers, request_preview=form, request_bytes=len(form),
        )
        with closing(Project(self.path)) as writer:
            exchange_id = str(writer.append(fixture))
        reply = read_project(self.path, {"action": "message", "id": exchange_id})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual([(header["name"], header["value"]) for header in reply["request"]["headers"]], list(request_headers))
        self.assertEqual([(header["name"], header["value"]) for header in reply["response"]["headers"]], list(response_headers))
        self.assertFalse(reply["request"]["headersTruncated"])
        self.assertFalse(reply["response"]["headersTruncated"])
        details = reply["details"]
        self.assertEqual(details["attributes"], {"method": "POST", "scheme": "https", "path": "/%2F/orders",
                                                 "httpVersion": None, "truncated": False})
        query = details["query"]["rows"]
        self.assertEqual([(row["name"], row["value"], row["decode"]) for row in query], [
            ("ref", "one", "raw"), ("ref", "two words", "decoded"), ("flag", None, "raw"),
            ("blank", "", "raw"), ("bad", "%ZZ", "invalid"), ("byte", "%FF", "invalid"),
        ])
        self.assertEqual(query[1]["rawValue"], "two+words")
        self.assertIsNone(query[2]["rawValue"])
        self.assertEqual(query[3]["rawValue"], "")
        self.assertEqual(details["form"]["state"], "parsed")
        self.assertEqual([(row["name"], row["value"], row["decode"]) for row in details["form"]["rows"]], [
            ("item", "one", "raw"), ("item", "żółć", "decoded"), ("blank", "", "raw"),
            ("flag", None, "raw"), ("broken", "%GG", "invalid"),
        ])
        self.assertEqual([(row["name"], row["value"], row["decode"]) for row in details["requestCookies"]["rows"]], [
            ("sid", "old", "raw"), ("q", "v;w", "quoted"), ("invalid", None, "invalid"),
            ("sid", "new", "raw"), ("blank", "", "raw"),
        ])
        cookies = details["responseCookies"]["rows"]
        self.assertEqual([(row["name"], row["value"]) for row in cookies], [("sid", "1"), ("sid", "2")])
        self.assertEqual([(row["name"], row["value"]) for row in cookies[0]["attributes"]], [
            ("Path", "/"), ("Expires", expires), ("HttpOnly", None), ("Path", "/later"),
        ])

    def test_selected_exchange_refuses_untrusted_form_and_marks_missing_sources(self) -> None:
        body = b"safe=1&last=part"
        urlencoded = (("Content-Type", "application/x-www-form-urlencoded"),)
        with closing(Project(self.path)) as writer:
            partial_id = writer.append(replace(EXCHANGE, url="https://inventory.test/orders?value=" + "a" * 8300,
                                               request_headers=urlencoded, request_preview=body, request_bytes=len(body) + 10))
            method_id = writer.append(replace(EXCHANGE, method="A" * 300, url="https://inventory.test/orders?complete=1"))
            damaged_target_id = writer.append(replace(EXCHANGE, url="https://inventory.test/orders?cut=1\0rest"))
            multipart_id = writer.append(replace(EXCHANGE, request_headers=(("Content-Type", "multipart/form-data; boundary=example"),),
                                                 request_preview=body, request_bytes=len(body)))
            omitted_id = writer.append(replace(EXCHANGE, request_headers=(("X-Large", "a" * (512 * 1024)),)))

        def selected(exchange_id: int) -> dict:
            return read_project(self.path, {"action": "message", "id": str(exchange_id)})

        partial = selected(partial_id)["details"]
        for group in (partial["query"], partial["form"]):
            self.assertEqual(group, {"state": "incomplete", "rows": [], "truncated": True})
        long_method = selected(method_id)
        self.assertTrue(long_method["request"]["previewTruncated"])
        self.assertTrue(long_method["details"]["attributes"]["truncated"])
        self.assertEqual([(row["name"], row["value"]) for row in long_method["details"]["query"]["rows"]], [("complete", "1")])
        self.assertEqual(long_method["details"]["query"]["state"], "parsed")
        self.assertEqual(selected(damaged_target_id)["details"]["query"], {"state": "incomplete", "rows": [], "truncated": True})
        self.assertEqual(selected(multipart_id)["details"]["form"], {"state": "unsupported", "rows": [], "truncated": False})
        omitted = selected(omitted_id)
        self.assertTrue(omitted["request"]["headersOmitted"])
        self.assertFalse(omitted["request"]["headersTruncated"])
        for group in (omitted["details"]["form"], omitted["details"]["requestCookies"]):
            self.assertEqual(group, {"state": "unavailable", "rows": [], "truncated": False})

    def test_selected_message_frame_retains_payloads_and_bounds_detail_rows(self) -> None:
        headers = tuple((f"X-Large-{index}", "🧪" * 520) for index in range(20))
        request_headers = headers + (("Cookie", "; ".join(f"c{index}=v" for index in range(40))),)
        attributes = "; ".join(f"Attr{index}=abc" for index in range(15))
        response_headers = headers + (("Set-Cookie", "session=example; " + attributes),)
        query = "&".join(f"p{index}={'a' * 110}" for index in range(40))
        body = ("🧪" * 1024).encode()
        fixture = replace(EXCHANGE, url="https://inventory.test/data?" + query, request_headers=request_headers,
                          response_headers=response_headers, request_preview=body, request_bytes=len(body),
                          response_preview=body, response_bytes=len(body))
        with closing(Project(self.path)) as writer:
            exchange_ids = [str(writer.append(fixture)) for _ in range(2)]
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        for exchange_id in exchange_ids:
            result = subprocess.run(
                [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path), stamp],
                input=json.dumps({"action": "message", "id": exchange_id}).encode(), capture_output=True, check=True, timeout=5,
            )
            self.assertEqual(result.stderr, b"")
            self.assertLessEqual(len(result.stdout), _REPLY_BYTES)
            reply = json.loads(result.stdout)
            self.assertTrue(reply["ok"], reply.get("error"))
            self.assertEqual(reply["id"], exchange_id)
            self.assertEqual(b64decode(reply["request"]["bodyBase64"], validate=True), body)
            self.assertTrue(reply["request"]["headersTruncated"])
            self.assertTrue(reply["response"]["headersTruncated"])
            details = reply["details"]
            self.assertEqual(len(details["query"]["rows"]), 32)
            self.assertTrue(details["query"]["truncated"])
            self.assertEqual(len(details["requestCookies"]["rows"]), 32)
            self.assertTrue(details["requestCookies"]["truncated"])
            self.assertEqual(len(details["responseCookies"]["rows"][0]["attributes"]), 12)
            self.assertTrue(details["responseCookies"]["truncated"])

    def test_generic_errors_and_old_schema_remains_unchanged(self) -> None:
        with closing(Project(self.path)) as project:
            self.assertEqual(read_project(self.path, {"action": "message", "id": "01"})["error"], "invalid_request")
            self.assertEqual(read_project(self.path, {"action": "message", "id": "1"})["error"], "not_found")
            with project._db:
                project._db.execute("PRAGMA user_version = 8")
        before = self.path.read_bytes()
        self.assertEqual(read_project(self.path, {"action": "open"})["error"], "unsupported_project")
        self.assertEqual(self.path.read_bytes(), before)
        encrypted = self.path.with_suffix(".wiresiftx")
        self.assertEqual(read_project(encrypted, {"action": "open"})["error"], "unsupported_project")
        self.assertEqual(read_project(self.path, {"action": "open", "_passphrase": "synthetic"})["error"], "invalid_request")

    def test_replay_validates_destination_and_source_before_using_edited_binary_request(self) -> None:
        captured = replace(EXCHANGE, url="https://inventory.test/captured", request_headers=(("Authorization", "sample"),))
        with closing(Project(self.path)) as project:
            source_id = str(project.append(captured))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        before = self.path.read_bytes()
        body = b"\x00\xff"
        command = {"action": "replay", "id": source_id, "origin": "http://127.0.0.1:8000",
                   "method": "POST", "path": "/edited", "contentType": "application/octet-stream",
                   "bodyBase64": "AP8="}

        with patch("wiresift.desktop_project._send_replay", return_value={"ok": True}) as send:
            for origin in ("http://user@inventory.test", "http://inventory.test:0", "https://inventory.test/path",
                           "http://inventory.test/#fragment", "file://inventory.test", "http://0.0.0.0:8000"):
                with self.subTest(origin=origin):
                    self.assertEqual(replay_project(self.path, {**command, "origin": origin},
                                                    expected_stamp=stamp)["error"], "replay_invalid_destination")
            self.assertEqual(replay_project(self.path, command, expected_stamp="outdated")["error"], "project_changed")
            send.assert_not_called()
            changed = {**command, "origin": "https://inventory.test:8443", "headers": [
                ["Host", "virtual.test"], ["X-Case", "one"], ["X-Case", "two"], ["Content-Type", "image/png"],
            ]}
            self.assertEqual(replay_project(self.path, changed, expected_stamp=stamp), {"ok": True})
            send.assert_called_once_with(
                "https", "inventory.test", 8443, "POST", "/edited",
                (("Host", "virtual.test"), ("X-Case", "one"), ("X-Case", "two"),
                 ("Content-Type", "image/png"), ("Content-Length", "2"), ("Connection", "close")),
                body, NetworkSettings(),
            )
            self.assertEqual(replay_project(self.path, {**changed, "method": "PROPFIND"},
                                            expected_stamp=stamp), {"ok": True})
            self.assertEqual(send.call_args.args[3], "PROPFIND")
            self.assertEqual(replay_project(self.path, {**changed, "method": "BAD METHOD"},
                                            expected_stamp=stamp)["error"], "invalid_request")
            for headers in ([["X-Test", "one\r\nInjected: yes"]], [["Content-Length", "3"]],
                            [["Content-Length", "9" * 5000]],
                            [["Transfer-Encoding", "chunked"]], [["Host", "a"], ["Host", "b"]]):
                with self.subTest(headers=headers):
                    self.assertEqual(replay_project(self.path, {**command, "headers": headers},
                                                    expected_stamp=stamp)["error"], "invalid_request")
        self.assertEqual(self.path.read_bytes(), before)

    def test_replay_source_marks_escaped_headers_incomplete(self) -> None:
        captured = replace(EXCHANGE, request_headers=(("X-Tab", "one\ttwo"),))
        with closing(Project(self.path)) as project:
            source_id = str(project.append(captured))
        reply = read_project(self.path, {"action": "message", "id": source_id})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["request"]["headers"], [{"name": "X-Tab", "value": "one\\u0009two"}])
        self.assertTrue(reply["request"]["headersTruncated"])

    def test_replay_sends_edited_http_request_to_selected_origin(self) -> None:
        origin = self.replay_origin()
        with closing(Project(self.path)) as project:
            source_id = str(project.append(replace(EXCHANGE, url="https://captured.example/private",
                                                   request_headers=(("Authorization", "captured-secret"),))))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        reply = replay_project(self.path, {
            "action": "replay", "id": source_id, "origin": f"http://127.0.0.1:{origin.server_port}",
            "method": "POST", "path": "/edited?version=2", "contentType": "", "bodyBase64": "AP8=",
            "headers": [["Host", "virtual.example"], ["X-Duplicate", "first"], ["X-Duplicate", "second"],
                        ["Content-Type", "application/octet-stream"]],
        }, expected_stamp=stamp)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["status"], 201)
        self.assertEqual(b64decode(reply["bodyBase64"]), b"edited response")
        self.assertGreaterEqual(reply["durationMs"], 0)
        request_line, headers, body = origin.records[0]
        self.assertEqual(request_line, "POST /edited?version=2 HTTP/1.1")
        self.assertEqual(body, b"\x00\xff")
        self.assertEqual([value for name, value in headers if name == "X-Duplicate"], ["first", "second"])
        self.assertEqual([value for name, value in headers if name == "Host"], ["virtual.example"])
        self.assertNotIn("captured-secret", repr(headers))

    def test_replay_legacy_http_gateway_keeps_logical_host_across_local_dns_answers(self) -> None:
        origin = self.replay_origin()
        gateway = self.replay_origin(_ReplayConnectGateway)
        gateway.target_port = origin.server_port
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "ipv4", "upstream": {"host": "127.0.0.1", "port": gateway.server_port}},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        with self.replay_dns({"destination.example": "93.184.216.34"}):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": "http://destination.example:8088", "method": "POST",
                "path": "/gateway-check", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records, ["http://destination.example:8088/gateway-check"])
        self.assertEqual(origin.records[0][0], "POST /gateway-check HTTP/1.1")
        self.assertIn(("Host", "destination.example:8088"), origin.records[0][1])
        with self.replay_dns({"destination.example": "2001:db8::1"}):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": "http://destination.example:8088", "method": "POST",
                "path": "/ipv6-gateway-check", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records[-1], "http://destination.example:8088/ipv6-gateway-check")
        self.assertEqual(origin.records[-1][0], "POST /ipv6-gateway-check HTTP/1.1")
        with self.replay_dns({"destination.example": "127.0.0.1"}):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": "http://destination.example:8088", "method": "POST",
                "path": "/local-gateway-check", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records[-1], "http://destination.example:8088/local-gateway-check")
        self.assertEqual(origin.records[-1][0], "POST /local-gateway-check HTTP/1.1")

    def test_replay_http_gateway_resolves_remote_only_name_and_preserves_virtual_host(self) -> None:
        origin = self.replay_origin()
        gateway = self.replay_origin(_ReplayConnectGateway)
        gateway.target_port = origin.server_port
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "upstreamRules": [{"destinationHost": "*.invalid",
                                           "proxy": {"host": "127.0.0.1", "port": gateway.server_port},
                                           "description": "Remote resolution"}]},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        real_getaddrinfo = socket.getaddrinfo

        def lookup(name, *args, **kwargs):
            if name == "remote-only.invalid":
                self.fail("The HTTP gateway must resolve the destination hostname")
            return real_getaddrinfo(name, *args, **kwargs)

        with patch("wiresift.desktop_project.socket.getaddrinfo", side_effect=lookup):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id,
                "origin": f"http://remote-only.invalid:{origin.server_port}",
                "method": "POST", "path": "/virtual", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records, [f"http://remote-only.invalid:{origin.server_port}/virtual"])
        self.assertEqual(origin.records[0][0], "POST /virtual HTTP/1.1")
        self.assertIn(("Host", f"remote-only.invalid:{origin.server_port}"), origin.records[0][1])

    def test_replay_http_gateway_uses_connect_for_explicit_dns_override(self) -> None:
        origin = self.replay_origin()
        gateway = self.replay_origin(_ReplayConnectGateway)
        gateway.target_port = origin.server_port
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "dnsOverrides": [{"hostname": "mapped.invalid", "address": "127.0.0.1", "enabled": True}],
                        "upstreamRules": [{"destinationHost": "*",
                                           "proxy": {"host": "127.0.0.1", "port": gateway.server_port},
                                           "description": "Pinned"}]},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        reply = replay_project(self.path, {
            "action": "replay", "id": source_id, "origin": f"http://mapped.invalid:{origin.server_port}",
            "method": "POST", "path": "/pinned", "contentType": "", "bodyBase64": "", "headers": [],
        }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records, [f"127.0.0.1:{origin.server_port}"])
        self.assertEqual(origin.records[0][0], "POST /pinned HTTP/1.1")
        self.assertIn(("Host", f"mapped.invalid:{origin.server_port}"), origin.records[0][1])

    def test_replay_http_gateway_rejects_numeric_self_destination(self) -> None:
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "upstreamRules": [{"destinationHost": "*",
                                           "proxy": {"host": "127.0.0.1", "port": 3128},
                                           "description": "Gateway"}]},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        reply = replay_project(self.path, {
            "action": "replay", "id": source_id, "origin": "http://127.0.0.1:3128",
            "method": "POST", "path": "/loop", "contentType": "", "bodyBase64": "", "headers": [],
        }, expected_stamp=saved["_projectStamp"])
        self.assertEqual(reply, {"ok": False, "error": "replay_invalid_destination"})

    def test_replay_ordered_rule_direct_exception_and_gateway(self) -> None:
        origin = self.replay_origin()
        gateway = self.replay_origin(_ReplayConnectGateway)
        gateway.target_port = origin.server_port
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "dnsOverrides": [{"hostname": "direct.invalid", "address": "127.0.0.1",
                                          "enabled": True}],
                        "upstreamRules": [
                            {"destinationHost": "direct.invalid", "proxy": None, "description": "Exception"},
                            {"destinationHost": "*", "proxy": {"host": "127.0.0.1", "port": gateway.server_port},
                             "description": "Gateway"}]},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        for name in ("direct.invalid", "via.invalid"):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": f"http://{name}:{origin.server_port}",
                "method": "POST", "path": f"/{name}", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
            self.assertTrue(reply["ok"], reply)
        self.assertEqual(gateway.records, [f"http://via.invalid:{origin.server_port}/via.invalid"])
        self.assertEqual([row[0] for row in origin.records],
                         ["POST /direct.invalid HTTP/1.1", "POST /via.invalid HTTP/1.1"])
        self.assertEqual([dict(row[1])["Host"] for row in origin.records],
                         [f"direct.invalid:{origin.server_port}", f"via.invalid:{origin.server_port}"])

    def test_replay_uses_saved_hostname_override_and_preserves_http_host(self) -> None:
        origin = self.replay_origin()
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "system", "upstream": None,
                        "dnsOverrides": [{"hostname": "unresolved.invalid", "address": "127.0.0.1",
                                          "enabled": True}]},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        with patch("wiresift.desktop_project.socket.getaddrinfo", wraps=socket.getaddrinfo) as lookup:
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": f"http://unresolved.invalid:{origin.server_port}",
                "method": "POST", "path": "/mapped", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(origin.records[0][0], "POST /mapped HTTP/1.1")
        self.assertIn(("Host", f"unresolved.invalid:{origin.server_port}"), origin.records[0][1])
        lookup.assert_called_once_with("127.0.0.1", origin.server_port, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                       flags=socket.AI_NUMERICHOST)

    def test_replay_does_not_bypass_failed_http_gateway(self) -> None:
        origin = self.replay_origin()
        gateway = self.replay_origin(_ReplayConnectGateway)
        gateway.target_port = origin.server_port
        gateway.reject = {"http://destination.example:8088/gateway-retry"}
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        settings = json.dumps({
            "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
            "network": {"dnsPreference": "ipv4", "upstream": {"host": "127.0.0.1", "port": gateway.server_port}},
        })
        saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                               expected_stamp=stamp)
        self.assertTrue(saved["ok"], saved)
        with self.replay_dns({"destination.example": ("93.184.216.34", "93.184.216.35", "2001:db8::1")}):
            reply = replay_project(self.path, {
                "action": "replay", "id": source_id, "origin": "http://destination.example:8088", "method": "POST",
                "path": "/gateway-retry", "contentType": "", "bodyBase64": "", "headers": [],
            }, expected_stamp=saved["_projectStamp"])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["status"], 502)
        self.assertEqual(gateway.records, ["http://destination.example:8088/gateway-retry"])
        self.assertEqual(origin.records, [])

    @unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic HTTPS fixture")
    def test_replay_https_verifies_server_certificate(self) -> None:
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        material = local_tls_material(self.path.parent / "tls")
        with serve_tls_origin(material, _ReplayOrigin) as origin:
            command = {"action": "replay", "id": source_id, "origin": origin, "method": "POST",
                       "path": "/secure", "contentType": "", "bodyBase64": "", "headers": []}
            self.assertEqual(replay_project(self.path, command, expected_stamp=stamp)["error"],
                             "replay_tls_untrusted")
            trusted = ssl.create_default_context(cafile=str(material.ca_pem))
            with patch("wiresift.desktop_project.ssl.create_default_context", return_value=trusted):
                reply = replay_project(self.path, command, expected_stamp=stamp)
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["status"], 201)

    @unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic HTTPS fixture")
    def test_replay_https_uses_saved_upstream_connect(self) -> None:
        with closing(Project(self.path)) as project:
            source_id = str(project.append(EXCHANGE))
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        material = local_tls_material(self.path.parent / "tls")
        with serve_tls_origin(material, _ReplayOrigin) as origin:
            gateway = self.replay_origin(_ReplayConnectGateway)
            gateway.target_port = urlsplit(origin).port
            settings = json.dumps({
                "version": 1, "listeners": [{"bindHost": "127.0.0.1", "port": 8080}], "autoStart": False,
                "network": {"dnsPreference": "ipv4", "upstream": {"host": "127.0.0.1", "port": gateway.server_port}},
            })
            saved = save_listener_settings_project(self.path, {"action": "listenerSettingsSave", "settings": settings},
                                                   expected_stamp=stamp)
            self.assertTrue(saved["ok"], saved)
            command = {
                "action": "replay", "id": source_id, "origin": origin, "method": "POST", "path": "/secure-via-proxy",
                "contentType": "", "bodyBase64": "", "headers": [],
            }
            with self.replay_dns({"localhost": "93.184.216.34"}):
                self.assertEqual(replay_project(self.path, command, expected_stamp=saved["_projectStamp"])["error"],
                                 "replay_tls_untrusted")
                trusted = ssl.create_default_context(cafile=str(material.ca_pem))
                with patch("wiresift.desktop_project.ssl.create_default_context", return_value=trusted):
                    reply = replay_project(self.path, command, expected_stamp=saved["_projectStamp"])
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["status"], 201)
            self.assertEqual(gateway.records, [f"93.184.216.34:{gateway.target_port}"] * 2)

    def test_active_project_and_replaced_selection_are_rejected(self) -> None:
        with closing(Project(self.path)) as writer:
            writer.append(EXCHANGE)
            inventory = {item.name: item.read_bytes() for item in self.path.parent.iterdir()}
            self.assertEqual(read_project(self.path, {"action": "open"})["error"], "project_busy")
            self.assertEqual({item.name: item.read_bytes() for item in self.path.parent.iterdir()}, inventory)
        selection = read_project(self.path, {"action": "open"})
        stamp = selection["_projectStamp"]
        shown = read_project(self.path, {"action": "message", "id": "1"}, expected_stamp=stamp)
        self.assertTrue(shown["ok"])
        replacement = self.path.with_name("replacement.wiresift")
        with closing(Project(replacement)) as project:
            project.append(replace(EXCHANGE, url="https://replacement.test/"))
        replacement.replace(self.path)
        result = read_project(self.path, {"action": "history"}, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        result = read_project(self.path, {"action": "resources"}, expected_stamp=stamp)
        self.assertEqual(result, {"ok": False, "error": "project_changed"})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_resources_returns_only_original_printable_keys_and_exchange_identity(self) -> None:
        response = replace(EXCHANGE, response_headers=(("X-Private", "secret-header"),),
                           response_preview=b"secret-body", response_bytes=11)
        urls = (
            "HTTPS://private-name:private-pass@Inventory.TEST:00443/a//../%2F/café/?private-query#private-fragment",
            "https://inventory.test/a//../%2F/café/?second-query",
            "https://inventory.test/a//../%2F/café",
            "http://[0:0:0:0:0:0:0:1]:8443/other",
            "relative/path",
            "https://inventory.test/odd\u202ename",
        )
        with closing(Project(self.path)) as project:
            project.append_http_batch([replace(response, url=url) for url in urls])
        snapshot = self.path.read_bytes()
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        page = read_project(self.path, {"action": "resources", "before": None}, expected_stamp=stamp)
        self.assertEqual(set(page), {"ok", "project", "rows", "nextBefore", "omittedCount"})
        self.assertTrue(page["ok"])
        self.assertEqual(page["project"], self.path.name)
        self.assertEqual(page["omittedCount"], 2)
        self.assertIsNone(page["nextBefore"])
        rows = page["rows"]
        self.assertEqual([
            (row["id"], row["origin"], row["host"], row["path"]) for row in rows
        ], [
            ("4", "http://[::1]:8443", "::1", "/other"),
            ("3", "https://inventory.test", "inventory.test", "/a//../%2F/café"),
            ("2", "https://inventory.test", "inventory.test", "/a//../%2F/café/"),
            ("1", "https://inventory.test", "inventory.test", "/a//../%2F/café/"),
        ])
        for row in rows:
            self.assertEqual(set(row), {
                "id", "method", "origin", "host", "path", "status", "bodyBytes", "durationMs", "startedAt", "bookmarked",
            })
            self.assertEqual((row["method"], row["status"], row["bodyBytes"], row["durationMs"],
                              row["startedAt"], row["bookmarked"]), (EXCHANGE.method, EXCHANGE.status, None, None, "", False))
        for secret in ("private-name", "private-pass", "private-query", "private-fragment", "secret-body", "secret-header"):
            self.assertNotIn(secret, repr(page))
        for fields in ({"before": "01"}, {"before": 1}, {"query": ""}, {"id": "1"}):
            self.assertEqual(read_project(self.path, {"action": "resources", **fields}, expected_stamp=stamp),
                             {"ok": False, "error": "invalid_request"})
        self.assertEqual(self.path.read_bytes(), snapshot)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_resources_cli_fits_escaped_payload_and_keeps_source_scan_cursor(self) -> None:
        exact = "/" + "😀" * 8000 + '"\\'
        with closing(Project(self.path)) as project:
            first = project.append(replace(EXCHANGE, url="https://inventory.test/older"))
            long = replace(EXCHANGE, url="https://inventory.test" + exact)
            project.append_http_batch([long] * HTTP_RESOURCE_PAGE_SIZE)
        stamp = read_project(self.path, {"action": "open"})["_projectStamp"]
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path), stamp],
            input=b'{"action":"resources","before":null}', capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), _REPLY_BYTES)
        page = json.loads(result.stdout)
        self.assertTrue(page["ok"])
        self.assertEqual(page["omittedCount"] + len(page["rows"]), HTTP_RESOURCE_PAGE_SIZE)
        self.assertGreater(page["omittedCount"], 0)
        self.assertGreater(len(page["rows"]), 0)
        self.assertEqual({row["path"] for row in page["rows"]}, {exact})
        self.assertEqual(page["nextBefore"], str(first + 1))
        tail = read_project(self.path, {"action": "resources", "before": page["nextBefore"]}, expected_stamp=stamp)
        self.assertEqual([row["id"] for row in tail["rows"]], [str(first)])
        self.assertIsNone(tail["nextBefore"])
        self.assertEqual(tail["omittedCount"], 0)

    def test_cli_returns_a_single_read_result(self) -> None:
        with closing(Project(self.path)) as project:
            project.append(EXCHANGE)
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.path)],
            input='{"action":"open"}', text=True, capture_output=True, check=True, timeout=5,
        )
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertEqual(len(json.loads(result.stdout)["rows"]), 1)

    def test_encrypted_runtime_or_unlock_failure_is_reported_without_any_secret(self) -> None:
        encrypted = self.path.with_suffix(".wiresiftx")
        encrypted.write_bytes(b"Synthetic encrypted-format selection")
        with patch.object(project_cipher, "_sqlcipher", None):
            self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": "synthetic-secret"}),
                             {"ok": False, "error": "encryption_unavailable"})
            for value in (None, "", "bad\0password", "\ud800", "ż" * 513, 25):
                with self.subTest(value_type=type(value)):
                    self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": value}),
                                     {"ok": False, "error": "unlock_failed"})
        self.assertEqual(encrypted.read_bytes(), b"Synthetic encrypted-format selection")
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])

    def test_preview_rejects_generated_message_fields_and_noncanonical_annotations(self) -> None:
        fixtures = (
            ("generated", (
                "ALTER TABLE exchanges RENAME COLUMN request_headers TO hidden_headers",
                "ALTER TABLE exchanges ADD COLUMN request_headers TEXT AS (hidden_headers)",
            )),
            ("annotations", (
                "DROP TABLE exchange_annotations",
                "CREATE TABLE exchange_annotations (exchange_id INTEGER, note TEXT, bookmarked INTEGER)",
                "INSERT INTO exchange_annotations VALUES (1, 'fixture', 1), (1, 'repeat', 0)",
            )),
        )
        for label, statements in fixtures:
            with self.subTest(label=label):
                path = self.path.with_stem(label)
                with closing(Project(path)) as writer:
                    writer.append(EXCHANGE)
                    with writer._db:
                        for statement in statements:
                            writer._db.execute(statement)
                before = path.read_bytes()
                self.assertEqual(read_project(path, {"action": "open"}), {"ok": False, "error": "unsupported_project"})
                self.assertEqual(path.read_bytes(), before)

    def require_cipher(self):
        try:
            return project_cipher.require_sqlcipher()
        except project_cipher.ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))

    def test_closed_encrypted_project_authenticates_all_reads_via_private_stdin(self) -> None:
        backend = self.require_cipher()
        encrypted = self.path.with_suffix(".WIRESIFTX")
        prefix = "  \tżółć\n exact synthetic key "
        phrase = prefix + "\x01" * (1023 - len(prefix.encode("utf-8"))) + " "
        fixture = replace(EXCHANGE, url="https://inventory.test/private-item?discarded-query", response_preview=b"secret-bytes",
                          response_bytes=12)
        with closing(Project(encrypted, password=phrase)) as writer:
            exchange_id = str(writer.append(fixture))
            journal = {item.name: item.read_bytes() for item in encrypted.parent.iterdir()}
            self.assertEqual(read_project(encrypted, {"action": "open", "_passphrase": phrase}),
                             {"ok": False, "error": "project_busy"})
            self.assertEqual({item.name: item.read_bytes() for item in encrypted.parent.iterdir()}, journal)
        before = encrypted.read_bytes()
        self.assertNotIn(fixture.response_preview, before)

        def bridge(command, stamp=None):
            args = [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(encrypted)]
            if stamp is not None:
                args.append(stamp)
            result = subprocess.run(args, input=json.dumps(command).encode("utf-8"), capture_output=True, check=True, timeout=5)
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"exact synthetic key", result.stdout)
            return json.loads(result.stdout)

        private = {"_passphrase": phrase}
        opened = bridge({"action": "open", **private})
        self.assertTrue(opened["ok"])
        stamp = opened["_projectStamp"]
        history = bridge({"action": "history", "query": "INVENTORY", **private}, stamp)
        self.assertEqual([row["id"] for row in history["rows"]], [exchange_id])
        resources = bridge({"action": "resources", "before": None, **private}, stamp)
        self.assertEqual([(row["id"], row["path"]) for row in resources["rows"]], [(exchange_id, "/private-item")])
        self.assertNotIn("discarded-query", repr(resources))
        message = bridge({"action": "message", "id": exchange_id, **private}, stamp)
        self.assertIn("secret-bytes", message["response"]["raw"])
        for password in ({}, {"_passphrase": phrase.strip()}, {"_passphrase": phrase + "x"}):
            self.assertEqual(bridge({"action": "history", **password}, stamp), {"ok": False, "error": "unlock_failed"})
        with closing(Project(encrypted, create=False, read_only=True, password=phrase)) as snapshot:
            self.assertEqual(snapshot.get_exchange_preview(int(exchange_id)).url, fixture.url)
            with self.assertRaises(backend.OperationalError):
                snapshot.append(fixture)
        self.assertEqual(encrypted.read_bytes(), before)
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])

        replacement = encrypted.with_name("replacement.wiresiftx")
        Project(replacement, password=phrase).close()
        replacement.replace(encrypted)
        self.assertEqual(bridge({"action": "resources", **private}, stamp), {"ok": False, "error": "project_changed"})

    def test_encrypted_history_and_preview_gate_large_fields_before_display(self) -> None:
        self.require_cipher()
        encrypted = self.path.with_suffix(".wiresiftx")
        phrase = "Synthetic large fields test"
        oversized = 3 * 1024 * 1024
        hidden = "x" * oversized + "out-of-view-marker"
        with closing(Project(encrypted, password=phrase)) as writer:
            exchange_id = writer.append(EXCHANGE)
            with writer._db:
                writer._db.execute("""
                    UPDATE exchanges SET method=?, url=?, request_headers=?, response_preview=zeroblob(?),
                        response_bytes=?, duration_ns=? WHERE id=?
                    """, (hidden, hidden, hidden, oversized, oversized, hidden, exchange_id))
        before = encrypted.read_bytes()

        opened = read_project(encrypted, {"action": "open", "_passphrase": phrase})
        self.assertTrue(opened["ok"])
        stamp = opened["_projectStamp"]
        row, = opened["rows"]
        self.assertEqual((row["method"], row["host"], row["durationMs"]), ("", "", None))
        filtered = read_project(encrypted, {"action": "history", "query": "out-of-view-marker", "_passphrase": phrase},
                                expected_stamp=stamp)
        self.assertTrue(filtered["ok"])
        self.assertEqual(filtered["rows"], [])
        resources = read_project(encrypted, {"action": "resources", "_passphrase": phrase}, expected_stamp=stamp)
        self.assertTrue(resources["ok"])
        self.assertEqual((resources["rows"], resources["omittedCount"]), ([], 1))
        message = read_project(encrypted, {"action": "message", "id": str(exchange_id), "_passphrase": phrase}, expected_stamp=stamp)
        self.assertTrue(message["ok"])
        self.assertTrue(message["request"]["headersOmitted"])
        self.assertEqual((message["response"]["bodyBytes"], message["response"]["bodyPreviewBytes"]), (oversized, 0))
        self.assertEqual(encrypted.read_bytes(), before)
        self.assertEqual(list(encrypted.parent.iterdir()), [encrypted])
