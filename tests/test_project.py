import json
import os
import sqlite3
import stat
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from threading import Barrier
from unittest.mock import patch

from tests.test_pcap import ipv4, pcap_header, pcap_record
from wiresift import project_cipher
from wiresift.model import (
    Annotation, BodyChunk, Exchange, HarProvenance, HttpClientSocket, HttpExchangePreview, HttpMessagePreview,
    HttpOpeningCandidate, HttpTimelineTiming, ImportedHarExchange, RelayConnection, TlsMetadata,
)
from wiresift.packet_archive import PacketArchive, TcpEndpointPair
from wiresift.project import (
    APPLICATION_ID, HISTORY_FILTER_LIMIT, HISTORY_FILTER_NAME_LIMIT, HISTORY_FILTER_QUERY_LIMIT,
    HTTP_OPENING_CANDIDATE_LIMIT, NOTE_LIMIT, SCHEMA_VERSION, HistoryFilterConflict, HistoryFilterLimit,
    Project, ProjectFormatError, SavedHistoryFilter, closed_project_signature, save_closed_har_import,
)


EXCHANGE = Exchange(
    started_ns=1_775_000_000_000_000_000,
    duration_ns=510_000,
    method="POST",
    url="http://127.0.0.1:8000/zażółć?q=100%25",
    status=203,
    request_headers=(("Content-Type", "application/octet-stream"), ("X-Local", "Żółć")),
    response_headers=(("Set-Cookie", "sample=a"), ("Set-Cookie", "sample=b")),
    request_preview=b"\x00\xff",
    response_preview=b"partial\n",
    request_bytes=2,
    response_bytes=95,
)

RELAY = RelayConnection(
    started_ns=1_775_000_000_000_000_000,
    duration_ns=510_000,
    client_endpoint="127.0.0.1:61000",
    upstream_endpoint="[::1]:8000",
    client_preview=b"\x00\xff",
    upstream_preview=b"\xa4\x00",
    client_bytes=2,
    upstream_bytes=95,
    client_eof=True,
    upstream_eof=False,
    outcome="timeout",
)

TLS = TlsMetadata(
    protocol="TLSv1.3",
    cipher="TLS_AES_256_GCM_SHA384",
    peer_sha256="0123456789abcdef" * 4,
    not_after_ns=1_900_000_000_000_000_000,
)

CLIENT_SOCKET = HttpClientSocket("127.0.0.1:61000", "127.0.0.1:8000", EXCHANGE.started_ns + 1)


def drop_http_socket_schema(database: sqlite3.Connection) -> None:
    database.execute("DROP TABLE history_filters")
    database.execute("DROP INDEX exchanges_http_opening")
    for column in ("client_endpoint", "listener_endpoint", "accepted_ns"):
        database.execute(f"ALTER TABLE exchanges DROP COLUMN {column}")
    database.execute("DROP INDEX offline_packets_http_opening")


class ProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "Zażółć #100%.wiresift"

    def test_round_trip_and_literal_search(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append(EXCHANGE)
            second = project.append(replace(EXCHANGE, url="http://127.0.0.1:8000/other"))

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get(first), EXCHANGE)
            self.assertEqual(reopened.history("ZAŻÓŁĆ")[0].id, first)
            self.assertEqual(reopened.history("ZAŻÓŁĆ")[0].response_bytes, EXCHANGE.response_bytes)
            self.assertEqual(reopened.history("%25")[0].id, first)
            self.assertEqual([row.id for row in reopened.history("203")], [second, first])
            self.assertEqual(reopened.history("POST", limit=1)[0].id, second)
            self.assertEqual(reopened.history(before_id=second)[0].id, first)
            self.assertEqual(reopened.history("missing"), [])
            self.assertIsNone(reopened.get(0))

    def test_reverse_history_cursor_keeps_a_bounded_live_snapshot(self) -> None:
        with closing(Project(self.path)) as project:
            ids = [project.append(replace(EXCHANGE, url=f"https://fixture.invalid/match/{number}")) for number in range(125)]
            newer = project.history("match", after_id=ids[24], through_id=ids[99], limit=50)
            self.assertEqual([row.id for row in newer], ids[25:75])
            self.assertEqual([row.id for row in project.history("match", before_id=ids[75], limit=3)], ids[72:75][::-1])
            project.append(replace(EXCHANGE, url="https://fixture.invalid/match/new"))
            self.assertEqual([row.id for row in project.history("match", after_id=ids[74], through_id=ids[99])], ids[75:100])
            with self.assertRaises(ValueError):
                project.history(before_id=ids[75], after_id=ids[74])

    def test_recorded_body_chunks_survive_reopen_and_legacy_prefix_stays_incomplete(self) -> None:
        body = bytes(range(256)) * 1025
        token = "0123456789abcdef0123456789abcdef"
        saved = replace(EXCHANGE, response_preview=body[:16 * 1024], response_bytes=len(body), capture_token=token)
        with closing(Project(self.path)) as writer:
            old_id = writer.append(EXCHANGE)
            for offset in range(0, len(body), 64 * 1024):
                writer.append_body_chunk(BodyChunk(token, "response", offset, body[offset:offset + 64 * 1024]))
            writer.append_http_batch((saved,))
            new_id = old_id + 1
        with closing(Project(self.path, create=False, read_only=True)) as reader:
            self.assertEqual(reader.get_exchange_body_chunk(old_id, "response", 0, 64).data,
                             EXCHANGE.response_preview)
            self.assertFalse(reader.get_exchange_body_chunk(old_id, "response", 0, 64).complete)
            result = reader.get_exchange_body_chunk(new_id, "response", 63 * 1024, 64 * 1024)
            self.assertEqual(result.data, body[63 * 1024:127 * 1024])
            self.assertEqual((result.available_bytes, result.total_bytes, result.complete),
                             (len(body), len(body), True))
            self.assertEqual(reader.get_exchange_body_chunk(new_id, "response", len(body), 1024).data, b"")
            with self.assertRaises(ValueError):
                reader.get_exchange_body_chunk(new_id, "response", len(body) + 1, 1024)
            self.assertIsNone(reader.get_exchange_body_chunk(new_id + 1, "response", 0, 1))

    def test_recorded_http_batch_commits_complete_bodies_and_rolls_back_together(self) -> None:
        token = "0123456789abcdef0123456789abcdef"
        request, response = b"synthetic-request", b"synthetic-response"
        saved = replace(EXCHANGE, request_preview=request, request_bytes=len(request),
                        response_preview=response, response_bytes=len(response), capture_token=token)
        events = (BodyChunk(token, "request", 0, request), BodyChunk(token, "response", 0, response))
        with closing(Project(self.path)) as writer:
            with self.assertRaises(sqlite3.IntegrityError):
                writer.append_recorded_http_batch((*events, replace(saved, response_bytes=0)))
            self.assertEqual(writer.history(), [])
            self.assertEqual(writer._db.execute("SELECT COUNT(*) FROM exchange_body_chunks").fetchone()[0], 0)
            writer.append_recorded_http_batch((*events, saved))
        with closing(Project(self.path, create=False, read_only=True)) as reader:
            row = reader.history()[0]
            self.assertEqual(reader.get_exchange_body_chunk(row.id, "request", 0, len(request)).data, request)
            body = reader.get_exchange_body_chunk(row.id, "response", 0, len(response))
            self.assertEqual((body.data, body.available_bytes, body.total_bytes, body.complete),
                             (response, len(response), len(response), True))

    def test_recorded_body_chunks_use_project_encryption(self) -> None:
        try:
            project_cipher.require_sqlcipher()
        except project_cipher.ProjectEncryptionUnavailable:
            self.skipTest("SQLCipher is unavailable")
        path = self.path.with_suffix(".wiresiftx")
        password = "synthetic-test-password"
        token = "1234567890abcdef1234567890abcdef"
        body = b"private-synthetic-payload-" * 5000
        saved = replace(EXCHANGE, response_preview=body[:16 * 1024], response_bytes=len(body), capture_token=token)
        with closing(Project(path, password=password)) as writer:
            for offset in range(0, len(body), 64 * 1024):
                writer.append_body_chunk(BodyChunk(token, "response", offset, body[offset:offset + 64 * 1024]))
            identifier = writer.append(saved)
        self.assertNotIn(b"private-synthetic-payload", path.read_bytes())
        with closing(Project(path, create=False, read_only=True, password=password)) as reader:
            part = reader.get_exchange_body_chunk(identifier, "response", 20000, 32768)
            self.assertEqual(part.data, body[20000:52768])
            self.assertTrue(part.complete)

    def test_v9_project_migrates_without_new_columns_or_chunk_table(self) -> None:
        with closing(Project(self.path)) as writer:
            identifier = writer.append(EXCHANGE)
            saved_filter = writer.save_history_filter("Earlier filter", "zażółć")
        with closing(sqlite3.connect(self.path)) as legacy, legacy:
            legacy.execute("DROP TABLE exchange_body_chunks")
            for column in (
                "request_available_bytes", "response_available_bytes",
                "request_first_line", "response_first_line",
            ):
                legacy.execute(f"ALTER TABLE exchanges DROP COLUMN {column}")
            legacy.execute("PRAGMA user_version = 9")

        with closing(Project(self.path, create=False)) as upgraded:
            self.assertEqual(upgraded.get(identifier), EXCHANGE)
            self.assertEqual(upgraded.history_filters(), [saved_filter])
            self.assertEqual(upgraded.get_exchange_body_chunk(identifier, "response", 0, 64).data,
                             EXCHANGE.response_preview)
            self.assertFalse(upgraded.get_exchange_body_chunk(identifier, "response", 0, 64).complete)
            self.assertFalse(upgraded.get_exchange_message_head(identifier, "request")[2])
            self.assertEqual(upgraded._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)

    def test_incomplete_staging_is_removed_before_the_next_capture(self) -> None:
        abandoned = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        current = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        with closing(Project(self.path)) as writer:
            writer.append_body_chunk(BodyChunk(abandoned, "response", 0, b"abandoned"))
        with closing(Project(self.path, create=False)) as writer:
            writer.append_body_chunk(BodyChunk(current, "response", 0, b"saved"))
            identifier = writer.append(replace(EXCHANGE, response_preview=b"saved", response_bytes=5,
                                               capture_token=current))
            self.assertEqual(writer._db.execute("SELECT COUNT(*) FROM exchange_body_chunks").fetchone()[0], 1)
        with closing(Project(self.path, create=False, read_only=True)) as reader:
            self.assertEqual(reader.get_exchange_body_chunk(identifier, "response", 0, 5).data, b"saved")

    def test_har_import_persists_provenance_and_deduplicates_by_archive_entry(self) -> None:
        try:
            project_cipher.require_sqlcipher()
        except project_cipher.ProjectEncryptionUnavailable:
            formats = ((".wiresift", None),)
        else:
            formats = ((".wiresift", None), (".wiresiftx", "synthetic-project-key"))
        digest = "a" * 64
        source_name = "Zażółć 🚦.har"
        request = replace(EXCHANGE, url="https://fixture.invalid/first", duration_ns=0,
                          request_preview=b"", request_bytes=0)
        first = ImportedHarExchange(request, 1, True, False, duration_known=False)
        second = ImportedHarExchange(replace(EXCHANGE, url="https://fixture.invalid/second"), 3, False, True)

        for suffix, password in formats:
            with self.subTest(suffix=suffix):
                path = self.path.with_suffix(suffix)
                with closing(Project(path, password=password)) as original:
                    captured = original.append(EXCHANGE)
                    self.assertEqual(original.har_imported_duration_flags([captured]), {})
                    self.assertIsNone(original.har_provenance(captured))

                stamp, imported, duplicates = save_closed_har_import(
                    path, digest, source_name, [first], password=password,
                    expected_stamp=":".join(map(str, closed_project_signature(path))),
                )
                self.assertEqual((imported, duplicates), (1, 0))
                stamp, imported, duplicates = save_closed_har_import(
                    path, digest, "Renamed.har", [first, second], password=password,
                    expected_stamp=":".join(map(str, stamp)),
                )
                self.assertEqual((imported, duplicates), (1, 1))
                settled, imported, duplicates = save_closed_har_import(
                    path, digest, source_name, [first, second], password=password,
                    expected_stamp=":".join(map(str, stamp)),
                )
                self.assertEqual((settled, imported, duplicates), (stamp, 0, 2))
                with closing(Project(path, create=False, read_only=True, password=password)) as project:
                    latest, earlier, original = [row.id for row in project.history()]
                    self.assertEqual(original, captured)
                    self.assertEqual(project.har_imported_duration_flags([latest, earlier, original]), {latest: True, earlier: False})
                    self.assertEqual(project.har_provenance(earlier), HarProvenance(digest, source_name, 1, True, False, False))
                    self.assertEqual(project.har_provenance(latest), HarProvenance(digest, "Renamed.har", 3, False, True))
                    self.assertEqual(project.get(earlier), first.exchange)
                    self.assertEqual(project.get(latest), second.exchange)
                    self.assertEqual(project.get(original), EXCHANGE)
                    earlier_metrics = project.get_exchange_metrics(earlier)
                    self.assertIsNone(earlier_metrics.duration_ns)
                    self.assertIsNone(earlier_metrics.request_bytes)
                    self.assertEqual(earlier_metrics.response_bytes, EXCHANGE.response_bytes)
                    latest_metrics = project.get_exchange_metrics(latest)
                    self.assertEqual(latest_metrics.duration_ns, EXCHANGE.duration_ns)
                    self.assertEqual(latest_metrics.request_bytes, EXCHANGE.request_bytes)
                    self.assertIsNone(latest_metrics.response_bytes)
                    original_metrics = project.get_exchange_metrics(original)
                    self.assertEqual(original_metrics.request_bytes, EXCHANGE.request_bytes)
                    self.assertEqual(original_metrics.response_bytes, EXCHANGE.response_bytes)
                if password is not None:
                    self.assertNotIn(source_name.encode("utf-8"), path.read_bytes())

    def test_failed_har_import_rolls_back_exchanges_and_provenance_table(self) -> None:
        with closing(Project(self.path)) as project:
            existing = project.append(EXCHANGE)
        before = self.path.read_bytes()
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        first = ImportedHarExchange(EXCHANGE, 1, False, False)
        invalid = ImportedHarExchange(replace(EXCHANGE, status=0), 2, False, False)
        with self.assertRaises(sqlite3.IntegrityError):
            save_closed_har_import(self.path, "b" * 64, "Fixture.har", [first, invalid], expected_stamp=stamp)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(":".join(map(str, closed_project_signature(self.path))), stamp)
        with closing(Project(self.path, create=False, read_only=True)) as project:
            self.assertEqual([row.id for row in project.history()], [existing])
            self.assertIsNone(project._db.execute(
                "SELECT 1 FROM main.sqlite_schema WHERE name = 'har_imported_exchanges'"
            ).fetchone())
        with self.assertRaises(ValueError):
            save_closed_har_import(self.path, "b" * 64, "Fixture.har", [first, first], expected_stamp=stamp)

    def test_har_import_rejects_an_altered_provenance_table_without_writing(self) -> None:
        with closing(Project(self.path)) as project:
            existing = project.append(EXCHANGE)
            project._db.execute("CREATE TABLE har_imported_exchanges (exchange_id INTEGER PRIMARY KEY)")
        before = self.path.read_bytes()
        stamp = ":".join(map(str, closed_project_signature(self.path)))
        item = ImportedHarExchange(EXCHANGE, 1, False, False)
        with self.assertRaises(ProjectFormatError):
            save_closed_har_import(self.path, "b" * 64, "Fixture.har", [item], expected_stamp=stamp)
        self.assertEqual(self.path.read_bytes(), before)
        with closing(Project(self.path, create=False, read_only=True)) as project:
            self.assertEqual(project.get(existing), EXCHANGE)
            with self.assertRaises(ProjectFormatError):
                project.har_provenance(existing)
            with self.assertRaises(ProjectFormatError):
                project.har_imported_duration_flags([existing])

    def test_client_socket_round_trips_and_metadata_read_loads_only_three_fields(self) -> None:
        ipv4 = replace(EXCHANGE, client_socket=CLIENT_SOCKET)
        ipv6 = replace(EXCHANGE, client_socket=HttpClientSocket("[::1]:61000", "[::1]:8000", 2**63 - 1))
        with closing(Project(self.path)) as project:
            first = project.append(ipv4)
            project.append_http_batch([ipv6, EXCHANGE])
            absent, second, _ = project.history()

        with closing(Project(self.path, create=False)) as reopened:
            read_columns = set()

            def authorize(action, table, column, _database, _trigger):
                if action == sqlite3.SQLITE_READ and table == "exchanges":
                    read_columns.add(column)
                return sqlite3.SQLITE_OK

            reopened._db.set_authorizer(authorize)
            self.assertEqual(reopened.get_http_client_socket(first), ipv4.client_socket)
            self.assertEqual(reopened.get_http_client_socket(second.id), ipv6.client_socket)
            self.assertIsNone(reopened.get_http_client_socket(absent.id))
            self.assertIsNone(reopened.get_http_client_socket(-1))
            self.assertEqual(read_columns, {"id", "client_endpoint", "listener_endpoint", "accepted_ns"})
            self.assertEqual(reopened.get(first), ipv4)
            self.assertEqual(reopened.get(second.id), ipv6)
            self.assertEqual(reopened.get(absent.id), EXCHANGE)

    def test_incomplete_or_malformed_client_socket_keeps_the_http_exchange_readable(self) -> None:
        with closing(Project(self.path)) as project:
            record_id = project.append(replace(EXCHANGE, client_socket=CLIENT_SOCKET))
            for case, client, listener, accepted in (
                ("partial", None, CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns),
                ("hostname", "localhost:61000", CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns),
                ("zone", "[::1%loopback]:61000", CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns),
                ("noncanonical IPv6", "[0:0:0:0:0:0:0:1]:61000", CLIENT_SOCKET.listener_endpoint,
                 CLIENT_SOCKET.accepted_ns),
                ("noncanonical port", "127.0.0.1:061000", CLIENT_SOCKET.listener_endpoint,
                 CLIENT_SOCKET.accepted_ns),
                ("large endpoint", CLIENT_SOCKET.client_endpoint, "x" * (128 * 1024), CLIENT_SOCKET.accepted_ns),
                ("invalid port", CLIENT_SOCKET.client_endpoint, "127.0.0.1:65536", CLIENT_SOCKET.accepted_ns),
                ("invalid timestamp", CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, 0),
                ("noninteger timestamp", CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, 2.5),
            ):
                with self.subTest(case=case):
                    project._db.execute(
                        "UPDATE exchanges SET client_endpoint = ?, listener_endpoint = ?, accepted_ns = ? WHERE id = ?",
                        (client, listener, accepted, record_id),
                    )
                    self.assertIsNone(project.get_http_client_socket(record_id))
                    self.assertEqual(project.get(record_id), EXCHANGE)
            project._db.execute(
                "UPDATE exchanges SET client_endpoint = CAST(x'ff' AS TEXT), accepted_ns = 1 WHERE id = ?", (record_id,),
            )
            self.assertIsNone(project.get_http_client_socket(record_id))
            self.assertEqual(project.get(record_id), EXCHANGE)

    def test_http_timeline_timing_uses_primary_key_and_only_timing_and_socket_columns(self) -> None:
        with closing(Project(self.path)) as project:
            identifier = project.append(replace(EXCHANGE, client_socket=CLIENT_SOCKET))
            columns = set()
            allowed = {"id", "client_endpoint", "listener_endpoint", "accepted_ns", "started_ns", "duration_ns"}

            def authorize(action, table, column, _database, _trigger):
                if action == sqlite3.SQLITE_READ and table == "exchanges":
                    columns.add(column)
                    if column not in allowed:
                        return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            statements = []
            project._db.set_authorizer(authorize)
            project._db.set_trace_callback(statements.append)
            try:
                self.assertEqual(project.get_http_timeline_timing(identifier, CLIENT_SOCKET), HttpTimelineTiming(
                    CLIENT_SOCKET.accepted_ns, EXCHANGE.started_ns, EXCHANGE.duration_ns,
                ))
            finally:
                project._db.set_trace_callback(None)
                project._db.set_authorizer(None)
            self.assertEqual(columns, allowed)
            (query,) = statements
            plan = [row[3] for row in project._db.execute("EXPLAIN QUERY PLAN " + query)]
            self.assertTrue(any("SEARCH" in item and "INTEGER PRIMARY KEY" in item for item in plan), plan)
            self.assertIsNone(project.get_http_timeline_timing(identifier + 1, CLIENT_SOCKET))

    def test_http_timeline_timing_rejects_legacy_and_masks_invalid_timings_independently(self) -> None:
        self._write_v1_project()
        with closing(Project(self.path, create=False)) as project:
            self.assertIsNone(project.get_http_timeline_timing(42, CLIENT_SOCKET))
            project._db.execute("PRAGMA ignore_check_constraints = ON")
            maximum = 2**63 - 1
            socket = replace(CLIENT_SOCKET, accepted_ns=maximum)
            project._db.execute(
                "UPDATE exchanges SET client_endpoint = ?, listener_endpoint = ?, accepted_ns = ? WHERE id = 42",
                (socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns),
            )
            for started, duration, expected in (
                (0, 0, HttpTimelineTiming(maximum, None, 0)),
                (float(maximum), 2.5, HttpTimelineTiming(maximum, None, None)),
                (1, -1, HttpTimelineTiming(maximum, 1, None)),
                (-10, b"invalid", HttpTimelineTiming(maximum, None, None)),
                (maximum, maximum, HttpTimelineTiming(maximum, maximum, maximum)),
            ):
                with self.subTest(started=started, duration=duration):
                    project._db.execute(
                        "UPDATE exchanges SET started_ns = ?, duration_ns = ? WHERE id = 42", (started, duration),
                    )
                    self.assertEqual(project.get_http_timeline_timing(42, socket), expected)
            for accepted in (0, -1, b"malformed", float(maximum)):
                project._db.execute("UPDATE exchanges SET accepted_ns = ? WHERE id = 42", (accepted,))
                self.assertIsNone(project.get_http_timeline_timing(42, socket))
            self.assertIsNone(project.get_http_timeline_timing(42, replace(socket, accepted_ns=maximum + 1)))

    def test_http_timeline_timing_rechecks_each_socket_field_after_another_connection_writes(self) -> None:
        with closing(Project(self.path)) as reader:
            record_id = reader.append(replace(EXCHANGE, client_socket=CLIENT_SOCKET))
            with closing(Project(self.path, create=False)) as writer:
                for socket in (
                    replace(CLIENT_SOCKET, client_endpoint="127.0.0.1:61001"),
                    replace(CLIENT_SOCKET, listener_endpoint="127.0.0.1:8001"),
                    replace(CLIENT_SOCKET, accepted_ns=CLIENT_SOCKET.accepted_ns + 1),
                ):
                    with self.subTest(socket=socket):
                        with writer._db:
                            writer._db.execute(
                                "UPDATE exchanges SET client_endpoint = ?, listener_endpoint = ?, accepted_ns = ? "
                                "WHERE id = ?",
                                (socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns, record_id),
                            )
                        self.assertIsNone(reader.get_http_timeline_timing(record_id, CLIENT_SOCKET))
                        self.assertEqual(reader.get_http_timeline_timing(record_id, socket), HttpTimelineTiming(
                            socket.accepted_ns, EXCHANGE.started_ns, EXCHANGE.duration_ns,
                        ))

    def test_http_opening_candidates_use_exact_endpoints_and_inclusive_inverse_window(self) -> None:
        client, listener = "[2001:db8::ab]:61000", "[2001:db8::cd]:8000"
        syn = 3_000_000_000
        first, last = syn - 100_000_000, syn + 2_000_000_000
        opening = replace(EXCHANGE, client_socket=HttpClientSocket(client, listener, syn))
        with closing(Project(self.path)) as project:
            last_id = project.append(replace(opening, client_socket=HttpClientSocket(client, listener, last)))
            first_id = project.append(replace(opening, client_socket=HttpClientSocket(client, listener, first)))
            duplicate_id = project.append(replace(opening, client_socket=HttpClientSocket(client, listener, first)))
            reversed_id = project.append(replace(opening, client_socket=HttpClientSocket(listener, client, syn)))
            project.append(EXCHANGE)
            for other_client, other_listener, accepted in (
                (client, listener, first - 1), (client, listener, last + 1),
                (client, "[2001:db8::cd]:800", syn), ("[2001:db8::ab]:61001", listener, syn),
                (client.upper(), listener, syn),
            ):
                project.append(replace(opening, client_socket=HttpClientSocket(other_client, other_listener, accepted)))
            invalid_id = project.append(opening)
            project._db.execute("UPDATE exchanges SET accepted_ns = ? WHERE id = ?", (syn + 0.5, invalid_id))
            self.assertEqual(project.http_opening_candidates(client, listener, syn), [
                HttpOpeningCandidate(first_id, first), HttpOpeningCandidate(duplicate_id, first),
                HttpOpeningCandidate(last_id, last),
            ])
            self.assertEqual(project.http_opening_candidates(listener, client, syn), [HttpOpeningCandidate(reversed_id, syn)])
            self.assertEqual(project.http_opening_candidates(client.upper(), listener, syn), [])
            self.assertEqual(project.http_opening_candidates(client, "localhost:8000", syn), [])

    def test_http_opening_candidates_handle_zero_and_signed_timestamp_boundaries(self) -> None:
        client, listener = CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint
        highest = 2**63 - 1
        with closing(Project(self.path)) as project:
            for accept in (0, 1, highest):
                identifier = project.append(replace(EXCHANGE, client_socket=HttpClientSocket(client, listener, accept)))
                if accept:
                    self.assertEqual(project.http_opening_candidates(client, listener, accept), [
                        HttpOpeningCandidate(identifier, accept),
                    ])
            self.assertEqual([row.accepted_ns for row in project.http_opening_candidates(
                client, listener, 1 - 2_000_000_000,
            )], [1])
            for unsupported in (0, -2_000_000_000, -(2**63) - 1, highest + 1, 0.5, True):
                with self.subTest(syn_ns=unsupported):
                    self.assertEqual(project.http_opening_candidates(client, listener, unsupported), [])

    def test_http_opening_candidates_run_a_bounded_covering_index_range(self) -> None:
        opening = replace(EXCHANGE, client_socket=CLIENT_SOCKET)
        query = (CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns)
        with closing(Project(self.path)) as project:
            project.append_http_batch([EXCHANGE] * 1_024)
            start = project.append(opening)
            project.append_http_batch([opening] * (HTTP_OPENING_CANDIDATE_LIMIT + 2))
            statements = []
            project._db.set_trace_callback(statements.append)
            try:
                rows = project.http_opening_candidates(*query)
            finally:
                project._db.set_trace_callback(None)
            self.assertEqual([row.exchange_id for row in rows], list(range(start, start + HTTP_OPENING_CANDIDATE_LIMIT)))
            self.assertTrue(all(row.accepted_ns == CLIENT_SOCKET.accepted_ns for row in rows))
            (sql,) = statements
            plan = [row[3] for row in project._db.execute("EXPLAIN QUERY PLAN " + sql)]
            self.assertTrue(any(
                "SEARCH" in item and "COVERING INDEX exchanges_http_opening" in item
                and "accepted_ns>? AND accepted_ns<?" in item for item in plan
            ), plan)
            self.assertFalse(any("TEMP B-TREE" in item for item in plan), plan)

    def test_http_opening_candidates_refuse_to_scan_a_project_missing_the_index(self) -> None:
        client, listener = CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint
        with closing(Project(self.path)) as project:
            project.append(replace(EXCHANGE, client_socket=CLIENT_SOCKET))
            project._db.execute("DROP INDEX exchanges_http_opening")
            with self.assertRaisesRegex(sqlite3.OperationalError, "no such index: exchanges_http_opening"):
                project.http_opening_candidates(client, listener, CLIENT_SOCKET.accepted_ns)

    def test_exchange_preview_preserves_recorded_fields_and_existing_tls_presence(self) -> None:
        sample = replace(EXCHANGE, request_preview=b"", response_headers=(), tls=TLS)
        with closing(Project(self.path)) as project:
            identifier = project.append(sample)
            without_tls = project.append(replace(sample, tls=None))
            partial_tls = project.append(replace(sample, tls=replace(TLS, cipher="")))
            self.assertEqual(project.get_exchange_preview(identifier), HttpExchangePreview(
                method=sample.method, url=sample.url, summary_truncated=False, status=sample.status,
                request=HttpMessagePreview(sample.request_headers, b"", sample.request_bytes),
                response=HttpMessagePreview((), sample.response_preview, sample.response_bytes),
                has_tls=True,
            ))
            for record_id in (without_tls, partial_tls):
                self.assertFalse(project.get_exchange_preview(record_id).has_tls)
                self.assertIsNone(project.get(record_id).tls)
            self.assertIsNone(project.get_exchange_preview(-1))

    def test_exchange_preview_bounds_persisted_metadata_and_leaves_full_record_unchanged(self) -> None:
        header_limit = 512 * 1024
        body_limit = 16 * 1024
        wide_headers = (("X-Wide", "雪" * (header_limit // 3)),)
        encoded = json.dumps(wide_headers, ensure_ascii=False)
        self.assertLess(len(encoded), header_limit)
        self.assertGreater(len(encoded.encode("utf-8")), header_limit)
        cookie_headers = EXCHANGE.response_headers + (("X-Padding", ""),)
        overhead = len(json.dumps(cookie_headers, ensure_ascii=False).encode("utf-8"))
        max_headers = EXCHANGE.response_headers + (("X-Padding", "a" * (header_limit - overhead)),)
        body = b"\x00\xff\x80\x01" * (body_limit // 4 + 1)
        sample = replace(
            EXCHANGE,
            method="Ż" * 257, url="http://127.0.0.1/" + "雪" * 8192,
            request_headers=wide_headers, response_headers=max_headers,
            request_preview=body, response_preview=body[::-1],
            request_bytes=len(body) + 32, response_bytes=len(body) + 48,
        )
        with closing(Project(self.path)) as project:
            identifier = project.append(sample)
        with closing(Project(self.path, create=False)) as project:
            preview = project.get_exchange_preview(identifier)
            self.assertEqual(preview.method, sample.method[:256])
            self.assertEqual(preview.url, sample.url[:8192])
            self.assertTrue(preview.summary_truncated)
            self.assertEqual(preview.request, HttpMessagePreview(None, body[:body_limit], sample.request_bytes))
            self.assertEqual(preview.response, HttpMessagePreview(
                max_headers, sample.response_preview[:body_limit], sample.response_bytes,
            ))
            self.assertEqual(project.get(identifier), sample)

    def test_exchange_preview_marks_summary_truncation_in_either_field(self) -> None:
        method = "Ż" * 256
        url = "雪" * 8192
        with closing(Project(self.path)) as project:
            for given_method, given_url, shortened in (
                (method, url, False), (method + "X", url, True), (method, url + "X", True),
            ):
                with self.subTest(method_chars=len(given_method), url_chars=len(given_url)):
                    identifier = project.append(replace(EXCHANGE, method=given_method, url=given_url))
                    preview = project.get_exchange_preview(identifier)
                    self.assertEqual((preview.method, preview.url), (method, url))
                    self.assertEqual(preview.summary_truncated, shortened)

    def test_exchange_preview_formats_legacy_scalar_header_values(self) -> None:
        with closing(Project(self.path)) as project:
            identifier = project.append(EXCHANGE)
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("UPDATE exchanges SET request_headers = ? WHERE id = ?", ('[["X-Test", 1]]', identifier))
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get_exchange_preview(identifier).request.headers, (("X-Test", "1"),))
            self.assertEqual(project.get(identifier).request_headers, (("X-Test", 1),))

    def test_open_never_creates_a_missing_file(self) -> None:
        with self.assertRaises(sqlite3.OperationalError):
            Project(self.path, create=False)
        self.assertFalse(self.path.exists())

    def test_rejects_an_unrelated_sqlite_file_without_rewriting_it(self) -> None:
        with closing(sqlite3.connect(self.path)) as unrelated, unrelated:
            unrelated.execute("CREATE TABLE elsewhere (value TEXT)")
            unrelated.execute("INSERT INTO elsewhere VALUES ('synthetic')")
        original = self.path.read_bytes()

        with self.assertRaises(ProjectFormatError):
            Project(self.path)

        self.assertEqual(self.path.read_bytes(), original)

    def test_rejects_newer_project_version(self) -> None:
        Project(self.path).close()
        with closing(sqlite3.connect(self.path)) as other, other:
            other.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

        with self.assertRaises(ProjectFormatError):
            Project(self.path)

    def test_rolls_back_invalid_append_and_can_continue(self) -> None:
        with closing(Project(self.path)) as project:
            with self.assertRaises(sqlite3.IntegrityError):
                project.append(replace(EXCHANGE, response_bytes=0))
            self.assertEqual(project.history(), [])
            self.assertEqual(project.get(project.append(EXCHANGE)), EXCHANGE)

    def test_batch_rollback_preserves_existing_exchanges(self) -> None:
        with closing(Project(self.path)) as project:
            saved = project.append(EXCHANGE)
            invalid = replace(EXCHANGE, response_bytes=0)
            with self.assertRaises(sqlite3.IntegrityError):
                project.append_http_batch([EXCHANGE] * 40 + [invalid])
            self.assertEqual([row.id for row in project.history()], [saved])
            self.assertEqual(project.get(saved), EXCHANGE)

    def test_batch_preserves_order_and_binary_data_after_reopen(self) -> None:
        second = replace(EXCHANGE, url="https://127.0.0.1:8000/second", request_preview=b"\x00\x80", tls=TLS)
        unknown_expiry = replace(second, tls=replace(TLS, not_after_ns=None))
        with closing(Project(self.path)) as project:
            project.append_http_batch(())
            project.append_http_batch([EXCHANGE] * 31 + [second, EXCHANGE, second])
            newest_id = project.append(unknown_expiry)

        with closing(Project(self.path, create=False)) as reopened:
            newest, last_group_tls, last_group_plain, first_group_tls, *older = reopened.history()
            self.assertEqual(newest.id, newest_id)
            self.assertEqual(len(older), 31)
            self.assertGreater(last_group_tls.id, first_group_tls.id)
            self.assertEqual(reopened.get(newest.id), unknown_expiry)
            self.assertEqual(reopened.get(last_group_tls.id), second)
            self.assertEqual(reopened.get(last_group_plain.id), EXCHANGE)
            self.assertEqual(reopened.get(first_group_tls.id), second)
            self.assertEqual(reopened.get(older[-1].id), EXCHANGE)

    def test_write_commits_while_another_connection_reads(self) -> None:
        with closing(Project(self.path)) as writer, closing(sqlite3.connect(self.path)) as reader:
            writer.append(EXCHANGE)
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 1)
            writer.append(EXCHANGE)
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 1)
            reader.commit()
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0], 2)

    def test_round_trip_binary_relay_and_page_metadata(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append_relay(RELAY)
            second = project.append_relay(replace(RELAY, upstream_endpoint="127.0.0.1:8080"))

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get_relay(first), RELAY)
            self.assertIsNone(reopened.get_relay(0))
            self.assertEqual([row.id for row in reopened.relay_history("TIMEOUT")], [second, first])
            self.assertEqual(reopened.relay_history("[::1]", limit=1)[0].id, first)
            earlier = reopened.relay_history(before_id=second)[0]
            self.assertEqual(earlier.id, first)
            self.assertEqual(earlier.upstream_bytes, RELAY.upstream_bytes)
            self.assertIs(earlier.client_eof, True)
            self.assertIs(earlier.upstream_eof, False)

    def test_parallel_open_migrates_v1_and_preserves_http_data(self) -> None:
        self._write_v1_project()
        both_saw_v1 = Barrier(2)
        migrate = Project._migrate

        def wait_before_migrating(project: Project) -> None:
            both_saw_v1.wait(timeout=5)
            migrate(project)

        def open_project() -> None:
            with closing(Project(self.path, create=False)) as project:
                self.assertEqual(project.get(42), EXCHANGE)
                self.assertEqual(project.relay_history(), [])
                self.assertEqual(project.annotation(42), Annotation())

        with patch.object(Project, "_migrate", wait_before_migrating):
            with ThreadPoolExecutor(max_workers=2) as pool:
                readers = [pool.submit(open_project) for _ in range(2)]
                for reader in readers:
                    reader.result(timeout=8)

        with closing(sqlite3.connect(self.path)) as migrated:
            self.assertEqual(migrated.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(migrated.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get_relay(project.append_relay(RELAY)), RELAY)

    def test_failed_migration_rolls_back_schema_change(self) -> None:
        self._write_v1_project()
        create_annotation_table = Project._create_annotation_table

        def fail_after_schema_change(project: Project) -> None:
            create_annotation_table(project)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(Project, "_create_annotation_table", fail_after_schema_change):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)

        with closing(sqlite3.connect(self.path)) as previous:
            self.assertEqual(previous.execute("PRAGMA user_version").fetchone()[0], 1)
            tables = previous.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            self.assertEqual(tables, [("exchanges",)])

        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get(42), EXCHANGE)

    def test_v2_migration_preserves_http_and_relay_data_and_can_store_annotations(self) -> None:
        self._write_v2_project()
        annotation = Annotation(note="QA — błąd po otwarciu 🐞\n再現済み", bookmarked=True)
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get(42), EXCHANGE)
            self.assertEqual(project.get_relay(12), RELAY)
            self.assertEqual(project.annotation(42), Annotation())
            project.save_annotation(42, annotation)

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.annotation(42), annotation)
            self.assertIs(reopened.history()[0].bookmarked, True)
            self.assertEqual(reopened.get_relay(12), RELAY)

    def test_v3_migration_preserves_existing_data_and_adds_nullable_tls_fields(self) -> None:
        self._write_v3_project()
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(project.get(42), EXCHANGE)
            self.assertIsNone(project.get(42).tls)
            self.assertEqual(project.get_relay(12), RELAY)
            self.assertEqual(project.annotation(42), Annotation("Synthetic QA note 🐞", True))
            captured = replace(EXCHANGE, url="https://127.0.0.1:8000/synthetic", tls=TLS)
            row_id = project.append(captured)

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get(row_id), captured)
            self.assertEqual(reopened.history(bookmarked_only=True)[0].id, 42)
            self.assertEqual(reopened._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)

    def test_v5_migration_adds_endpoint_pair_index_and_preserves_packet_metadata(self) -> None:
        capture = self.path.with_suffix(".pcap")
        capture.write_bytes(
            pcap_header("<", linktype=101) + pcap_record("<", ipv4()) + pcap_record("<", ipv4(reverse=True)),
        )
        with closing(Project(self.path)) as project:
            exchange_id = project.append(EXCHANGE)
            source = project.packet_archive.import_capture(capture)
            packets = project.packet_archive.packets(source.source_id)
        with closing(sqlite3.connect(self.path)) as legacy, legacy:
            legacy.execute("DROP INDEX offline_packets_tcp_pair")
            drop_http_socket_schema(legacy)
            legacy.execute("PRAGMA user_version = 5")

        add_index = PacketArchive.add_tcp_pair_index

        def fail_after_index(archive: PacketArchive) -> None:
            add_index(archive)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(PacketArchive, "add_tcp_pair_index", fail_after_index):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)
        with closing(sqlite3.connect(self.path)) as legacy:
            self.assertEqual(legacy.execute("PRAGMA user_version").fetchone()[0], 5)
            indexes = legacy.execute("PRAGMA index_list(offline_packets)").fetchall()
            self.assertNotIn("offline_packets_tcp_pair", [index[1] for index in indexes])

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(reopened.get(exchange_id), EXCHANGE)
            self.assertEqual(reopened.packet_archive.sources(), [source])
            pair = TcpEndpointPair(0, 0, "192.0.2.10:32170", "192.0.2.20:4000")
            self.assertEqual(reopened.packet_archive.packets(source.source_id, pair=pair), packets)
            indexes = reopened._db.execute("PRAGMA index_list(offline_packets)").fetchall()
            self.assertIn("offline_packets_tcp_pair", [index["name"] for index in indexes])

    def test_v6_migration_keeps_tcp_index_and_rolls_back_client_socket_changes_on_failure(self) -> None:
        with closing(Project(self.path)) as project:
            legacy_id = project.append(EXCHANGE)
        with closing(sqlite3.connect(self.path)) as legacy, legacy:
            drop_http_socket_schema(legacy)
            legacy.execute("PRAGMA user_version = 6")

        add_index = PacketArchive.add_http_opening_index

        def fail_after_index(archive: PacketArchive) -> None:
            add_index(archive)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(PacketArchive, "add_http_opening_index", fail_after_index):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)
        with closing(sqlite3.connect(self.path)) as legacy:
            self.assertEqual(legacy.execute("PRAGMA user_version").fetchone()[0], 6)
            self.assertNotIn("client_endpoint", [row[1] for row in legacy.execute("PRAGMA table_info(exchanges)")])
            indexes = {row[1] for row in legacy.execute("PRAGMA index_list(offline_packets)")}
            self.assertIn("offline_packets_tcp_pair", indexes)
            self.assertNotIn("offline_packets_http_opening", indexes)

        with closing(Project(self.path, create=False)) as migrated:
            self.assertEqual(migrated._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(migrated.get(legacy_id), EXCHANGE)
            self.assertIsNone(migrated.get_http_client_socket(legacy_id))
            indexes = {row["name"] for row in migrated._db.execute("PRAGMA index_list(offline_packets)")}
            self.assertTrue({"offline_packets_tcp_pair", "offline_packets_http_opening"} <= indexes)
            new_id = migrated.append(replace(EXCHANGE, client_socket=CLIENT_SOCKET))
            self.assertEqual(migrated.get_http_client_socket(new_id), CLIENT_SOCKET)

    def test_v7_migration_adds_http_index_atomically_and_preserves_packet_index(self) -> None:
        sample = replace(EXCHANGE, client_socket=CLIENT_SOCKET)
        oversized = "x" * (256 * 1024)
        with closing(Project(self.path)) as project:
            record_id = project.append(sample)
            with project._db:
                project._db.execute("DROP TABLE history_filters")
                project._db.execute("DROP INDEX exchanges_http_opening")
                project._db.execute("PRAGMA user_version = 7")
            malformed = project.append(replace(sample, client_socket=replace(CLIENT_SOCKET, client_endpoint=oversized)))
            page_size = project._db.execute("PRAGMA page_size").fetchone()[0]
            page_count = project._db.execute("PRAGMA page_count").fetchone()[0]

        add_index = Project._add_http_opening_candidates_index

        def fail_after_index(project: Project) -> None:
            add_index(project)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(Project, "_add_http_opening_candidates_index", fail_after_index):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)
        with closing(sqlite3.connect(self.path)) as legacy:
            self.assertEqual(legacy.execute("PRAGMA user_version").fetchone()[0], 7)
            indexes = {row[1] for row in legacy.execute("PRAGMA index_list(exchanges)")}
            self.assertNotIn("exchanges_http_opening", indexes)
            self.assertIn("offline_packets_http_opening", {row[1] for row in legacy.execute(
                "PRAGMA index_list(offline_packets)",
            )})

        query = (CLIENT_SOCKET.client_endpoint, CLIENT_SOCKET.listener_endpoint, CLIENT_SOCKET.accepted_ns)
        with patch.object(PacketArchive, "add_http_opening_index", side_effect=AssertionError("v7 index already present")):
            with closing(Project(self.path, create=False)) as migrated:
                self.assertEqual(migrated._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                self.assertEqual(migrated.get(record_id), sample)
                self.assertEqual(migrated.get(malformed), EXCHANGE)
                indexed_page_count = migrated._db.execute("PRAGMA page_count").fetchone()[0]
                self.assertLess((indexed_page_count - page_count) * page_size, len(oversized) // 2)
                self.assertEqual(migrated.http_opening_candidates(*query), [
                    HttpOpeningCandidate(record_id, CLIENT_SOCKET.accepted_ns),
                ])

    def test_v8_migration_rolls_back_new_table_and_preserves_http_index(self) -> None:
        sample = replace(EXCHANGE, client_socket=CLIENT_SOCKET)
        with closing(Project(self.path)) as project:
            record_id = project.append(sample)
            with project._db:
                project._db.execute("DROP TABLE history_filters")
                project._db.execute("PRAGMA user_version = 8")

        create = Project._create_history_filter_table

        def fail_after_table(project: Project) -> None:
            create(project)
            raise sqlite3.OperationalError("synthetic migration failure")

        with patch.object(Project, "_create_history_filter_table", fail_after_table):
            with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration failure"):
                Project(self.path, create=False)
        with closing(sqlite3.connect(self.path)) as legacy:
            self.assertEqual(legacy.execute("PRAGMA user_version").fetchone()[0], 8)
            self.assertIsNone(legacy.execute("SELECT 1 FROM sqlite_schema WHERE name = 'history_filters'").fetchone())

        with patch.object(Project, "_add_http_opening_candidates_index", side_effect=AssertionError("v8 index exists")):
            with closing(Project(self.path, create=False)) as migrated:
                self.assertEqual(migrated._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                self.assertEqual(migrated.history_filters(), [])
                self.assertEqual(migrated.get(record_id), sample)
                socket = sample.client_socket
                self.assertEqual(migrated.http_opening_candidates(
                    socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns,
                ), [HttpOpeningCandidate(record_id, socket.accepted_ns)])
                saved = migrated.save_history_filter("Migrated filter", "zażółć")
        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.history_filters(), [saved])

    def test_saved_history_filters_reopen_apply_and_delete_stable_ids(self) -> None:
        unavailable = replace(EXCHANGE, status=503)
        with closing(Project(self.path)) as project:
            chosen = project.append(unavailable)
            project.append(unavailable)
            other_status = project.append(EXCHANGE)
            project.save_annotation(chosen, Annotation(bookmarked=True))
            project.save_annotation(other_status, Annotation(bookmarked=True))
            selected = project.save_history_filter("  Straße  ", "  ŻÓŁĆ  ", status_class=5, bookmarked_only=True)
            bookmarks = project.save_history_filter("  日本語  ", "  ", bookmarked_only=True)
            self.assertEqual(selected, SavedHistoryFilter(selected.id, "Straße", "ŻÓŁĆ", 5, True))
            self.assertEqual(bookmarks, SavedHistoryFilter(bookmarks.id, "日本語", "", None, True))
            with self.assertRaises(HistoryFilterConflict):
                project.save_history_filter("STRASSE", "different query", status_class=1)

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.history_filters(), [selected, bookmarks])
            rows = reopened.history(
                selected.query, status_class=selected.status_class, bookmarked_only=selected.bookmarked_only,
            )
            self.assertEqual([row.id for row in rows], [chosen])
            self.assertTrue(reopened.delete_history_filter(bookmarks))
            replacement = reopened.save_history_filter(bookmarks.name, "")
            self.assertGreater(replacement.id, bookmarks.id)
            self.assertFalse(reopened.delete_history_filter(bookmarks))
            self.assertEqual(reopened.history_filters(), [selected, replacement])

    def test_saved_history_filter_delete_rejects_replaced_snapshot_on_another_connection(self) -> None:
        Project(self.path).close()
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("DROP TABLE history_filters")
            database.execute("""
                CREATE TABLE history_filters (
                    id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE, name_key TEXT UNIQUE, query TEXT COLLATE NOCASE,
                    status_class INTEGER, bookmarked_only INTEGER
                )
            """)

        with closing(Project(self.path, create=False)) as view, closing(Project(self.path, create=False)) as writer:
            original = view.save_history_filter("Synthetic", "Query")
            for fields in (
                {"name": "synthetic"}, {"query": "query"}, {"status_class": 2}, {"bookmarked_only": True},
            ):
                with self.subTest(fields=fields):
                    self.assertTrue(writer.delete_history_filter(original))
                    changed = replace(original, **fields)
                    replacement = writer.save_history_filter(
                        changed.name, changed.query,
                        status_class=changed.status_class, bookmarked_only=changed.bookmarked_only,
                    )
                    self.assertEqual(replacement, changed)
                    self.assertFalse(view.delete_history_filter(original))
                    self.assertEqual(view.history_filters(), [replacement])
                    self.assertTrue(writer.delete_history_filter(replacement))
                    self.assertEqual(writer.save_history_filter(original.name, original.query), original)

    def test_saved_history_filter_validates_fields_without_partial_writes(self) -> None:
        with closing(Project(self.path)) as project:
            for name, query, status_class, bookmark in (
                (" \t ", "", None, False), ("界" * (HISTORY_FILTER_NAME_LIMIT + 1), "", None, False),
                ("filter", "界" * (HISTORY_FILTER_QUERY_LIMIT + 1), None, False), ("filter", "", True, False),
                ("filter", "", 6, False), ("filter", "", 0, False), ("filter", "", None, 1),
                ("bad\0name", "", None, False), ("filter", "bad\0query", None, False),
                ("filter", "\ud800", None, False), (None, "", None, False), ("filter", b"query", None, False),
            ):
                with self.subTest(name=name, status_class=status_class, bookmark=bookmark), self.assertRaises(ValueError):
                    project.save_history_filter(name, query, status_class=status_class, bookmarked_only=bookmark)
            with self.assertRaises(ValueError):
                project.delete_history_filter(True)
            self.assertEqual(project.history_filters(), [])
            maximum_name = "界" * HISTORY_FILTER_NAME_LIMIT
            maximum_query = "🍐" * HISTORY_FILTER_QUERY_LIMIT
            saved = project.save_history_filter(f" {maximum_name} ", f" {maximum_query} ")
            self.assertEqual((saved.name, saved.query), (maximum_name, maximum_query))
            self.assertEqual(project.history_filters(), [saved])

    def test_saved_history_filters_reject_malformed_and_oversized_saved_rows(self) -> None:
        with closing(Project(self.path)) as project:
            saved = project.save_history_filter("Synthetic", "")
            project._db.execute("PRAGMA ignore_check_constraints = ON")
            for values in (
                ("oversized" * (128 * 1024), "", None, 0), ("Synthetic", "oversized" * (128 * 1024), None, 0),
                ("Synthetic", "x" * (HISTORY_FILTER_QUERY_LIMIT + 1), None, 0),
                (" ", "", None, 0), ("Synthetic\0invalid", "", None, 0), ("Synthetic", b"wrong SQL type", None, 0),
                ("Synthetic", "", 2.5, 0), ("Synthetic", "", None, b"wrong SQL type"),
            ):
                project._db.execute(
                    "UPDATE history_filters SET name = ?, query = ?, status_class = ?, bookmarked_only = ? WHERE id = ?",
                    (*values, saved.id),
                )
                with self.assertRaises(ProjectFormatError):
                    project.history_filters()
            project._db.execute(
                "UPDATE history_filters SET name = ?, query = CAST(x'ff' AS TEXT), status_class = NULL, "
                "bookmarked_only = 0 WHERE id = ?", (saved.name, saved.id),
            )
            with self.assertRaises(ProjectFormatError):
                project.history_filters()

    def test_project_rejects_duplicate_saved_filter_ids_without_writing(self) -> None:
        Project(self.path).close()
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("PRAGMA journal_mode = DELETE")
            database.execute("DROP TABLE history_filters")
            database.execute("""
                CREATE TABLE history_filters (
                    id INTEGER, name TEXT, name_key TEXT, query TEXT, status_class INTEGER, bookmarked_only INTEGER
                )
            """)
            database.executemany("INSERT INTO history_filters VALUES (1, ?, ?, '', NULL, 0)", (
                ("Synthetic first", "synthetic first"), ("Synthetic second", "synthetic second"),
            ))
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ProjectFormatError, "saved history filter table"):
            Project(self.path, create=False)
        self.assertEqual(self.path.read_bytes(), before)

    def test_saved_history_filter_writers_share_name_and_capacity_limits(self) -> None:
        Project(self.path).close()

        def run_pair(names):
            barrier = Barrier(2)

            def save(name):
                with closing(Project(self.path, create=False)) as project:
                    barrier.wait(timeout=5)
                    try:
                        project.save_history_filter(name, "")
                    except (HistoryFilterConflict, HistoryFilterLimit) as failure:
                        return type(failure)
                    return SavedHistoryFilter

            with ThreadPoolExecutor(max_workers=2) as pool:
                return list(pool.map(save, names))

        self.assertCountEqual(run_pair(("Straße", "STRASSE")), [SavedHistoryFilter, HistoryFilterConflict])
        with closing(Project(self.path, create=False)) as project:
            for number in range(HISTORY_FILTER_LIMIT - 2):
                project.save_history_filter(f"Filter {number}", "")
        self.assertCountEqual(run_pair(("Last spot A", "Last spot B")), [SavedHistoryFilter, HistoryFilterLimit])
        with closing(Project(self.path, create=False)) as project:
            self.assertEqual(len(project.history_filters()), HISTORY_FILTER_LIMIT)
            with self.assertRaises(HistoryFilterConflict):
                project.save_history_filter("strasse", "")
            project._db.execute(
                "INSERT INTO history_filters (name, name_key, query, bookmarked_only) VALUES ('Extra', 'extra', '', 0)",
            )
            with self.assertRaises(ProjectFormatError):
                project.history_filters()

    def test_bookmark_filter_combines_with_search_and_paginates_matching_rows(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append(EXCHANGE)
            second = project.append(replace(EXCHANGE, url="http://127.0.0.1:8000/other"))
            newest_bookmark = project.append(EXCHANGE)
            newest_unbookmarked = project.append(EXCHANGE)
            for record_id in (first, second, newest_bookmark):
                project.save_annotation(record_id, Annotation(bookmarked=True))

            general = project.history(limit=1)[0]
            self.assertEqual(general.id, newest_unbookmarked)
            self.assertIs(general.bookmarked, False)
            page = project.history("ZAŻÓŁĆ", bookmarked_only=True, limit=1)
            self.assertEqual([row.id for row in page], [newest_bookmark])
            self.assertEqual(
                [row.id for row in project.history("ZAŻÓŁĆ", bookmarked_only=True, before_id=page[0].id)],
                [first],
            )

    def test_status_class_matches_response_codes_and_combines_with_history_filters(self) -> None:
        jobs = replace(EXCHANGE, url="http://127.0.0.1:8000/jobs/500")
        with closing(Project(self.path)) as project:
            first = project.append(replace(jobs, status=500))
            project.append(replace(jobs, status=503))
            last = project.append(replace(jobs, status=599))
            success = project.append(replace(jobs, status=200))
            other = project.append(replace(EXCHANGE, status=503))
            for record_id in (first, last, success, other):
                project.save_annotation(record_id, Annotation(bookmarked=True))

            self.assertEqual(project.history("500", limit=1)[0].id, success)
            filters = {"query": "500", "status_class": 5, "bookmarked_only": True, "limit": 1}
            (newest,) = project.history(**filters)
            self.assertEqual(newest.id, last)
            self.assertEqual([row.id for row in project.history(**filters, before_id=newest.id)], [first])
            self.assertEqual(project.history(**filters, before_id=first), [])
            self.assertEqual([row.id for row in project.history(status_class=2, query="500")], [success])
            for invalid in (0, 6, True, 5.0):
                with self.subTest(status_class=invalid), self.assertRaises(ValueError):
                    project.history(status_class=invalid)

    def test_annotation_update_limits_and_clear(self) -> None:
        with closing(Project(self.path)) as project:
            record_id = project.append(EXCHANGE)
            note = Annotation(note="🐞" * NOTE_LIMIT)
            project.save_annotation(record_id, note)
            self.assertEqual(project.annotation(record_id), note)

            with self.assertRaises(ValueError):
                project.save_annotation(record_id, Annotation(note=note.note + "!"))
            self.assertEqual(project.annotation(record_id), note)
            with self.assertRaises(LookupError):
                project.save_annotation(record_id + 1, Annotation(bookmarked=True))
            with self.assertRaises(LookupError):
                project.save_annotation(record_id + 1, Annotation())

            project.save_annotation(record_id, Annotation(note=note.note, bookmarked=True))
            self.assertIs(project.history()[0].bookmarked, True)
            project.save_annotation(record_id, Annotation())
            self.assertEqual(project.annotation(record_id), Annotation())
            self.assertEqual(project.history(bookmarked_only=True), [])

    def test_sqlite_full_leaves_existing_records_intact(self) -> None:
        with closing(Project(self.path)) as project:
            first = project.append_relay(RELAY)
            max_pages = project._db.execute("PRAGMA max_page_count").fetchone()[0]
            used_pages = project._db.execute("PRAGMA page_count").fetchone()[0]
            page_size = project._db.execute("PRAGMA page_size").fetchone()[0]
            project._db.execute(f"PRAGMA max_page_count = {used_pages}")
            oversized = replace(RELAY, client_preview=bytes(page_size * 2), client_bytes=page_size * 2)

            with self.assertRaises(sqlite3.OperationalError) as failure:
                project.append_relay(oversized)

            self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertEqual([row.id for row in project.relay_history()], [first])
            self.assertEqual(project.get_relay(first), RELAY)
            project._db.execute(f"PRAGMA max_page_count = {max_pages}")
            self.assertEqual(project.get_relay(project.append_relay(RELAY)), RELAY)

    def test_recovers_after_a_process_exits_inside_a_write(self) -> None:
        with closing(Project(self.path)) as project:
            recorded = project.append_relay(RELAY)

        script = dedent("""
            import os
            import sys
            from pathlib import Path
            from wiresift.project import Project

            project = Project(Path(sys.argv[1]), create=False)
            project._db.execute("BEGIN IMMEDIATE")
            project._db.execute("DELETE FROM relay_connections")
            os._exit(23)
        """)
        interrupted = subprocess.run([sys.executable, "-c", script, str(self.path)], timeout=10)
        self.assertEqual(interrupted.returncode, 23)

        with closing(Project(self.path, create=False)) as reopened:
            self.assertEqual(reopened.get_relay(recorded), RELAY)
            self.assertEqual(reopened.get_relay(reopened.append_relay(RELAY)), RELAY)

    def _write_v1_project(self) -> None:
        with closing(sqlite3.connect(self.path)) as previous, previous:
            previous.execute("PRAGMA journal_mode = WAL")
            previous.executescript(f"""
                CREATE TABLE exchanges (
                    id INTEGER PRIMARY KEY,
                    started_ns INTEGER NOT NULL,
                    duration_ns INTEGER NOT NULL CHECK(duration_ns >= 0),
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    status INTEGER NOT NULL CHECK(status BETWEEN 100 AND 599),
                    request_headers TEXT NOT NULL,
                    response_headers TEXT NOT NULL,
                    request_preview BLOB NOT NULL,
                    response_preview BLOB NOT NULL,
                    request_bytes INTEGER NOT NULL CHECK(request_bytes >= length(request_preview)),
                    response_bytes INTEGER NOT NULL CHECK(response_bytes >= length(response_preview))
                );
                PRAGMA application_id = {APPLICATION_ID};
                PRAGMA user_version = 1;
            """)
            previous.execute(
                "INSERT INTO exchanges VALUES (42, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    EXCHANGE.started_ns,
                    EXCHANGE.duration_ns,
                    EXCHANGE.method,
                    EXCHANGE.url,
                    EXCHANGE.status,
                    json.dumps(EXCHANGE.request_headers, ensure_ascii=False),
                    json.dumps(EXCHANGE.response_headers, ensure_ascii=False),
                    EXCHANGE.request_preview,
                    EXCHANGE.response_preview,
                    EXCHANGE.request_bytes,
                    EXCHANGE.response_bytes,
                ),
            )

    def _write_v2_project(self) -> None:
        self._write_v1_project()
        with closing(sqlite3.connect(self.path)) as previous, previous:
            previous.executescript("""
                CREATE TABLE relay_connections (
                    id INTEGER PRIMARY KEY,
                    started_ns INTEGER NOT NULL,
                    duration_ns INTEGER NOT NULL CHECK(duration_ns >= 0),
                    client_endpoint TEXT NOT NULL,
                    upstream_endpoint TEXT NOT NULL,
                    client_preview BLOB NOT NULL,
                    upstream_preview BLOB NOT NULL,
                    client_bytes INTEGER NOT NULL CHECK(client_bytes >= length(client_preview)),
                    upstream_bytes INTEGER NOT NULL CHECK(upstream_bytes >= length(upstream_preview)),
                    client_eof INTEGER NOT NULL CHECK(client_eof IN (0, 1)),
                    upstream_eof INTEGER NOT NULL CHECK(upstream_eof IN (0, 1)),
                    outcome TEXT NOT NULL
                );
                PRAGMA user_version = 2;
            """)
            previous.execute(
                "INSERT INTO relay_connections VALUES (12, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    RELAY.started_ns,
                    RELAY.duration_ns,
                    RELAY.client_endpoint,
                    RELAY.upstream_endpoint,
                    RELAY.client_preview,
                    RELAY.upstream_preview,
                    RELAY.client_bytes,
                    RELAY.upstream_bytes,
                    RELAY.client_eof,
                    RELAY.upstream_eof,
                    RELAY.outcome,
                ),
            )

    def _write_v3_project(self) -> None:
        self._write_v2_project()
        with closing(sqlite3.connect(self.path)) as previous, previous:
            previous.executescript("""
                CREATE TABLE exchange_annotations (
                    exchange_id INTEGER PRIMARY KEY REFERENCES exchanges(id) ON DELETE CASCADE,
                    note TEXT NOT NULL,
                    bookmarked INTEGER NOT NULL CHECK(bookmarked IN (0, 1))
                );
                CREATE INDEX bookmarked_exchanges ON exchange_annotations(exchange_id) WHERE bookmarked = 1;
                PRAGMA user_version = 3;
            """)
            previous.execute("INSERT INTO exchange_annotations VALUES (?, ?, ?)", (42, "Synthetic QA note 🐞", 1))

    @unittest.skipUnless(os.name == "posix", "requires POSIX project file permissions")
    def test_new_project_and_journal_are_private(self) -> None:
        with closing(Project(self.path)) as project:
            project.append(EXCHANGE)
            journal_path = Path(f"{self.path}-wal")
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(journal_path.stat().st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
