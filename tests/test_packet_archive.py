"""Verify offline capture persistence using in-memory-generated fixture bytes."""

from dataclasses import FrozenInstanceError, replace
import hashlib
from pathlib import Path
import sqlite3
from struct import pack
import tempfile
import unittest
from unittest.mock import patch

from tests.test_pcap import block, enhanced_packet, interface, ipv4, ipv6, option, section_header, tcp_segment
from wiresift.packet_archive import (
    HTTP_CLIENT_OPENING_LIMIT, PAGE_SIZE, PacketArchive, PacketImportCancelled, PacketSourceMismatch,
    TcpEndpointPair, http_opening_matches_accept, read_tcp_pair_source,
)
from wiresift.pcap import CaptureError, CaptureLimitError, ImportLimits


_SYNTHETIC_PAYLOAD = b"SYNTHETIC_PAYLOAD_KEEP_OUT_OF_PROJECT"


class PacketArchiveTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.project_path = self.directory / "fixture.sqlite"
        self.path = self.directory / "owned-device\u202e.pcapng"
        self.db = self.connect()
        self.archive = PacketArchive(self.db)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.archive.initialize()

    def connect(self, *, rows=False):
        db = sqlite3.connect(self.project_path)
        self.addCleanup(db.close)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA journal_mode = WAL")
        if rows:
            db.row_factory = sqlite3.Row
        return db

    def write(self, records: bytes, *, path=None):
        target = self.path if path is None else path
        target.write_bytes(records)
        return target

    def fixture(self):
        frame = ipv4(segment=tcp_segment(payload=_SYNTHETIC_PAYLOAD))
        reverse = ipv4(reverse=True)
        return (
            section_header("<")
            + interface("<", 101)
            + interface("<", 276)
            + block("<", 10, b"SYNTHETIC_KEY_MATERIAL!!")
            + enhanced_packet(
                "<", 0, 100, frame[:47], original=len(frame),
                options=option("<", 2, pack("<I", 1)) + option("<", 4, pack("<Q", 0)),
            )
            + enhanced_packet(
                "<", 0, 101, reverse,
                options=option("<", 2, pack("<I", 2)) + option("<", 4, pack("<Q", 7)),
            )
            + block("<", 5, pack("<III", 0, 0, 102) + option("<", 5, pack("<Q", 7)))
            + section_header(">", version=(3, 0))
            + block(">", 6, b"")
            + section_header(">")
            + interface(">", 101)
            + enhanced_packet(">", 0, 105, ipv6())
        )

    def test_import_summary_packets_and_stats_reopen(self):
        data = self.fixture()
        saved = self.archive.import_capture(self.write(data))
        self.assertEqual(saved.name, "owned-device .pcapng")
        self.assertEqual(saved.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(saved.input_bytes, len(data))
        self.assertEqual((saved.interface_count, saved.packet_count, saved.tcp_packet_count), (3, 3, 3))
        self.assertEqual((saved.inbound_packets, saved.outbound_packets, saved.truncated_packets), (1, 1, 1))
        self.assertEqual((saved.packet_drop_reports, saved.reported_packet_drops), (2, 7))
        self.assertEqual((saved.statistics_count, saved.unsupported_sections), (1, 1))
        with self.assertRaises(FrozenInstanceError):
            saved.name = "different"
        self.db.close()

        reopened = PacketArchive(self.connect(rows=True))
        reopened.validate()
        self.assertEqual(reopened.sources(), [saved])
        packets = reopened.packets(saved.source_id)
        self.assertEqual([row.id for row in packets], [3, 2, 1])
        self.assertEqual([row.section for row in packets], [2, 0, 0])
        self.assertEqual([row.direction for row in packets], [None, "outbound", "inbound"])
        self.assertEqual([row.reported_drops for row in packets], [None, 7, 0])
        self.assertEqual(packets[0].source_endpoint, "[2001:db8::1]:32170")
        self.assertEqual(packets[1].source_endpoint, "192.0.2.20:4000")
        self.assertEqual(packets[2].flags, 0x11)
        self.assertEqual(packets[2].timestamp_ns, 100_000)
        self.assertTrue(packets[2].truncated)
        self.assertEqual(packets[2].captured_payload_bytes, 7)
        stats, = reopened.statistics(saved.source_id)
        self.assertEqual((stats.interface_drops, stats.operating_system_drops), (7, None))

    def test_reads_pair_payloads_from_one_verified_capture(self):
        forward = ipv4(segment=tcp_segment(payload=b"first stream"))
        reverse = ipv4(reverse=True, segment=tcp_segment(reverse=True, payload=b"reply"))
        data = (
            section_header("<") + interface("<", 101) + interface("<", 101)
            + enhanced_packet("<", 0, 100, forward[:-6], original=len(forward))
            + enhanced_packet("<", 1, 101, forward)
            + enhanced_packet("<", 0, 102, reverse)
            + section_header(">") + interface(">", 101)
            + enhanced_packet(">", 0, 103, forward)
        )
        source = self.archive.import_capture(self.write(data))
        pair = TcpEndpointPair(0, 0, "192.0.2.20:4000", "192.0.2.10:32170")
        copy = self.write(data, path=self.directory / "another name.pcapng")
        first, second = read_tcp_pair_source(copy, source, pair)
        self.assertEqual((first.packet.number, second.packet.number), (1, 3))
        self.assertEqual((first.payload, second.payload), (b"first ", b"reply"))
        self.assertEqual((first.packet.tcp.payload_bytes, first.packet.tcp.captured_payload_bytes), (12, 6))
        self.assertEqual((first.packet.tcp.source.port, second.packet.tcp.source.port), (32170, 4000))
        self.assertEqual(self.archive.sources(), [source])

    def test_verified_pair_rejects_replaced_source_and_honors_budgets(self):
        data = self.fixture()
        source = self.archive.import_capture(self.write(data))
        pair = TcpEndpointPair(0, 0, "192.0.2.10:32170", "192.0.2.20:4000")
        with self.assertRaises(PacketImportCancelled):
            read_tcp_pair_source(self.path, source, pair, cancelled=lambda: True)
        with patch("wiresift.packet_archive._TCP_OBSERVATION_LIMIT", 1), self.assertRaises(CaptureLimitError):
            read_tcp_pair_source(self.path, source, pair)
        changed = data.replace(b"SYNTHET", b"CHANGED")
        self.assertEqual(len(changed), len(data))
        self.assertNotEqual(data, changed)
        with self.assertRaises(PacketSourceMismatch):
            read_tcp_pair_source(self.write(changed), source, pair)
        with self.assertRaises(PacketSourceMismatch):
            read_tcp_pair_source(self.write(data + b"\x00"), source, pair)
        self.assertEqual(self.archive.sources(), [source])

    def test_literal_filter_and_pages_are_source_scoped(self):
        body = self.fixture()
        first = self.archive.import_capture(self.write(body))
        second = self.archive.import_capture(self.write(body))
        page = self.archive.packets(second.source_id, "192.0.2.20", limit=1)
        self.assertEqual([row.id for row in page], [2])
        older = self.archive.packets(second.source_id, "192.0.2.20", limit=1, before_id=page[0].id)
        self.assertEqual([row.id for row in older], [1])
        self.assertEqual([row.id for row in self.archive.packets(second.source_id, "OUTBOUND")], [2])
        self.assertEqual([row.id for row in self.archive.packets(second.source_id, "[2001:DB8::1]")], [3])
        self.assertEqual(self.archive.packets(second.source_id, "%"), [])
        self.assertEqual(self.archive.packets(second.source_id, "' OR 1=1 --"), [])
        self.assertEqual(self.archive.packets(second.source_id + 1), [])
        self.assertEqual(self.archive.sources(limit=1), [second])
        self.assertEqual(self.archive.sources(limit=1, before_id=second.source_id), [first])
        with self.assertRaises(ValueError):
            self.archive.packets(second.source_id, limit=PAGE_SIZE + 1)
        with self.assertRaises(ValueError):
            self.archive.packets(second.source_id, before_id=0)
        with self.assertRaises(ValueError):
            self.archive.sources(limit=0)

    def test_exact_tcp_pair_pages_both_directions_in_one_section_and_interface(self):
        other_source = self.archive.import_capture(self.write(self.fixture()))
        forward = ipv4()
        reverse = ipv4(reverse=True)
        other_port = ipv4(segment=pack("!H", 3217) + tcp_segment()[2:])
        target = (
            section_header("<") + interface("<", 101) + interface("<", 101)
            + enhanced_packet("<", 0, 100, forward)
            + enhanced_packet("<", 0, 101, reverse, options=option("<", 2, pack("<I", 2)))
            + enhanced_packet("<", 0, 102, other_port)
            + enhanced_packet("<", 1, 103, forward)
            + section_header(">") + interface(">", 101)
            + enhanced_packet(">", 0, 100, reverse)
        )
        source = self.archive.import_capture(self.write(target))
        pair = TcpEndpointPair(0, 0, "192.0.2.10:32170", "192.0.2.20:4000")
        reverse_pair = replace(pair, first=pair.second, second=pair.first)
        page = self.archive.packets(source.source_id, pair=pair, limit=1)
        self.assertEqual([(row.id, row.source_endpoint, row.destination_endpoint) for row in page], [
            (2, pair.second, pair.first),
        ])
        older = self.archive.packets(source.source_id, pair=pair, limit=1, before_id=page[0].id)
        self.assertEqual([(row.id, row.source_endpoint, row.destination_endpoint) for row in older], [
            (1, pair.first, pair.second),
        ])
        self.assertEqual(self.archive.packets(source.source_id, pair=reverse_pair), page + older)
        self.assertEqual(self.archive.packets(source.source_id, "outbound", pair=pair), page)
        self.assertEqual(self.archive.packets(source.source_id, "3217", pair=pair), page + older)
        self.assertEqual(self.archive.packets(source.source_id + 1, pair=pair), [])
        ipv6_pair = TcpEndpointPair(2, 0, "[2001:db8::1]:32170", "[2001:db8::2]:4000")
        self.assertEqual([row.id for row in self.archive.packets(other_source.source_id, pair=ipv6_pair)], [3])
        self.assertEqual([row.id for row in self.archive.packets(
            source.source_id, pair=replace(pair, first="192.0.2.10:3217"),
        )], [3])
        self.assertEqual([row.id for row in self.archive.packets(
            source.source_id, pair=replace(pair, interface_id=1),
        )], [4])
        self.assertEqual([row.id for row in self.archive.packets(
            source.source_id, pair=replace(pair, section=1),
        )], [5])

        statements = []
        self.db.set_trace_callback(statements.append)
        try:
            self.archive.packets(source.source_id, "outbound", pair=pair, before_id=2)
        finally:
            self.db.set_trace_callback(None)
        (query,) = statements
        plan = self.db.execute("EXPLAIN QUERY PLAN " + query).fetchall()
        self.assertTrue(any("offline_packets_tcp_pair" in row[3] for row in plan), plan)

    def test_equal_tcp_endpoints_return_each_packet_once(self):
        same_endpoint = "192.0.2.10:32170"
        # Set the destination address and port to the recorded source of this packet.
        original = ipv4()
        frame = original[:16] + original[12:16] + original[20:22] * 2 + original[24:]
        capture = section_header("<") + interface("<", 101) + enhanced_packet("<", 0, 100, frame)
        source = self.archive.import_capture(self.write(capture))
        pair = TcpEndpointPair(0, 0, same_endpoint, same_endpoint)
        self.assertEqual([row.id for row in self.archive.packets(source.source_id, pair=pair)], [1])

    def test_http_client_openings_preserve_exact_direction_scope_and_duplicates(self):
        nano = option("<", 9, b"\x09")
        accepted = 4_000_000_000
        first, last = accepted - 2_000_000_000, accepted + 100_000_000
        syn = tcp_segment(flags=0x02, payload=b"")
        frame = ipv4(segment=syn)
        capture = (
            section_header("<") + interface("<", 101, options=nano) * 2
            + enhanced_packet("<", 0, first - 1, frame)
            + enhanced_packet("<", 0, first, frame)
            + enhanced_packet("<", 0, accepted - 20, frame) * 2
            + enhanced_packet("<", 1, accepted - 20, frame)
            + enhanced_packet("<", 0, accepted, ipv4(reverse=True, segment=tcp_segment(
                reverse=True, flags=0x02, payload=b"",
            )))
            + enhanced_packet("<", 0, accepted, ipv4(segment=pack("!H", 3217) + syn[2:]))
            + enhanced_packet("<", 0, accepted, ipv4(segment=syn[:2] + pack("!H", 400) + syn[4:]))
            + b"".join(enhanced_packet("<", 0, accepted, ipv4(segment=tcp_segment(flags=flags, payload=b"")))
                       for flags in (0x12, 0x03, 0x06))
            + enhanced_packet("<", 0, accepted, ipv4(segment=syn, protocol=17))
            + enhanced_packet("<", 0, last + 1, frame)
            + enhanced_packet("<", 0, last, ipv4(segment=tcp_segment(flags=0xC2, payload=_SYNTHETIC_PAYLOAD)))
            + block("<", 3, pack("<I", len(frame)) + frame)
            + section_header("<") + interface("<", 101, options=nano)
            + enhanced_packet("<", 0, accepted, frame)
        )
        source = self.archive.import_capture(self.write(capture))
        other = self.archive.import_capture(self.write(capture))
        self.path.unlink()
        before = self.db.total_changes
        client, listener = "192.0.2.10:32170", "192.0.2.20:4000"
        rows = self.archive.http_client_openings(source.source_id, client, listener, accepted)
        self.assertEqual([(row.id, row.section, row.interface_id, row.timestamp_ns) for row in rows], [
            (2, 0, 0, first), (3, 0, 0, accepted - 20), (4, 0, 0, accepted - 20),
            (5, 0, 1, accepted - 20), (16, 1, 0, accepted), (14, 0, 0, last),
        ])
        self.assertEqual([row.sequence for row in rows[1:4]], [912, 912, 912])
        self.assertEqual(rows[-1].payload_bytes, len(_SYNTHETIC_PAYLOAD))
        metadata = self.archive.packets(source.source_id)
        self.assertEqual(rows, sorted(
            (row for row in metadata if row.is_tcp_opening and row.source_endpoint == client
             and row.destination_endpoint == listener and http_opening_matches_accept(row.timestamp_ns, accepted)),
            key=lambda row: (row.timestamp_ns, row.id),
        ))
        self.assertTrue(all(not row.is_tcp_opening for row in metadata if row.id in (9, 10, 11, 12)))
        self.assertEqual([row.id for row in self.archive.http_client_openings(
            source.source_id, listener, client, accepted,
        )], [6])
        self.assertEqual(self.archive.http_client_openings(other.source_id + 1, client, listener, accepted), [])
        self.assertEqual(self.db.total_changes, before)

    def test_http_client_openings_bound_and_use_ordered_timestamp_index(self):
        frame = ipv4(segment=tcp_segment(flags=0x02, payload=b""))
        unrelated = ipv4(segment=tcp_segment(flags=0x02, reverse=True, payload=b""), reverse=True)
        capture = (
            section_header("<") + interface("<", 101)
            + enhanced_packet("<", 0, 2_000_000, unrelated) * 2_048
            + enhanced_packet("<", 0, 1, frame) * 2_048
            + enhanced_packet("<", 0, 2_000_000, frame) * (HTTP_CLIENT_OPENING_LIMIT + 3)
        )
        source = self.archive.import_capture(self.write(capture))
        self.archive.add_http_opening_index()
        statements = []
        self.db.set_trace_callback(statements.append)
        try:
            rows = self.archive.http_client_openings(source.source_id, "192.0.2.10:32170", "192.0.2.20:4000", 3_000_000_000)
        finally:
            self.db.set_trace_callback(None)
        self.assertEqual([row.id for row in rows], list(range(4_097, 4_097 + HTTP_CLIENT_OPENING_LIMIT)))
        (query,) = statements
        plan = [row[3] for row in self.db.execute("EXPLAIN QUERY PLAN " + query)]
        self.assertTrue(any("SEARCH" in item and "offline_packets_http_opening" in item and "<expr>" in item
                            for item in plan), plan)
        self.assertFalse(any("TEMP B-TREE" in item for item in plan), plan)

    def test_http_client_openings_reject_sqlite_timestamp_clamps(self):
        lowest, highest = -(2**63), 2**63 - 1
        seconds, nanos = divmod(lowest, 1_000_000_000)
        nano = option("<", 9, b"\x09")
        frame = ipv4(segment=tcp_segment(flags=0x02, payload=b""))
        capture = (
            section_header("<") + interface("<", 101, options=nano)
            + interface("<", 101, options=nano + option("<", 14, pack("<q", seconds)))
            + enhanced_packet("<", 0, highest + 1, frame)
            + enhanced_packet("<", 0, highest, frame)
            + enhanced_packet("<", 1, nanos - 1, frame)
            + enhanced_packet("<", 1, nanos, frame)
        )
        source = self.archive.import_capture(self.write(capture))
        query = (source.source_id, "192.0.2.10:32170", "192.0.2.20:4000")
        self.assertEqual([row.id for row in self.archive.http_client_openings(*query, highest)], [2])
        self.assertEqual([row.id for row in self.archive.http_client_openings(*query, lowest)], [4])
        self.assertEqual(self.archive.http_client_openings(*query, highest + 1), [])
        self.assertEqual(self.archive.http_client_openings(*query, lowest - 1), [])
        self.assertTrue(http_opening_matches_accept(highest, highest))
        self.assertFalse(http_opening_matches_accept(highest + 1, highest))
        self.assertFalse(http_opening_matches_accept(0, 1))
        self.assertFalse(http_opening_matches_accept(-1, -1))
        self.assertEqual([row.timestamp_ns for row in self.archive.packets(source.source_id)], [
            lowest, lowest - 1, highest, highest + 1,
        ])

    def test_corrupted_final_block_rolls_back_after_database_flush(self):
        source_before = self.archive.import_capture(self.write(self.fixture()))
        frame = ipv4()
        packet = enhanced_packet("<", 0, 100, frame)
        malformed = enhanced_packet("<", 0, 101, frame)[:-1]
        bad_data = section_header("<") + interface("<", 101) + packet * 270 + malformed
        with self.assertRaisesRegex(CaptureError, "unexpected end"):
            self.archive.import_capture(self.write(bad_data))
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.archive.sources(), [source_before])
        self.assertEqual([row.id for row in self.archive.packets(source_before.source_id)], [3, 2, 1])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM offline_packets").fetchone()[0], 3)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM offline_interfaces").fetchone()[0], 3)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_unknown_linktype_and_missing_report_remain_distinct(self):
        data = section_header("<") + interface("<", 105) + enhanced_packet("<", 0, 1, b"synthetic")
        result = self.archive.import_capture(self.write(data))
        self.assertEqual((result.packet_count, result.tcp_packet_count, result.packet_drop_reports), (1, 0, 0))
        self.assertIsNone(result.reported_packet_drops)
        packet, = self.archive.packets(result.source_id, "unsupported_link_type")
        self.assertEqual(packet.link_type, 105)
        self.assertIsNone(packet.source_endpoint)

    def test_unsigned_timestamp_and_drops_totals_are_exact(self):
        ticks = 2**64 - 1
        data = (
            section_header("<") + interface(
                "<", 101, options=option("<", 9, b"\x00") + option("<", 14, pack("<q", 2**63 - 1)),
            )
            + enhanced_packet("<", 0, ticks, ipv4(), options=option("<", 4, pack("<Q", ticks))) * 2
            + block("<", 5, pack("<III", 0, 0xffffffff, 0xffffffff) + option("<", 7, pack("<Q", ticks)))
        )
        result = self.archive.import_capture(self.write(data))
        output = self.archive.sources()[0]
        self.assertEqual(output.reported_packet_drops, ticks * 2)
        self.assertEqual(output, result)
        packet = self.archive.packets(result.source_id)[0]
        self.assertEqual(packet.timestamp_ticks, ticks)
        self.assertEqual(packet.timestamp_ns, (ticks + 2**63 - 1) * 1_000_000_000)
        stat, = self.archive.statistics(result.source_id)
        self.assertEqual(stat.operating_system_drops, ticks)
        self.assertEqual(stat.timestamp_ns, packet.timestamp_ns)

    def test_no_payload_secrets_or_absolute_source_path_on_disk(self):
        data = self.fixture()
        source = self.write(data)
        self.archive.import_capture(source)
        self.db.close()
        contents = self.project_path.read_bytes()
        self.assertNotIn(_SYNTHETIC_PAYLOAD, contents)
        self.assertNotIn(b"SYNTHETIC_KEY_MATERIAL", contents)
        self.assertNotIn(str(source.parent).encode(), contents)
        self.assertIn(b"owned-device .pcapng", contents)
        self.assertEqual(source.read_bytes(), data)

    def test_rejects_nonfiles_limits_and_preserves_surrounding_transaction(self):
        with self.assertRaisesRegex(OSError, "regular capture file"):
            self.archive.import_capture(self.directory)
        self.write(self.fixture())
        with self.assertRaisesRegex(CaptureLimitError, "input byte limit"):
            self.archive.import_capture(self.path, limits=replace(ImportLimits(), input_bytes=15))
        with self.assertRaisesRegex(CaptureLimitError, "packet count"):
            self.archive.import_capture(self.path, limits=replace(ImportLimits(), packets=2))
        self.assertEqual(self.archive.sources(), [])
        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(RuntimeError, "outside another transaction"):
            self.archive.import_capture(self.path)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_initialize_leaves_callers_schema_transaction_intact(self):
        with sqlite3.connect(":memory:") as db:
            db.execute("BEGIN")
            PacketArchive(db).initialize()
            self.assertTrue(db.in_transaction)
            db.rollback()
            self.assertEqual(db.execute("SELECT name FROM sqlite_master").fetchall(), [])
