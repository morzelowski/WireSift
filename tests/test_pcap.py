"""Generate captures in memory and verify the offline import contract."""

from dataclasses import replace
from io import BytesIO
from ipaddress import ip_address
from struct import pack
import unittest

from wiresift.pcap import (
    CaptureError, CaptureInterface, CaptureLimitError, CaptureNotice, CapturePacket,
    ImportLimits, InterfaceStatistics, read_capture,
)


def tcp_segment(*, flags=0x11, payload=b"fixture", reverse=False, seq=912):
    source, destination = (32170, 4000) if not reverse else (4000, 32170)
    return pack("!HHIIHHHH", source, destination, seq, 432, (5 << 12) | flags, 128, 0, 0) + payload


def ipv4(*, segment=None, reverse=False, fragments=0, protocol=6):
    segment = tcp_segment(reverse=reverse) if segment is None else segment
    source, destination = ("192.0.2.10", "192.0.2.20") if not reverse else ("192.0.2.20", "192.0.2.10")
    return pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, fragments, 64, protocol, 0,
        ip_address(source).packed, ip_address(destination).packed,
    ) + segment


def ipv6(*, extension=b"", next_header=6):
    tcp = tcp_segment()
    return pack(
        "!IHBB16s16s", 6 << 28, len(extension) + len(tcp), next_header, 64,
        ip_address("2001:db8::1").packed, ip_address("2001:db8::2").packed,
    ) + extension + tcp


def ethernet(packet, version=4, *, vlan=False):
    ethertype = {4: 0x0800, 6: 0x86DD}[version]
    tags = pack("!HHH", 0x8100, 23, ethertype) if vlan else pack("!H", ethertype)
    return bytes.fromhex("020000000001020000000002") + tags + packet


def pcap_header(endian, *, nano=False, linktype=1, snaplen=512):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return pack(f"{endian}IHHIIII", magic, 2, 4, 17, 91, snaplen, linktype)


def pcap_record(endian, frame, *, original=None, fraction=1234):
    return pack(f"{endian}IIII", 1, fraction, len(frame), len(frame) if original is None else original) + frame


def padded(data):
    return data + b"\x00" * (-len(data) % 4)


def block(endian, kind, body):
    size = 12 + len(body)
    assert size % 4 == 0
    return pack(f"{endian}II", kind, size) + body + pack(f"{endian}I", size)


def section_header(endian, *, version=(1, 0), length=-1):
    return block(endian, 0x0A0D0D0A, pack(f"{endian}IHHq", 0x1A2B3C4D, *version, length))


def option(endian, code, data):
    return pack(f"{endian}HH", code, len(data)) + padded(data)


def interface(endian, linktype, *, snaplen=512, options=b""):
    return block(endian, 1, pack(f"{endian}HHI", linktype, 0, snaplen) + options)


def enhanced_packet(endian, interface_id, ticks, frame, *, original=None, options=b""):
    return block(
        endian, 6,
        pack(
            f"{endian}IIIII", interface_id, ticks >> 32, ticks & 0xFFFFFFFF, len(frame),
            len(frame) if original is None else original,
        ) + padded(frame) + options,
    )


class ChunkedReader(BytesIO):
    def read(self, size=-1):
        if size < 0:
            raise AssertionError("Reader requested unbounded input.")
        return super().read(min(3, size))

    def seek(self, *_):
        raise AssertionError("Reader tried to seek.")


class CaptureImportTest(unittest.TestCase):
    def test_pcap_timestamps_for_both_precisions_and_byte_orders(self):
        for endian in ("<", ">"):
            for nano in (False, True):
                with self.subTest(endian=endian, nano=nano):
                    frame = ethernet(ipv4(), vlan=True)
                    data = pcap_header(endian, nano=nano, linktype=0x24000001) + pcap_record(endian, frame)
                    stream = ChunkedReader(data)
                    source, packet = read_capture(stream)
                    self.assertFalse(stream.closed)
                    self.assertEqual(source, CaptureInterface(0, 0, 1, 512, 10**(9 if nano else 6), 0, endian))
                    self.assertEqual(packet.timestamp_ns, 10**9 + 1234 * (1 if nano else 1000))
                    self.assertEqual(data[packet.data_offset:packet.data_offset + packet.captured_bytes], frame)
                    self.assertEqual(str(packet.tcp.source.address), "192.0.2.10")
                    self.assertEqual(packet.tcp.source.port, 32170)
                    self.assertEqual(packet.tcp.destination.port, 4000)
                    self.assertEqual(packet.tcp.sequence, 912)
                    self.assertEqual(packet.tcp.flags, 0x11)

    def test_pcapng_interfaces_sections_time_loss_and_opaque_blocks(self):
        little = "<"
        big = ">"
        ipv6_frame = b"\x86\xdd" + b"\x00" * 18 + ipv6(extension=b"\x06\x00" + bytes(6), next_header=0)
        first = (
            interface(little, 1)
            + interface(little, 276, options=option(little, 9, b"\x83") + option(little, 14, pack("<q", -3)))
            + block(little, 10, b"dummy-key-record")
            + enhanced_packet(
                little, 1, 33, ipv6_frame, options=option(little, 2, pack("<I", 2)) + option(little, 4, pack("<Q", 12)),
            )
            + block(little, 5, pack("<III", 1, 0, 40) + option(little, 5, pack("<Q", 12)) + option(little, 7, pack("<Q", 3)))
        )
        reverse = ipv4(reverse=True)
        data = (
            section_header(little, length=len(first)) + first
            + section_header(big, version=(1, 2))
            + interface(big, 101)
            + enhanced_packet(big, 0, 42, reverse, options=option(big, 2, pack(">I", 1)))
        )
        first_interface, second_interface, outbound, stats, third_interface, inbound = read_capture(BytesIO(data))
        self.assertEqual([x.link_type for x in (first_interface, second_interface, third_interface)], [1, 276, 101])
        self.assertEqual([x.section for x in (first_interface, second_interface, third_interface)], [0, 0, 1])
        self.assertEqual(outbound.timestamp_ns, 1_125_000_000)
        self.assertEqual(outbound.timestamp_ticks, 33)
        self.assertEqual(outbound.direction, "outbound")
        self.assertEqual(outbound.reported_drops, 12)
        self.assertEqual(outbound.tcp.source.address, ip_address("2001:db8::1"))
        self.assertEqual(outbound.tcp.payload_bytes, 7)
        self.assertEqual(stats, InterfaceStatistics(second_interface, 40, 2_000_000_000, 12, 3))
        self.assertEqual(inbound.tcp.source.address, ip_address("192.0.2.20"))
        self.assertEqual(inbound.timestamp_ns, 42_000)
        self.assertEqual(inbound.direction, "inbound")
        self.assertIsNone(inbound.reported_drops)
        self.assertEqual([outbound.number, inbound.number], [1, 2])

    def test_simple_packet_has_no_timestamp_and_uses_snapshot_length(self):
        frame = ipv4()
        capture = (
            section_header("<") + interface("<", 101, snaplen=len(frame) - 4)
            + block("<", 3, pack("<I", len(frame)) + padded(frame[:-4]))
        )
        _, packet = read_capture(BytesIO(capture))
        self.assertIsNone(packet.timestamp_ns)
        self.assertIsNone(packet.timestamp_ticks)
        self.assertTrue(packet.truncated)
        self.assertEqual(packet.tcp.payload_bytes, 7)
        self.assertEqual(packet.tcp.captured_payload_bytes, 3)
        start = packet.data_offset + packet.tcp.payload_offset
        self.assertEqual(capture[start:start + packet.tcp.captured_payload_bytes], b"fix")
        self.assertEqual(capture[packet.data_offset:packet.data_offset + packet.captured_bytes], frame[:-4])

    def test_obsolete_packet_block_delta_drops_and_uint64_ticks(self):
        frame = ipv4()
        body = pack("<HHIIII", 0, 0xFFFF, 5, 6, len(frame), len(frame)) + padded(frame)
        _, packet = read_capture(BytesIO(section_header("<") + interface("<", 101) + block("<", 2, body)))
        self.assertIsNone(packet.reported_drops)
        self.assertEqual(packet.timestamp_ticks, (5 << 32) + 6)

    def test_unsupported_section_skips_to_next_endian_section(self):
        unsupported = section_header("<", version=(7, 0)) + block("<", 6, b"")
        recognized = section_header(">") + interface(">", 101)
        notice, source = read_capture(BytesIO(unsupported + recognized))
        self.assertEqual(notice, CaptureNotice(0, 0, "unsupported_section_version"))
        self.assertEqual(source.section, 1)

    def test_short_and_non_tcp_frames_emit_metadata_without_guessing(self):
        examples = (
            (1, ethernet(ipv4())[:21], "truncated_header"),
            (101, ipv4(segment=b"", protocol=17), "non_tcp"),
            (101, ipv4(fragments=0x2000), "fragmented_ip"),
            (101, ipv6(extension=b"\x06\x00\x00\x01" + bytes(4), next_header=44), "fragmented_ip"),
            (101, ipv6(next_header=50), "unsupported_ipv6_extension"),
            (105, b"unsupported", "unsupported_link_type"),
            (1, ethernet(ipv4())[:12] + b"\x08\x06", "non_ip"),
            (229, ipv4() + bytes(11), "malformed_header"),
        )
        for linktype, frame, issue in examples:
            with self.subTest(issue=issue):
                data = pcap_header("<", linktype=linktype) + pcap_record("<", frame)
                _, result = read_capture(BytesIO(data))
                self.assertIsInstance(result, CapturePacket)
                self.assertIsNone(result.tcp)
                self.assertEqual(result.decode_issue, issue)
                self.assertFalse(result.truncated)

    def test_loopback_and_cooked_linktypes(self):
        frames = (
            (0, pack("<I", 30) + ipv6()),
            (108, pack(">I", 30) + ipv6()),
            (113, bytes(14) + b"\x86\xdd" + ipv6()),
            (276, b"\x86\xdd" + bytes(18) + ipv6()),
            (229, ipv6()),
        )
        for linktype, frame in frames:
            with self.subTest(linktype=linktype):
                _, packet = read_capture(BytesIO(pcap_header("<", linktype=linktype) + pcap_record("<", frame)))
                self.assertEqual(packet.tcp.source.address, ip_address("2001:db8::1"))

    def test_malformed_records_are_rejected_after_completed_events(self):
        prefix = section_header("<") + interface("<", 101)
        valid = enhanced_packet("<", 0, 42, ipv4())
        bad_blocks = (
            valid[:1],
            valid[:-1],
            valid[:-4] + pack("<I", 12),
            enhanced_packet("<", 1, 42, ipv4()),
            enhanced_packet("<", 0, 42, ipv4(), options=pack("<HH", 2, 8)),
            enhanced_packet("<", 0, 42, ipv4(), options=option("<", 2, bytes(2))),
            enhanced_packet("<", 0, 42, ipv4(), options=option("<", 2, bytes(4)) * 2),
        )
        for malformed in bad_blocks:
            with self.subTest(malformed=malformed[:16]):
                events = read_capture(BytesIO(prefix + valid + malformed))
                self.assertIsInstance(next(events), CaptureInterface)
                self.assertIsInstance(next(events), CapturePacket)
                with self.assertRaises(CaptureError) as error:
                    list(events)
                self.assertGreaterEqual(error.exception.offset, len(prefix + valid))

    def test_inconsistent_historical_wire_length_preserves_both_values(self):
        frame = ipv4()
        data = section_header("<") + interface("<", 101) + enhanced_packet("<", 0, 42, frame, original=12)
        _, packet = read_capture(BytesIO(data))
        self.assertFalse(packet.truncated)
        self.assertTrue(packet.inconsistent_length)
        self.assertEqual((packet.captured_bytes, packet.wire_bytes), (len(frame), 12))

    def test_packet_cannot_extend_past_snapshot_or_block(self):
        frame = ipv4()
        data = section_header("<") + interface("<", 101, snaplen=20) + enhanced_packet("<", 0, 42, frame)
        with self.assertRaisesRegex(CaptureError, "snapshot length"):
            list(read_capture(BytesIO(data)))
        data = section_header("<") + interface("<", 101) + block("<", 6, pack("<IIIII", 0, 0, 42, 48, 48))
        with self.assertRaisesRegex(CaptureError, "extends past its block"):
            list(read_capture(BytesIO(data)))

    def test_declared_known_section_end_is_checked(self):
        with self.assertRaisesRegex(CaptureError, "declared section end"):
            list(read_capture(BytesIO(section_header("<", length=4))))
        with self.assertRaisesRegex(CaptureError, "declared section length"):
            list(read_capture(BytesIO(section_header("<", length=4) + section_header("<"))))
        with self.assertRaisesRegex(CaptureError, "declared section length"):
            list(read_capture(BytesIO(section_header("<", length=8) + interface("<", 101))))

    def test_huge_lengths_fail_before_body_read(self):
        data = section_header("<") + pack("<II", 6, 0xFFFFFFFC)
        stream = BytesIO(data)
        with self.assertRaisesRegex(CaptureLimitError, "block byte limit"):
            list(read_capture(stream))
        self.assertEqual(stream.tell(), len(data))
        data = pcap_header(">") + pack(">IIII", 1, 1, 0xFFFFFFFF, 0xFFFFFFFF)
        stream = BytesIO(data)
        with self.assertRaisesRegex(CaptureLimitError, "packet byte limit"):
            list(read_capture(stream))
        self.assertEqual(stream.tell(), len(data))

    def test_all_limits_and_budget_at_exact_eof(self):
        sample = section_header("<") + interface("<", 101) + enhanced_packet("<", 0, 42, ipv4())
        limits = ImportLimits()
        self.assertEqual(len(list(read_capture(BytesIO(sample), limits=replace(limits, input_bytes=len(sample))))), 2)
        cases = (
            (sample, replace(limits, input_bytes=len(sample) - 1), "input byte limit"),
            (sample, replace(limits, blocks=2), "block count limit"),
            (sample + section_header("<"), replace(limits, sections=1), "section count limit"),
            (sample + interface("<", 101), replace(limits, interfaces_per_section=1), "interface count limit"),
            (sample + enhanced_packet("<", 0, 43, ipv4()), replace(limits, packets=1), "packet count limit"),
        )
        for data, budget, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(CaptureLimitError, message):
                    list(read_capture(BytesIO(data), limits=budget))

    def test_truncated_legacy_packet_payload_and_invalid_fraction(self):
        prefix = pcap_header("<") + pcap_record("<", ethernet(ipv4()))
        with self.assertRaisesRegex(CaptureError, "unexpected end"):
            list(read_capture(BytesIO(prefix[:-1])))
        with self.assertRaisesRegex(CaptureError, "timestamp fraction"):
            list(read_capture(BytesIO(prefix + pcap_record("<", ethernet(ipv4()), fraction=1_000_000))))
