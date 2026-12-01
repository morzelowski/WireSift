"""Verify the bounded native result using packets from a digest-verified capture."""

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tests.test_pcap import ipv4, pcap_header, pcap_record, tcp_segment
from wiresift.packet_archive import TcpEndpointPair, read_tcp_pair_source
from wiresift.project import Project

try:
    from wiresift import _native_capture
except ImportError:
    _native_capture = None


@unittest.skipIf(_native_capture is None, "optional Rust extension was not built")
class NativeTcpStreamTest(unittest.TestCase):
    def test_digest_verified_ipv4_capture_reconstructs_through_sequence_wrap(self):
        opening = ipv4(segment=tcp_segment(seq=0xFFFF_FFFE, flags=0x02, payload=b"ab"))
        keepalive = ipv4(segment=tcp_segment(seq=0xFFFF_FFFE, flags=0x10, payload=b""))
        final_frame = ipv4(segment=tcp_segment(seq=1, flags=0x11, payload=b"cd"))
        contents = (
            pcap_header("<", linktype=101) + pcap_record("<", opening)
            + pcap_record("<", keepalive) + pcap_record("<", final_frame)
        )
        with TemporaryDirectory() as work:
            directory = Path(work)
            path = directory / "synthetic.pcap"
            path.write_bytes(contents)
            with closing(Project(directory / "archive.wiresift")) as project:
                imported = project.packet_archive.import_capture(path)
            pair = TcpEndpointPair(0, 0, "192.0.2.10:32170", "192.0.2.20:4000")
            rows = read_tcp_pair_source(path, imported, pair)
            frames = [
                (row.packet.number, row.packet.tcp.sequence, row.packet.tcp.flags, row.packet.tcp.payload_bytes, row.payload)
                for row in rows
            ]
        self.assertEqual(_native_capture.assemble_tcp_direction(0xFFFF_FFFF, frames, 32), (
            [(0, 2, "known", 1, None, b"ab"), (2, 4, "known", 3, None, b"cd")],
            4, False, ("declared", 4, 3),
        ))

    def test_caps_and_conflict_do_not_choose_a_payload(self):
        first = (1, 150, 0x10, 1, b"a")
        second = (2, 150, 0x10, 1, b"b")
        self.assertEqual(_native_capture.assemble_tcp_direction(150, [first, second], 32), (
            [(0, 1, "conflict", 1, 2, None)], 1, False, ("unobserved", None, None),
        ))
        reset = (2, 150, 0x04, 5, b"reset")
        self.assertEqual(_native_capture.assemble_tcp_direction(150, [first, reset], 32), (
            [(0, 1, "known", 1, None, b"a")], 1, False, ("unobserved", None, None),
        ))
        with self.assertRaises(ValueError):
            _native_capture.assemble_tcp_direction(150, [first] * 4097, 32)
