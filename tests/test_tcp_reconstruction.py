"""Verify that reconstruction uses one digest-verified connection and direction at a time."""

from contextlib import closing
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tests.test_pcap import block, interface, ipv4, padded, pcap_header, pcap_record, section_header, tcp_segment
from wiresift.packet_archive import PacketImportCancelled, TcpEndpointPair
from wiresift.project import Project
from wiresift.tcp_reconstruction import (
    TcpDirectionRejected, TcpEpochAmbiguous, TcpFrameNotInPair, TcpReconstructionUnavailable,
    TcpSpan, TcpTimelineObservation, reconstruct_tcp_pair, reconstruction_available,
)


PAIR = TcpEndpointPair(0, 0, "192.0.2.10:32170", "192.0.2.20:4000")
EMPTY_DIRECTION = ([], 0, False, ("unobserved", None, None))


def frame(sequence, flags, payload=b"", *, ack=0, reverse=False, clip=0):
    transport = tcp_segment(seq=sequence, flags=flags, payload=payload, reverse=reverse)
    transport = transport[:8] + pack("!I", ack) + transport[12:]
    packet = ipv4(segment=transport, reverse=reverse)
    return pcap_record("<", packet[:len(packet) - clip], original=len(packet))


def handshake(client, server, *, reverse=False):
    client_next, server_next = (client + 1) & 0xFFFF_FFFF, (server + 1) & 0xFFFF_FFFF
    return (
        frame(client, 0x02, reverse=reverse),
        frame(server, 0x12, ack=client_next, reverse=not reverse),
        frame(client_next, 0x10, ack=server_next, reverse=reverse),
    )


class FixtureCase(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        directory = Path(work.name)
        self.path = directory / "synthetic.pcap"
        self.project_path = directory / "offline.wiresift"

    def import_frames(self, frames):
        self.path.write_bytes(pcap_header("<", linktype=101) + b"".join(frames))
        with closing(Project(self.project_path)) as project:
            return project.packet_archive.import_capture(self.path)


class TcpEpochTest(FixtureCase):
    def setUp(self):
        super().setUp()
        self.assemble = Mock(return_value=EMPTY_DIRECTION)
        native = patch("wiresift.tcp_reconstruction._native_assembler", return_value=self.assemble)
        native.start()
        self.addCleanup(native.stop)

    def test_complete_reversed_opening_filters_control_and_retains_independent_fin(self):
        opening, reply, acknowledge = handshake(100, 400, reverse=True)
        source = self.import_frames((
            opening, opening, reply, acknowledge,
            frame(100, 0x10, ack=401, reverse=True),
            frame(101, 0x10, b"client", ack=401, reverse=True),
            frame(401, 0x10, b"server", ack=107),
            frame(107, 0x11, ack=407, reverse=True),
            frame(407, 0x04, b"ignored"),
        ))
        self.assemble.side_effect = (
            ([(0, 6, "known", 7, None, b"server")], 6, False, ("unobserved", None, None)),
            ([(0, 6, "known", 6, None, b"client")], 6, False, ("declared", 6, 8)),
        )
        original = self.project_path.read_bytes()
        result = reconstruct_tcp_pair(self.path, source, PAIR, 7)
        self.assertEqual((result.opening, result.first_frame, result.last_frame, result.reset_frame), (
            "complete", 1, 9, 9,
        ))
        self.assertEqual((result.forward.anchor, result.reverse.anchor), (401, 101))
        self.assertEqual((result.forward.fin, result.reverse.fin, result.reverse.fin_offset, result.reverse.fin_frame), (
            "unobserved", "declared", 6, 8,
        ))
        self.assertEqual(result.forward.spans, (TcpSpan(0, 6, "known", 7, None, b"server"),))
        self.assertEqual(result.reverse.spans, (TcpSpan(0, 6, "known", 6, None, b"client"),))
        self.assertEqual(result.observations, tuple(
            TcpTimelineObservation(number, 1_001_234_000, forward, flags, size)
            for number, (forward, flags, size) in enumerate((
                (False, 0x02, 0), (False, 0x02, 0), (True, 0x12, 0), (False, 0x10, 0),
                (False, 0x10, 0), (False, 0x10, 6), (True, 0x10, 6), (False, 0x11, 0), (True, 0x04, 7),
            ), 1)
        ))
        self.assertEqual([call.args[:2] for call in self.assemble.call_args_list], [
            (401, [(7, 401, 0x10, 6, b"server")]), (101, [(6, 101, 0x10, 6, b"client"), (8, 107, 0x11, 0, b"")]),
        ])
        self.assertEqual(self.project_path.read_bytes(), original)

    def test_reuse_after_reset_keeps_only_the_selected_epoch(self):
        source = self.import_frames((
            *handshake(100, 400), frame(101, 0x10, b"old"),
            frame(104, 0x04, b"ignored"),
            frame(799, 0x10), *handshake(800, 900), frame(801, 0x10, b"new"),
        ))
        self.assemble.return_value = ([], 3, False, ("unobserved", None, None))
        first = reconstruct_tcp_pair(self.path, source, PAIR, 5)
        second = reconstruct_tcp_pair(self.path, source, PAIR, 9)
        self.assertEqual((first.first_frame, first.last_frame, first.reset_frame), (1, 5, 5))
        self.assertEqual((second.first_frame, second.last_frame, second.reset_frame), (7, 10, None))
        self.assertEqual([row.frame for row in first.observations], [1, 2, 3, 4, 5])
        self.assertEqual([row.frame for row in second.observations], [7, 8, 9, 10])
        self.assertEqual([call.args[:2] for call in self.assemble.call_args_list], [
            (101, [(4, 101, 0x10, 3, b"old")]), (801, [(10, 801, 0x10, 3, b"new")]),
        ])

    def test_reuse_after_both_fin_acknowledgments(self):
        source = self.import_frames((
            *handshake(100, 400), frame(101, 0x10, b"a"),
            frame(102, 0x11, ack=401), frame(401, 0x11, ack=103, reverse=True),
            frame(103, 0x10, ack=402),
            *handshake(500, 700), frame(501, 0x10, b"b"),
        ))
        result = reconstruct_tcp_pair(self.path, source, PAIR, 11)
        self.assertEqual((result.opening, result.first_frame, result.last_frame), ("complete", 8, 11))
        self.assemble.assert_called_once()
        self.assertEqual(self.assemble.call_args.args[:2], (501, [(11, 501, 0x10, 1, b"b")]))

    def test_conflicting_unclosed_openings_fail_without_assembling(self):
        source = self.import_frames((
            *handshake(100, 400), frame(101, 0x10, b"a"), *handshake(500, 700), frame(501, 0x10, b"b"),
        ))
        for selected in (4, 8):
            with self.subTest(selected=selected), self.assertRaises(TcpEpochAmbiguous):
                reconstruct_tcp_pair(self.path, source, PAIR, selected)
        self.assemble.assert_not_called()

    def test_reuse_of_payload_sequence_space_remains_ambiguous_after_a_reset(self):
        source = self.import_frames((
            *handshake(99, 400), frame(100, 0x10, b"ab"), frame(102, 0x04),
            *handshake(100, 700), frame(101, 0x10, b"b"),
        ))
        self.assemble.return_value = ([], 1, False, ("unobserved", None, None))
        with self.assertRaises(TcpEpochAmbiguous):
            reconstruct_tcp_pair(self.path, source, PAIR, 9)

    def test_repeated_opening_anchor_is_ambiguous_even_without_prior_payload(self):
        for reverse, sequence in ((False, 101), (True, 401)):
            with self.subTest(reverse=reverse):
                source = self.import_frames((
                    *handshake(100, 400), frame(101, 0x04),
                    *handshake(100, 400), frame(sequence, 0x10, b"data", reverse=reverse),
                ))
                self.assemble.return_value = ([], 4, False, ("unobserved", None, None))
                control = reconstruct_tcp_pair(self.path, source, PAIR, 4)
                self.assertEqual((control.opening, control.first_frame, control.reset_frame), ("complete", 1, 4))
                self.assertEqual((control.forward.spans, control.reverse.spans), ((), ()))
                with self.assertRaises(TcpEpochAmbiguous):
                    reconstruct_tcp_pair(self.path, source, PAIR, 8)

    def test_repeated_anchor_in_direction_without_payload_is_allowed(self):
        source = self.import_frames((
            *handshake(100, 400), frame(101, 0x04),
            *handshake(100, 700), frame(701, 0x10, b"reply", reverse=True),
        ))
        self.assemble.return_value = ([], 5, False, ("unobserved", None, None))
        result = reconstruct_tcp_pair(self.path, source, PAIR, 8)
        self.assertEqual((result.opening, result.first_frame, result.last_frame), ("complete", 5, 8))
        self.assertEqual((result.forward.observed_extent, result.reverse.observed_extent), (0, 5))

    def test_incomplete_opening_reports_only_clicked_data(self):
        opening, reply, acknowledge = handshake(100, 400)
        source = self.import_frames((
            opening, reply,
            frame(101, 0x10, b"before", ack=400), frame(900, 0x10, b"selected", reverse=True),
        ))
        self.assemble.return_value = (
            [(0, 8, "known", 4, None, b"selected")], 8, False, ("unobserved", None, None),
        )
        result = reconstruct_tcp_pair(self.path, source, PAIR, 4)
        self.assertEqual((result.opening, result.first_frame, result.last_frame), ("partial", 4, 4))
        self.assertEqual(result.observations, (TcpTimelineObservation(4, 1_001_234_000, False, 0x10, 8),))
        self.assertIsNone(result.forward.anchor)
        self.assertEqual(result.reverse.anchor, 900)
        self.assemble.assert_called_once()
        self.assertEqual(self.assemble.call_args.args[:2], (900, [(4, 900, 0x10, 8, b"selected")]))

    def test_midstream_control_cannot_supply_bytes_and_missing_frame_is_distinct(self):
        source = self.import_frames((frame(100, 0x10), frame(220, 0x04, b"ignored", reverse=True)))
        with self.assertRaises(TcpEpochAmbiguous):
            reconstruct_tcp_pair(self.path, source, PAIR, 1)
        with self.assertRaises(TcpFrameNotInPair):
            reconstruct_tcp_pair(self.path, source, PAIR, 3)
        result = reconstruct_tcp_pair(self.path, source, PAIR, 2)
        self.assertEqual((result.opening, result.reset_frame), ("partial", 2))
        self.assertEqual(result.observations, (TcpTimelineObservation(2, 1_001_234_000, False, 0x04, 7),))
        self.assertIsNone(result.forward.anchor)
        self.assertIsNone(result.reverse.anchor)
        self.assemble.assert_not_called()

    def test_partial_timeline_retains_a_pcapng_frame_without_timestamp(self):
        wire = ipv4(segment=tcp_segment(seq=123, flags=0x10, payload=b"untimed"))
        self.path.write_bytes(
            section_header("<") + interface("<", 101) + block("<", 3, pack("<I", len(wire)) + padded(wire)),
        )
        with closing(Project(self.project_path)) as project:
            source = project.packet_archive.import_capture(self.path)

        result = reconstruct_tcp_pair(self.path, source, PAIR, 1)
        self.assertEqual(result.opening, "partial")
        self.assertEqual(result.observations, (TcpTimelineObservation(1, None, True, 0x10, 7),))

    def test_cancellation_and_native_rejection_are_exposed(self):
        source = self.import_frames((*handshake(100, 400), frame(101, 0x10, b"a")))
        with self.assertRaises(PacketImportCancelled):
            reconstruct_tcp_pair(self.path, source, PAIR, 4, cancelled=lambda: True)
        self.assemble.assert_not_called()
        self.assemble.side_effect = ValueError()
        with self.assertRaises(TcpDirectionRejected):
            reconstruct_tcp_pair(self.path, source, PAIR, 4)


class TcpCapabilityTest(unittest.TestCase):
    def test_old_optional_native_module_has_no_reconstruction_capability(self):
        module = ModuleType("wiresift._native_capture")
        with patch.dict(sys.modules, {"wiresift._native_capture": module}):
            self.assertFalse(reconstruction_available())
            with patch("wiresift.tcp_reconstruction.read_tcp_pair_source") as reader:
                with self.assertRaises(TcpReconstructionUnavailable):
                    reconstruct_tcp_pair(Path("unused"), None, PAIR, 1)
                reader.assert_not_called()


@unittest.skipUnless(reconstruction_available(), "optional Rust TCP engine was not built")
class NativeTcpReconstructionTest(FixtureCase):
    def test_wrap_truncated_retransmission_conflict_hole_and_independent_fin(self):
        source = self.import_frames((
            *handshake(0xFFFF_FFFE, 400),
            frame(0xFFFF_FFFF, 0x10, b"abcdef", clip=4),
            frame(0xFFFF_FFFF, 0x10, b"abcdef"),
            frame(7, 0x10, b"XY"),
            frame(1, 0x10, b"cdZ"),
            frame(9, 0x11),
            frame(401, 0x10, b"R", reverse=True),
        ))
        result = reconstruct_tcp_pair(self.path, source, PAIR, 7)
        self.assertEqual(result.opening, "complete")
        self.assertEqual(result.forward.anchor, 0xFFFF_FFFF)
        self.assertEqual(result.forward.spans, (
            TcpSpan(0, 2, "known", 4, None, b"ab"),
            TcpSpan(2, 4, "known", 5, None, b"cd"),
            TcpSpan(4, 5, "conflict", 5, 7, None),
            TcpSpan(5, 6, "known", 5, None, b"f"),
            TcpSpan(6, 8, "missing", None, None, None),
            TcpSpan(8, 10, "known", 6, None, b"XY"),
        ))
        self.assertEqual((result.forward.fin, result.forward.fin_offset, result.forward.fin_frame), ("declared", 10, 8))
        self.assertEqual(result.reverse.spans, (TcpSpan(0, 1, "known", 9, None, b"R"),))
        self.assertEqual(result.reverse.fin, "unobserved")
