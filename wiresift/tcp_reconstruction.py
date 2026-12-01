"""Reconstruct selected TCP observations from the verified offline capture."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .packet_archive import (
    ImportSummary, PacketImportCancelled, TcpEndpointPair, TcpObservation, _endpoint, is_tcp_opening,
    read_tcp_pair_source,
)
from .packet_metadata import TcpSegment


_FIN, _SYN, _RST, _ACK = 0x01, 0x02, 0x04, 0x10
_SPACE = 2 ** 32
_MASK = _SPACE - 1
_HALF_SPACE = _SPACE // 2
_MAX_SPAN = 256 * 1024


class TcpReconstructionError(ValueError):
    """The selected capture could not establish a bounded reconstruction."""


class TcpReconstructionUnavailable(TcpReconstructionError):
    """The installed native engine does not expose TCP reconstruction."""


class TcpFrameNotInPair(TcpReconstructionError):
    """The selected frame has no decoded TCP observation for this pair."""


class TcpEpochAmbiguous(TcpReconstructionError):
    """The capture does not support assigning the selected observations to one connection."""


class TcpDirectionRejected(TcpReconstructionError):
    """The native engine rejected the bounded direction."""


@dataclass(frozen=True, slots=True)
class TcpSpan:
    start: int
    end: int
    kind: Literal["known", "missing", "truncated", "conflict"]
    frame: int | None
    other_frame: int | None
    data: bytes | None


@dataclass(frozen=True, slots=True)
class TcpDirection:
    anchor: int | None
    spans: tuple[TcpSpan, ...] = ()
    observed_extent: int = 0
    policy_limited: bool = False
    fin: Literal["unobserved", "declared", "conflicting"] = "unobserved"
    fin_offset: int | None = None
    fin_frame: int | None = None


@dataclass(frozen=True, slots=True)
class TcpTimelineObservation:
    frame: int
    timestamp_ns: int | None
    forward: bool
    flags: int
    payload_bytes: int


@dataclass(frozen=True, slots=True)
class TcpReconstruction:
    first_frame: int
    last_frame: int
    opening: Literal["complete", "partial"]
    reset_frame: int | None
    forward: TcpDirection
    reverse: TcpDirection
    observations: tuple[TcpTimelineObservation, ...] = ()


@dataclass(frozen=True, slots=True)
class _Frame:
    observation: TcpObservation
    tcp: TcpSegment
    forward: bool

    @property
    def number(self) -> int:
        return self.observation.packet.number

    @property
    def payload_start(self) -> int:
        return (self.tcp.sequence + bool(self.tcp.flags & _SYN)) & _MASK

    @property
    def payload_end(self) -> int:
        return (self.payload_start + self.tcp.payload_bytes) & _MASK

    @property
    def initial_syn(self) -> bool:
        return is_tcp_opening(self.tcp.flags)

    @property
    def contributes_bytes(self) -> bool:
        return not self.tcp.flags & _RST and (self.tcp.payload_bytes > 0 or bool(self.tcp.flags & _FIN))

    @property
    def valid_lengths(self) -> bool:
        packet = self.observation.packet
        return not packet.inconsistent_length and self.tcp.payload_offset + self.tcp.payload_bytes <= packet.wire_bytes

    def timeline_observation(self) -> TcpTimelineObservation:
        return TcpTimelineObservation(
            self.number, self.observation.packet.timestamp_ns, self.forward, self.tcp.flags, self.tcp.payload_bytes,
        )


@dataclass(slots=True)
class _Epoch:
    frames: list[_Frame] = field(default_factory=list)
    opening: _Frame | None = None
    reply: _Frame | None = None
    opening_complete: bool = False
    ambiguous: bool = False
    reset_frame: int | None = None
    data_extents: dict[bool, int] = field(default_factory=dict)
    fins: dict[bool, int] = field(default_factory=dict)
    acknowledged_fins: set[bool] = field(default_factory=set)
    conflicting_fin: bool = False

    @property
    def closed(self) -> bool:
        return not self.ambiguous and not self.conflicting_fin and len(self.acknowledged_fins) == 2

    def anchor(self, forward: bool) -> int:
        syn = self.opening if self.opening is not None and self.opening.forward == forward else self.reply
        assert syn is not None
        return syn.payload_start

    def append(self, frame: _Frame) -> None:
        if frame.initial_syn and self.opening is None:
            # A SYN inside earlier data cannot establish which incarnation was observed.
            self.ambiguous = any(earlier.contributes_bytes for earlier in self.frames)
        self.frames.append(frame)
        if frame.tcp.flags & _RST:
            self.reset_frame = frame.number
            return
        self._observe_opening(frame)
        if self.opening_complete and not self.ambiguous:
            self._observe_closing(frame)

    def _observe_opening(self, frame: _Frame) -> None:
        tcp = frame.tcp
        if frame.initial_syn:
            if self.opening is None:
                self.opening = frame
            elif (frame.forward, tcp.sequence, tcp.payload_bytes) != (
                self.opening.forward, self.opening.tcp.sequence, self.opening.tcp.payload_bytes,
            ):
                self.ambiguous = True
            return
        if self.opening is None or self.opening.tcp.payload_bytes:
            return

        if tcp.flags & _SYN:
            if (frame.forward == self.opening.forward or not tcp.flags & _ACK or tcp.flags & _FIN
                    or tcp.acknowledgment != self.opening.payload_start or not frame.valid_lengths):
                self.ambiguous = True
            elif self.reply is None:
                self.reply = frame
            elif (tcp.sequence, tcp.payload_bytes) != (self.reply.tcp.sequence, self.reply.tcp.payload_bytes):
                self.ambiguous = True
        elif (
            not self.opening_complete and self.reply is not None and self.reply.tcp.payload_bytes == 0
            and frame.forward == self.opening.forward and tcp.flags & _ACK
            and tcp.sequence == self.opening.payload_start and tcp.acknowledgment == self.reply.payload_start
            and self.opening.valid_lengths and frame.valid_lengths
        ):
            self.ambiguous |= any(earlier.contributes_bytes for earlier in self.frames[:-1])
            self.opening_complete = True

    def _observe_closing(self, frame: _Frame) -> None:
        if not frame.valid_lengths:
            self.conflicting_fin |= frame.contributes_bytes
            return
        tcp = frame.tcp
        anchor = self.anchor(frame.forward)
        start = (frame.payload_start - anchor) & _MASK
        end = start + tcp.payload_bytes
        if end + bool(tcp.flags & _FIN) >= _HALF_SPACE:
            self.conflicting_fin |= frame.contributes_bytes
            return
        if tcp.payload_bytes:
            self.data_extents[frame.forward] = max(self.data_extents.get(frame.forward, 0), end)
        if tcp.flags & _FIN:
            previous = self.fins.setdefault(frame.forward, frame.payload_end)
            self.conflicting_fin |= previous != frame.payload_end
        fin = self.fins.get(frame.forward)
        if fin is not None and self.data_extents.get(frame.forward, 0) > (fin - anchor) & _MASK:
            self.conflicting_fin = True
        opposite = not frame.forward
        if tcp.flags & _ACK and opposite in self.fins and tcp.acknowledgment == (self.fins[opposite] + 1) & _MASK:
            self.acknowledged_fins.add(opposite)


def _native_assembler() -> Callable | None:
    try:
        from ._native_capture import assemble_tcp_direction
    except ImportError:
        return None
    return assemble_tcp_direction if callable(assemble_tcp_direction) else None


def reconstruction_available() -> bool:
    """Check the entry point even when an older native engine is installed."""
    return _native_assembler() is not None


def reconstruct_tcp_pair(
    path: Path, source: ImportSummary, pair: TcpEndpointPair, selected_frame: int, *,
    cancelled: Callable[[], bool] | None = None,
) -> TcpReconstruction:
    assemble = _native_assembler()
    if assemble is None:
        raise TcpReconstructionUnavailable()
    if pair.first == pair.second:
        raise TcpEpochAmbiguous()
    observations = read_tcp_pair_source(path, source, pair, cancelled=cancelled)
    epochs = _split_epochs(observations, pair)
    for epoch in epochs:
        selected = next((frame for frame in epoch.frames if frame.number == selected_frame), None)
        if selected is not None:
            break
    else:
        raise TcpFrameNotInPair()
    if epoch.ambiguous:
        raise TcpEpochAmbiguous()
    if cancelled is not None and cancelled():
        raise PacketImportCancelled()
    if not epoch.opening_complete:
        return _partial_reconstruction(selected, assemble)
    assert epoch.opening is not None
    if selected.number < epoch.opening.number:
        raise TcpEpochAmbiguous()

    forward = _assemble_direction(assemble, epoch.frames, True, epoch.anchor(True))
    if cancelled is not None and cancelled():
        raise PacketImportCancelled()
    reverse = _assemble_direction(assemble, epoch.frames, False, epoch.anchor(False))
    _reject_reused_sequences(epochs, epoch, forward, reverse)
    first_frame = epoch.opening.number
    return TcpReconstruction(
        first_frame, epoch.frames[-1].number, "complete", epoch.reset_frame, forward, reverse,
        observations=tuple(frame.timeline_observation() for frame in epoch.frames if frame.number >= first_frame),
    )


def _split_epochs(observations: list[TcpObservation], pair: TcpEndpointPair) -> list[_Epoch]:
    epochs = []
    current = _Epoch()
    for observation in observations:
        tcp = observation.packet.tcp
        assert tcp is not None
        frame = _Frame(observation, tcp, _endpoint(tcp.source) == pair.first)
        if frame.initial_syn and current.frames and current.closed:
            epochs.append(current)
            current = _Epoch()
        current.append(frame)
        if current.reset_frame is not None:
            epochs.append(current)
            current = _Epoch()
    if current.frames:
        epochs.append(current)
    return epochs


def _partial_reconstruction(selected: _Frame, assemble: Callable) -> TcpReconstruction:
    empty = TcpDirection(None)
    observations = (selected.timeline_observation(),)
    if selected.tcp.flags & _RST:
        return TcpReconstruction(
            selected.number, selected.number, "partial", selected.number, empty, empty, observations=observations,
        )
    if not selected.contributes_bytes:
        raise TcpEpochAmbiguous()
    direction = _assemble_direction(assemble, [selected], selected.forward, selected.payload_start)
    forward, reverse = (direction, empty) if selected.forward else (empty, direction)
    return TcpReconstruction(
        selected.number, selected.number, "partial", None, forward, reverse, observations=observations,
    )


def _assemble_direction(
    assemble: Callable, frames: list[_Frame], forward: bool, anchor: int,
) -> TcpDirection:
    selected = []
    for frame in frames:
        if frame.forward != forward or not frame.contributes_bytes:
            continue
        if not frame.valid_lengths:
            raise TcpEpochAmbiguous()
        selected.append((
            frame.number, frame.tcp.sequence, frame.tcp.flags,
            frame.tcp.payload_bytes, frame.observation.payload,
        ))
    if not selected:
        return TcpDirection(anchor)
    try:
        spans, extent, limited, (fin, fin_offset, fin_frame) = assemble(anchor, selected, _MAX_SPAN)
    except ValueError:
        raise TcpDirectionRejected() from None
    return TcpDirection(
        anchor, tuple(TcpSpan(*span) for span in spans), extent, limited, fin, fin_offset, fin_frame,
    )


def _reject_reused_sequences(
    epochs: list[_Epoch], selected: _Epoch, forward: TcpDirection, reverse: TcpDirection,
) -> None:
    # A reset or acknowledged close separates record ranges. A prior incarnation
    # can still supply a delayed packet with the same sequence origin or interval.
    for epoch in epochs:
        if epoch is selected:
            continue
        if epoch.opening_complete and not epoch.ambiguous and any(
            epoch.anchor(direction) == selected.anchor(direction) for direction in selected.data_extents
        ):
            raise TcpEpochAmbiguous()
        for frame in epoch.frames:
            if not frame.contributes_bytes or frame.tcp.payload_bytes == 0:
                continue
            direction = forward if frame.forward else reverse
            assert direction.anchor is not None
            if direction.observed_extent == 0:
                continue
            offset = (frame.payload_start - direction.anchor) & _MASK
            if offset < direction.observed_extent or offset + frame.tcp.payload_bytes > _SPACE:
                raise TcpEpochAmbiguous()
