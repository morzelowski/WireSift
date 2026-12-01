"""Stream metadata from bounded PCAP and PCAPNG input opened by the caller."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from struct import unpack, unpack_from
from typing import BinaryIO, Iterator, Literal

from .packet_metadata import PacketIssue, TcpSegment, inspect_tcp


_NANOSECONDS = 1_000_000_000
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", _NANOSECONDS),
    b"\xa1\xb2\x3c\x4d": (">", _NANOSECONDS),
}
_SECTION = b"\x0a\x0d\x0d\x0a"
_BYTE_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
_INTERFACE = 1
_OLD_PACKET = 2
_SIMPLE_PACKET = 3
_STATISTICS = 5
_ENHANCED_PACKET = 6
_MINIMUM_BODY_LENGTHS = {
    _INTERFACE: 8, _OLD_PACKET: 20, _SIMPLE_PACKET: 4, _STATISTICS: 12, _ENHANCED_PACKET: 20,
}
_INTERFACE_OPTIONS = {9: (1, "B"), 14: (8, "q")}
_PACKET_OPTIONS = {2: (4, "I"), 4: (8, "Q")}
_STATISTICS_OPTIONS = {5: (8, "Q"), 7: (8, "Q")}


class CaptureError(ValueError):
    def __init__(self, offset: int, reason: str):
        super().__init__(f"Capture offset {offset}: {reason}")
        self.offset = offset
        self.reason = reason


class CaptureLimitError(CaptureError):
    """The input exceeds an explicit import budget."""


@dataclass(frozen=True)
class ImportLimits:
    input_bytes: int = 1024**3
    block_bytes: int = 16 * 1024**2
    packet_bytes: int = 1024**2
    packets: int = 1_000_000
    blocks: int = 2_000_000
    sections: int = 256
    interfaces_per_section: int = 128

    def __post_init__(self) -> None:
        if min(
            self.input_bytes, self.block_bytes, self.packet_bytes, self.packets,
            self.blocks, self.sections, self.interfaces_per_section,
        ) < 1:
            raise ValueError("Import limits must be positive.")


@dataclass(frozen=True)
class CaptureInterface:
    section: int
    interface_id: int
    link_type: int
    snapshot_bytes: int
    ticks_per_second: int
    time_offset_seconds: int
    byte_order: Literal["<", ">"]


@dataclass(frozen=True)
class CapturePacket:
    number: int
    interface: CaptureInterface
    data_offset: int
    timestamp_ticks: int | None
    timestamp_ns: int | None
    captured_bytes: int
    wire_bytes: int
    direction: Literal["inbound", "outbound"] | None
    reported_drops: int | None
    tcp: TcpSegment | None
    decode_issue: PacketIssue | None

    @property
    def truncated(self) -> bool:
        return self.captured_bytes < self.wire_bytes

    @property
    def inconsistent_length(self) -> bool:
        return self.captured_bytes > self.wire_bytes


@dataclass(frozen=True)
class InterfaceStatistics:
    interface: CaptureInterface
    timestamp_ticks: int
    timestamp_ns: int
    interface_drops: int | None
    operating_system_drops: int | None


@dataclass(frozen=True)
class CaptureNotice:
    section: int
    offset: int
    reason: Literal["unsupported_section_version"]


CaptureEvent = CaptureInterface | CapturePacket | InterfaceStatistics | CaptureNotice


class _Reader:
    def __init__(
        self, source: BinaryIO, limits: ImportLimits, observe_tcp: Callable[[CapturePacket, memoryview], None] | None,
    ):
        self.source = source
        self.limits = limits
        self.observe_tcp = observe_tcp
        self.offset = 0
        self.packet_count = 0

    def _read(self, size: int) -> bytes:
        data = self.source.read(size)
        if not isinstance(data, bytes):
            raise TypeError("Capture source must be a blocking binary reader.")
        self.offset += len(data)
        return data

    def take(self, size: int, *, eof: bool = False) -> bytes:
        start = self.offset
        if start + size > self.limits.input_bytes:
            if eof and not self._read(1):
                return b""
            raise CaptureLimitError(start, "input byte limit exceeded")
        data = self._read(size)
        if len(data) == size or (not data and eof):
            return data
        parts = bytearray(data)
        while parts and len(parts) < size:
            chunk = self._read(size - len(parts))
            if not chunk:
                break
            parts.extend(chunk)
        if len(parts) != size:
            raise CaptureError(start, "unexpected end of capture")
        return bytes(parts)

    def skip(self, size: int) -> None:
        if self.offset + size > self.limits.input_bytes:
            raise CaptureLimitError(self.offset, "input byte limit exceeded")
        while size:
            chunk_size = min(size, 64 * 1024)
            self.take(chunk_size)
            size -= chunk_size

    def packet_number(self, start: int, captured_bytes: int) -> int:
        if self.packet_count >= self.limits.packets:
            raise CaptureLimitError(start, "packet count limit exceeded")
        if captured_bytes > self.limits.packet_bytes:
            raise CaptureLimitError(start, "captured packet byte limit exceeded")
        self.packet_count += 1
        return self.packet_count


def read_capture(
    source: BinaryIO, *, limits: ImportLimits = ImportLimits(),
    observe_tcp: Callable[[CapturePacket, memoryview], None] | None = None,
) -> Iterator[CaptureEvent]:
    """Read from the current stream position and leave stream ownership to the caller."""
    reader = _Reader(source, limits, observe_tcp)
    magic = reader.take(4, eof=True)
    if magic in _PCAP_MAGIC:
        yield from _classic(reader, *_PCAP_MAGIC[magic])
    elif magic == _SECTION:
        yield from _next_generation(reader, magic)
    else:
        raise CaptureError(0, "capture format is not supported")


def _timestamp(ticks: int, interface: CaptureInterface) -> int:
    return (
        ticks * _NANOSECONDS // interface.ticks_per_second
        + interface.time_offset_seconds * _NANOSECONDS
    )


def _packet(
    reader: _Reader, number: int, interface: CaptureInterface, offset: int, ticks: int | None,
    payload: memoryview, original: int, *,
    direction: Literal["inbound", "outbound"] | None = None,
    drops: int | None = None,
) -> CapturePacket:
    tcp, issue = inspect_tcp(payload, interface.link_type, interface.byte_order)
    packet = CapturePacket(
        number, interface, offset, ticks, None if ticks is None else _timestamp(ticks, interface),
        len(payload), original, direction, drops, tcp, issue,
    )
    if tcp is not None and reader.observe_tcp is not None:
        reader.observe_tcp(packet, payload[tcp.payload_offset:tcp.payload_offset + tcp.captured_payload_bytes])
    return packet


def _check_snapshot(captured: int, snapshot: int, offset: int) -> None:
    if snapshot and captured > snapshot:
        raise CaptureError(offset, "captured packet exceeds the snapshot length")


def _classic(
    reader: _Reader, endian: Literal["<", ">"], ticks_per_second: int,
) -> Iterator[CaptureEvent]:
    major, minor, _, _, snapshot, link_flags = unpack(f"{endian}HHIIII", reader.take(20))
    if (major, minor) != (2, 4) or snapshot == 0:
        raise CaptureError(0, "unsupported PCAP version or snapshot length")
    interface = CaptureInterface(0, 0, link_flags & 0xFFFF, snapshot, ticks_per_second, 0, endian)
    yield interface
    while header := reader.take(16, eof=True):
        offset = reader.offset - 16
        secs, fraction, captured, original = unpack(f"{endian}IIII", header)
        if fraction >= ticks_per_second:
            raise CaptureError(offset, "PCAP timestamp fraction exceeds its resolution")
        number = reader.packet_number(offset, captured)
        _check_snapshot(captured, snapshot, offset)
        payload = memoryview(reader.take(captured))
        yield _packet(reader, number, interface, offset + 16, secs * ticks_per_second + fraction, payload, original)


def _padded(length: int) -> int:
    return (length + 3) & ~3


def _options(
    data: memoryview, endian: str, offset: int, wanted: dict[int, tuple[int, str]],
) -> dict[int, int]:
    values = {}
    position = 0
    while position < len(data):
        if position + 4 > len(data):
            raise CaptureError(offset + position, "partial PCAPNG option header")
        code, length = unpack_from(f"{endian}HH", data, position)
        option_end = position + 4 + _padded(length)
        if code == 0:
            if length or option_end != len(data):
                raise CaptureError(offset + position, "invalid PCAPNG end-of-options marker")
            break
        if option_end > len(data):
            raise CaptureError(offset + position, "PCAPNG option extends past its block")
        if code in wanted:
            expected_size, encoding = wanted[code]
            if length != expected_size or code in values:
                raise CaptureError(offset + position, "invalid or repeated PCAPNG option")
            values[code] = unpack_from(f"{endian}{encoding}", data, position + 4)[0]
        position = option_end
    return values


def _next_generation(reader: _Reader, kind: bytes) -> Iterator[CaptureEvent]:
    endian: Literal["<", ">"] = "<"
    interfaces: list[CaptureInterface] = []
    section = -1
    supported = False
    section_end: int | None = None
    blocks = 0
    while kind:
        offset = reader.offset - 4
        blocks += 1
        if blocks > reader.limits.blocks:
            raise CaptureLimitError(offset, "block count limit exceeded")
        is_section = kind == _SECTION
        if section_end is not None and (offset > section_end or (offset == section_end) != is_section):
            raise CaptureError(offset, "block conflicts with declared section length")

        length_data = reader.take(4)
        if is_section:
            byte_magic = reader.take(4)
            if byte_magic not in _BYTE_ORDER:
                raise CaptureError(offset, "invalid PCAPNG byte order magic")
            endian = _BYTE_ORDER[byte_magic]
            section += 1
            if section >= reader.limits.sections:
                raise CaptureLimitError(offset, "section count limit exceeded")
        length = unpack(f"{endian}I", length_data)[0]
        if length < (28 if is_section else 12) or length % 4:
            raise CaptureError(offset, "invalid PCAPNG block length")
        if length > reader.limits.block_bytes:
            raise CaptureLimitError(offset, "block byte limit exceeded")
        if not is_section and section_end is not None and offset + length > section_end:
            raise CaptureError(offset, "block extends past declared section length")

        block_type = unpack(f"{endian}I", kind)[0]
        body_bytes = length - (16 if is_section else 12)
        body = None
        if is_section or (supported and block_type in _MINIMUM_BODY_LENGTHS):
            body = memoryview(reader.take(body_bytes))
        else:
            # Unknown blocks and embedded Secrets Blocks are skipped before decoding.
            reader.skip(body_bytes)
        if unpack(f"{endian}I", reader.take(4))[0] != length:
            raise CaptureError(offset, "PCAPNG repeat block length differs from its header")

        if is_section:
            assert body is not None
            major, minor, declared_bytes = unpack_from(f"{endian}HHq", body)
            if declared_bytes < -1:
                raise CaptureError(offset, "invalid PCAPNG section length")
            section_end = offset + length + declared_bytes if declared_bytes >= 0 else None
            interfaces = []
            supported = (major, minor) in ((1, 0), (1, 2))
            if supported:
                _options(body[12:], endian, offset + 24, {})
            else:
                yield CaptureNotice(section, offset, "unsupported_section_version")
        elif body is not None:
            event = _block(reader, block_type, body, interfaces, section, endian, offset)
            yield event
        kind = reader.take(4, eof=True)
    if section_end is not None and reader.offset != section_end:
        raise CaptureError(reader.offset, "capture ended before the declared section end")


def _interface(interfaces: list[CaptureInterface], interface_id: int, offset: int) -> CaptureInterface:
    if interface_id >= len(interfaces):
        raise CaptureError(offset, "PCAPNG block refers to an unknown interface")
    return interfaces[interface_id]


def _block(
    reader: _Reader, kind: int, body: memoryview, interfaces: list[CaptureInterface],
    section: int, endian: Literal["<", ">"], offset: int,
) -> CaptureEvent:
    if len(body) < _MINIMUM_BODY_LENGTHS[kind]:
        raise CaptureError(offset, "PCAPNG block body is too short")
    if kind == _INTERFACE:
        if len(interfaces) >= reader.limits.interfaces_per_section:
            raise CaptureLimitError(offset, "interface count limit exceeded")
        link_type, _, snapshot = unpack_from(f"{endian}HHI", body)
        options = _options(body[8:], endian, offset + 16, _INTERFACE_OPTIONS)
        resolution = options.get(9, 6)
        ticks_per_second = (2 if resolution & 128 else 10) ** (resolution & 127)
        interface = CaptureInterface(
            section, len(interfaces), link_type, snapshot, ticks_per_second, options.get(14, 0), endian,
        )
        interfaces.append(interface)
        return interface
    if kind == _SIMPLE_PACKET:
        interface = _interface(interfaces, 0, offset)
        (original,) = unpack_from(f"{endian}I", body)
        captured = min(original, interface.snapshot_bytes or original)
        number = reader.packet_number(offset, captured)
        if len(body) != 4 + _padded(captured):
            raise CaptureError(offset, "simple packet length conflicts with its block")
        return _packet(reader, number, interface, offset + 12, None, body[4:4 + captured], original)
    if kind == _STATISTICS:
        interface_id, high, low = unpack_from(f"{endian}III", body)
        interface = _interface(interfaces, interface_id, offset)
        options = _options(body[12:], endian, offset + 20, _STATISTICS_OPTIONS)
        ticks = (high << 32) | low
        return InterfaceStatistics(interface, ticks, _timestamp(ticks, interface), options.get(5), options.get(7))

    drops = None
    if kind == _OLD_PACKET:
        interface_id, old_drops = unpack_from(f"{endian}HH", body)
        if old_drops != 0xFFFF:
            drops = old_drops
    else:
        (interface_id,) = unpack_from(f"{endian}I", body)
    interface = _interface(interfaces, interface_id, offset)
    high, low, captured, original = unpack_from(f"{endian}IIII", body, 4)
    number = reader.packet_number(offset, captured)
    _check_snapshot(captured, interface.snapshot_bytes, offset)
    end = 20 + _padded(captured)
    if end > len(body):
        raise CaptureError(offset, "captured packet extends past its block")
    wanted = _PACKET_OPTIONS if kind == _ENHANCED_PACKET else {}
    options = _options(body[end:], endian, offset + 8 + end, wanted)
    direction = {1: "inbound", 2: "outbound"}.get(options.get(2, 0) & 3)
    return _packet(
        reader, number, interface, offset + 28, (high << 32) | low, body[20:20 + captured], original,
        direction=direction, drops=options.get(4, drops),
    )
