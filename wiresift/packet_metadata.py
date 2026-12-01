"""Decode a bounded packet's link, IP, and TCP metadata without retaining payloads."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from struct import unpack_from
from typing import Literal


PacketIssue = Literal[
    "unsupported_link_type", "non_ip", "non_tcp", "truncated_header",
    "malformed_header", "fragmented_ip", "unsupported_ipv6_extension",
]
IPAddress = IPv4Address | IPv6Address
IPV4, IPV6 = 0x0800, 0x86DD
VLAN_TYPES = (0x8100, 0x88A8)
IPV6_EXTENSIONS = (0, 43, 44, 51, 60)
MAX_IPV6_EXTENSIONS = 16


@dataclass(frozen=True)
class Endpoint:
    address: IPAddress
    port: int


@dataclass(frozen=True)
class TcpSegment:
    source: Endpoint
    destination: Endpoint
    sequence: int
    acknowledgment: int
    flags: int
    payload_offset: int
    payload_bytes: int
    captured_payload_bytes: int


def tcp_flag_names(flags: int) -> tuple[str, ...]:
    names = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "0x100")
    return tuple(name for bit, name in enumerate(names) if flags & (1 << bit))


class _PacketHeaderError(ValueError):
    def __init__(self, issue: PacketIssue):
        self.issue = issue


def inspect_tcp(
    packet: memoryview, link_type: int, byte_order: str,
) -> tuple[TcpSegment | None, PacketIssue | None]:
    try:
        version, ip_start = _link_header(packet, link_type, byte_order)
        return _tcp_segment(packet, version, ip_start), None
    except _PacketHeaderError as exc:
        return None, exc.issue


def _readable(packet: memoryview, end: int) -> None:
    if end > len(packet):
        raise _PacketHeaderError("truncated_header")


def _ethertype(packet: memoryview, ethertype: int, offset: int) -> tuple[int, int]:
    for _ in range(2):
        if ethertype not in VLAN_TYPES:
            break
        _readable(packet, offset + 4)
        ethertype = unpack_from("!H", packet, offset + 2)[0]
        offset += 4
    if ethertype == IPV4:
        return 4, offset
    if ethertype == IPV6:
        return 6, offset
    raise _PacketHeaderError("non_ip")


def _link_header(packet: memoryview, link_type: int, byte_order: str) -> tuple[int, int]:
    # The code points are file LINKTYPE values, independent of host DLT values.
    if link_type == 1:  # LINKTYPE_ETHERNET
        _readable(packet, 14)
        return _ethertype(packet, unpack_from("!H", packet, 12)[0], 14)
    if link_type in (113, 276):  # LINKTYPE_LINUX_SLL and LINKTYPE_LINUX_SLL2
        offset, size = (14, 16) if link_type == 113 else (0, 20)
        _readable(packet, size)
        return _ethertype(packet, unpack_from("!H", packet, offset)[0], size)
    if link_type in (0, 108):  # LINKTYPE_NULL and LINKTYPE_LOOP
        _readable(packet, 4)
        endian = byte_order if link_type == 0 else ">"
        family = unpack_from(f"{endian}I", packet)[0]
        # AF_INET6 has distinct values on the BSD systems that write these headers.
        if family == 2:
            return 4, 4
        if family in (24, 28, 30):
            return 6, 4
        raise _PacketHeaderError("non_ip")
    if link_type == 101:  # LINKTYPE_RAW
        _readable(packet, 1)
        version = packet[0] >> 4
        if version in (4, 6):
            return version, 0
        raise _PacketHeaderError("non_ip")
    if link_type in (228, 229):  # LINKTYPE_IPV4 and LINKTYPE_IPV6
        return (4 if link_type == 228 else 6), 0
    raise _PacketHeaderError("unsupported_link_type")


def _ipv4(packet: memoryview, start: int) -> tuple[int, int, IPAddress, IPAddress]:
    _readable(packet, start + 20)
    if packet[start] >> 4 != 4:
        raise _PacketHeaderError("malformed_header")
    header_bytes = (packet[start] & 15) * 4
    total_bytes = unpack_from("!H", packet, start + 2)[0]
    if header_bytes < 20 or total_bytes < header_bytes:
        raise _PacketHeaderError("malformed_header")
    if packet[start + 9] != 6:
        raise _PacketHeaderError("non_tcp")
    if unpack_from("!H", packet, start + 6)[0] & 0x3FFF:
        raise _PacketHeaderError("fragmented_ip")
    source = IPv4Address(bytes(packet[start + 12:start + 16]))
    destination = IPv4Address(bytes(packet[start + 16:start + 20]))
    return start + header_bytes, start + total_bytes, source, destination


def _ipv6(packet: memoryview, start: int) -> tuple[int, int, IPAddress, IPAddress]:
    _readable(packet, start + 40)
    if packet[start] >> 4 != 6:
        raise _PacketHeaderError("malformed_header")
    payload_bytes = unpack_from("!H", packet, start + 4)[0]
    next_header = packet[start + 6]
    if payload_bytes == 0 and next_header == 0:
        raise _PacketHeaderError("unsupported_ipv6_extension")
    offset = start + 40
    end = offset + payload_bytes
    for _ in range(MAX_IPV6_EXTENSIONS):
        if next_header not in IPV6_EXTENSIONS:
            break
        if offset + 2 > end:
            raise _PacketHeaderError("malformed_header")
        _readable(packet, offset + 2)
        following, units = packet[offset:offset + 2]
        if next_header == 44:
            if offset + 8 > end:
                raise _PacketHeaderError("malformed_header")
            _readable(packet, offset + 8)
            if unpack_from("!H", packet, offset + 2)[0] & 0xFFF9:
                raise _PacketHeaderError("fragmented_ip")
            size = 8
        elif next_header == 51:
            size = (units + 2) * 4
            if size < 12:
                raise _PacketHeaderError("malformed_header")
        else:
            size = (units + 1) * 8
        offset += size
        if offset > end:
            raise _PacketHeaderError("malformed_header")
        _readable(packet, offset)
        next_header = following
    if next_header in IPV6_EXTENSIONS or next_header == 50:
        raise _PacketHeaderError("unsupported_ipv6_extension")
    if next_header != 6:
        raise _PacketHeaderError("non_tcp")
    source = IPv6Address(bytes(packet[start + 8:start + 24]))
    destination = IPv6Address(bytes(packet[start + 24:start + 40]))
    return offset, end, source, destination


def _tcp_segment(packet: memoryview, version: int, start: int) -> TcpSegment:
    ip = _ipv4 if version == 4 else _ipv6
    offset, ip_end, source, destination = ip(packet, start)
    if offset + 20 > ip_end:
        raise _PacketHeaderError("malformed_header")
    _readable(packet, offset + 20)
    source_port, destination_port, sequence, acknowledgment, control = unpack_from("!HHIIH", packet, offset)
    header_bytes = (control >> 12) * 4
    payload_start = offset + header_bytes
    if header_bytes < 20 or payload_start > ip_end:
        raise _PacketHeaderError("malformed_header")
    _readable(packet, payload_start)
    return TcpSegment(
        Endpoint(source, source_port), Endpoint(destination, destination_port),
        sequence, acknowledgment, control & 0x1FF, payload_start, ip_end - payload_start,
        min(len(packet), ip_end) - payload_start,
    )
