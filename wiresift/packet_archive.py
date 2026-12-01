"""Store bounded offline capture metadata in a thread-owned project connection."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from io import BufferedReader
from pathlib import Path
import os
import sqlite3
import stat
import time
from typing import TypeGuard

from .packet_metadata import Endpoint
from .pcap import (
    CaptureError, CaptureEvent, CaptureInterface, CaptureLimitError, CaptureNotice, CapturePacket,
    ImportLimits, InterfaceStatistics, read_capture,
)


PAGE_SIZE = 500
HTTP_CLIENT_OPENING_LIMIT = 9
HTTP_SYN_BEFORE_ACCEPT_NS = 2_000_000_000
HTTP_SYN_AFTER_ACCEPT_NS = 100_000_000
SQLITE_INT_MIN, SQLITE_INT_MAX = -(2**63), 2**63 - 1
_WRITE_BATCH = 256
_QUERY_LENGTH = 256
_DISPLAY_NAME_LENGTH = 180
_TCP_PAIR_FIRST = "min(source_endpoint, destination_endpoint)"
_TCP_PAIR_SECOND = "max(source_endpoint, destination_endpoint)"
_TCP_PAIR_ROWS = "source_endpoint IS NOT NULL AND destination_endpoint IS NOT NULL"
_HTTP_OPENING_TIMESTAMP = "CAST(timestamp_ns AS INTEGER)"
# SYN without FIN, RST or ACK. Round-trip canonical timestamps to exclude overflow from the index.
_TCP_OPENING_MASK = 0x17
_TCP_OPENING_FLAGS = 0x02
_HTTP_OPENING_ROWS = (
    f"flags & 0x{_TCP_OPENING_MASK:02x} = 0x{_TCP_OPENING_FLAGS:02x}"
    f" AND timestamp_ns = CAST({_HTTP_OPENING_TIMESTAMP} AS TEXT)"
)
_TCP_OBSERVATION_LIMIT = 8192
_TCP_PAYLOAD_LIMIT = 16 * 1024**2
_SOURCE_COUNTERS = """
    interface_count, packet_count, tcp_packet_count, truncated_packets, inconsistent_length_packets,
    inbound_packets, outbound_packets, packet_drop_reports, reported_packet_drops, statistics_count,
    unsupported_sections
"""
_PACKET_COLUMNS = """
    section, interface_id, data_offset, timestamp_ticks, timestamp_ns, captured_bytes, wire_bytes,
    direction, reported_drops, decode_issue, source_endpoint, destination_endpoint, sequence,
    acknowledgment, flags, payload_offset, payload_bytes, captured_payload_bytes
"""
_INSERT_PACKET = f"""
    INSERT INTO offline_packets (source_id, number, {_PACKET_COLUMNS})
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def is_http_opening_timestamp(value: object) -> TypeGuard[int]:
    """Check whether an archive timestamp can participate in HTTP opening matching."""
    return type(value) is int and value != 0 and SQLITE_INT_MIN <= value <= SQLITE_INT_MAX


def is_tcp_opening(flags: int | None) -> bool:
    """Identify a SYN without FIN, RST or ACK."""
    return isinstance(flags, int) and flags & _TCP_OPENING_MASK == _TCP_OPENING_FLAGS


def http_opening_matches_accept(syn_ns: int | None, accepted_ns: int | None) -> bool:
    """Check whether an opening and acceptance agree within the same-clock inference window."""
    return (
        is_http_opening_timestamp(syn_ns) and is_http_opening_timestamp(accepted_ns) and accepted_ns > 0
        and -HTTP_SYN_AFTER_ACCEPT_NS <= accepted_ns - syn_ns <= HTTP_SYN_BEFORE_ACCEPT_NS
    )


@dataclass(frozen=True, slots=True)
class ImportSummary:
    source_id: int
    name: str
    input_bytes: int
    imported_ns: int
    sha256: str
    interface_count: int
    packet_count: int
    tcp_packet_count: int
    truncated_packets: int
    inconsistent_length_packets: int
    inbound_packets: int
    outbound_packets: int
    packet_drop_reports: int
    reported_packet_drops: int | None
    statistics_count: int
    unsupported_sections: int


@dataclass(frozen=True, slots=True)
class TcpEndpointPair:
    """Two recorded endpoints in one section and interface of the selected capture."""

    section: int
    interface_id: int
    first: str
    second: str


@dataclass(frozen=True, slots=True)
class TcpObservation:
    packet: CapturePacket
    payload: bytes


@dataclass(frozen=True, slots=True)
class PacketRow:
    id: int
    section: int
    interface_id: int
    link_type: int
    data_offset: int
    timestamp_ticks: int | None
    timestamp_ns: int | None
    captured_bytes: int
    wire_bytes: int
    direction: str | None
    reported_drops: int | None
    decode_issue: str | None
    source_endpoint: str | None
    destination_endpoint: str | None
    sequence: int | None
    acknowledgment: int | None
    flags: int | None
    payload_offset: int | None
    payload_bytes: int | None
    captured_payload_bytes: int | None

    @property
    def truncated(self) -> bool:
        return self.captured_bytes < self.wire_bytes

    @property
    def inconsistent_length(self) -> bool:
        return self.captured_bytes > self.wire_bytes

    @property
    def is_tcp_opening(self) -> bool:
        return is_tcp_opening(self.flags)


@dataclass(frozen=True, slots=True)
class StatisticsRow:
    id: int
    section: int
    interface_id: int
    timestamp_ticks: int
    timestamp_ns: int
    interface_drops: int | None
    operating_system_drops: int | None


class PacketImportCancelled(ValueError):
    """The user cancelled an offline capture operation."""


class PacketSourceMismatch(ValueError):
    """The selected file did not match the recorded capture."""


@dataclass(slots=True)
class _Tally:
    interfaces: int = 0
    packets: int = 0
    tcp: int = 0
    truncated: int = 0
    inconsistent_lengths: int = 0
    inbound: int = 0
    outbound: int = 0
    drop_reports: int = 0
    reported_drops: int = 0
    statistics: int = 0
    unsupported_sections: int = 0

    def observe(self, packet: CapturePacket) -> None:
        self.packets += 1
        self.tcp += packet.tcp is not None
        self.truncated += packet.truncated
        self.inconsistent_lengths += packet.inconsistent_length
        self.inbound += packet.direction == "inbound"
        self.outbound += packet.direction == "outbound"
        if packet.reported_drops is not None:
            self.drop_reports += 1
            self.reported_drops += packet.reported_drops


class _DigestReader(BufferedReader):
    def __init__(self, source, cancelled: Callable[[], bool] | None):
        super().__init__(source)
        self._cancelled = cancelled
        self.digest = hashlib.sha256()
        self.input_bytes = 0

    def read(self, size: int = -1) -> bytes:
        if self._cancelled is not None and self._cancelled():
            raise PacketImportCancelled()
        data = super().read(size)
        self.digest.update(data)
        self.input_bytes += len(data)
        return data


@contextmanager
def _open_source(path: Path, *, cancelled: Callable[[], bool] | None = None) -> Iterator[_DigestReader]:
    if not path.is_file():
        raise OSError("Choose a regular capture file.")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    try:
        raw = os.fdopen(descriptor, "rb", buffering=0)
    except BaseException:
        os.close(descriptor)
        raise
    with raw:
        if not stat.S_ISREG(os.fstat(raw.fileno()).st_mode):
            raise OSError("Choose a regular capture file.")
        with _DigestReader(raw, cancelled) as stream:
            yield stream


def _display_name(path: Path) -> str:
    clean = "".join(char if char.isprintable() else " " for char in path.name).strip()
    return clean[:_DISPLAY_NAME_LENGTH] or "Capture"


def _endpoint(value: Endpoint) -> str:
    if value.address.version == 6:
        return f"[{value.address}]:{value.port}"
    return f"{value.address}:{value.port}"


def read_tcp_pair_source(
    path: Path, source: ImportSummary, pair: TcpEndpointPair, *, cancelled: Callable[[], bool] | None = None,
) -> list[TcpObservation]:
    """Reparse the selected pair and return its payloads only after verifying the source."""
    observations: list[TcpObservation] = []
    endpoints = sorted((pair.first, pair.second))
    payload_bytes = 0

    def observe(packet: CapturePacket, payload: memoryview) -> None:
        nonlocal payload_bytes
        if (packet.interface.section, packet.interface.interface_id) != (pair.section, pair.interface_id):
            return
        tcp = packet.tcp
        assert tcp is not None
        if sorted((_endpoint(tcp.source), _endpoint(tcp.destination))) != endpoints:
            return
        if len(observations) >= _TCP_OBSERVATION_LIMIT or payload_bytes + len(payload) > _TCP_PAYLOAD_LIMIT:
            raise CaptureLimitError(packet.data_offset, "TCP pair observation limit exceeded")
        observations.append(TcpObservation(packet, bytes(payload)))
        payload_bytes += len(payload)

    with _open_source(Path(path), cancelled=cancelled) as stream:
        initial = os.fstat(stream.fileno())
        if initial.st_size != source.input_bytes:
            raise PacketSourceMismatch()
        for _event in read_capture(stream, observe_tcp=observe):
            pass
        final = os.fstat(stream.fileno())
        if (
            stream.input_bytes != source.input_bytes or final.st_size != initial.st_size
            or final.st_mtime_ns != initial.st_mtime_ns or stream.digest.hexdigest() != source.sha256
        ):
            raise PacketSourceMismatch()
    return observations


def _decimal(value: int | None) -> str | None:
    # PCAPNG offsets, resolutions, and counters can exceed SQLite's signed 64-bit integer.
    return str(value) if value is not None else None


def _number(value: str | None) -> int | None:
    return int(value) if value is not None else None


def _records(cursor):
    names = [column[0] for column in cursor.description]
    return (dict(zip(names, row)) for row in cursor)


def _packet_rows(cursor) -> list[PacketRow]:
    results = []
    for row in _records(cursor):
        for key in ("timestamp_ticks", "timestamp_ns", "reported_drops"):
            row[key] = _number(row[key])
        results.append(PacketRow(**row))
    return results


def _check_page(limit: int, before_id: int | None) -> None:
    if not isinstance(limit, int) or not 1 <= limit <= PAGE_SIZE:
        raise ValueError(f"Page size must be from 1 to {PAGE_SIZE}.")
    if before_id is not None and (not isinstance(before_id, int) or before_id < 1):
        raise ValueError("The page cursor must be a positive ID.")


def _packet_values(source_id: int, packet: CapturePacket) -> tuple:
    tcp = packet.tcp
    tcp_values = (None,) * 8 if tcp is None else (
        _endpoint(tcp.source), _endpoint(tcp.destination), tcp.sequence, tcp.acknowledgment,
        tcp.flags, tcp.payload_offset, tcp.payload_bytes, tcp.captured_payload_bytes,
    )
    return (
        source_id, packet.number, packet.interface.section, packet.interface.interface_id,
        packet.data_offset, _decimal(packet.timestamp_ticks), _decimal(packet.timestamp_ns),
        packet.captured_bytes, packet.wire_bytes, packet.direction, _decimal(packet.reported_drops),
        packet.decode_issue, *tcp_values,
    )


class PacketArchive:
    """Integrate offline packet metadata with the caller's SQLite project."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def initialize(self) -> None:
        """Create tables within the caller's schema migration transaction."""
        self._db.execute("""
            CREATE TABLE offline_captures (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                input_bytes INTEGER NOT NULL,
                imported_ns INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                interface_count INTEGER NOT NULL DEFAULT 0,
                packet_count INTEGER NOT NULL DEFAULT 0,
                tcp_packet_count INTEGER NOT NULL DEFAULT 0,
                truncated_packets INTEGER NOT NULL DEFAULT 0,
                inconsistent_length_packets INTEGER NOT NULL DEFAULT 0,
                inbound_packets INTEGER NOT NULL DEFAULT 0,
                outbound_packets INTEGER NOT NULL DEFAULT 0,
                packet_drop_reports INTEGER NOT NULL DEFAULT 0,
                reported_packet_drops TEXT,
                statistics_count INTEGER NOT NULL DEFAULT 0,
                unsupported_sections INTEGER NOT NULL DEFAULT 0
            )
        """)
        self._db.execute("""
            CREATE TABLE offline_interfaces (
                source_id INTEGER NOT NULL REFERENCES offline_captures(id) ON DELETE CASCADE,
                section INTEGER NOT NULL,
                interface_id INTEGER NOT NULL,
                link_type INTEGER NOT NULL,
                snapshot_bytes INTEGER NOT NULL,
                ticks_per_second TEXT NOT NULL,
                time_offset_seconds INTEGER NOT NULL,
                byte_order TEXT NOT NULL,
                PRIMARY KEY (source_id, section, interface_id)
            )
        """)
        self._db.execute("""
            CREATE TABLE offline_packets (
                source_id INTEGER NOT NULL,
                number INTEGER NOT NULL,
                section INTEGER NOT NULL,
                interface_id INTEGER NOT NULL,
                data_offset INTEGER NOT NULL,
                timestamp_ticks TEXT,
                timestamp_ns TEXT,
                captured_bytes INTEGER NOT NULL,
                wire_bytes INTEGER NOT NULL,
                direction TEXT,
                reported_drops TEXT,
                decode_issue TEXT,
                source_endpoint TEXT,
                destination_endpoint TEXT,
                sequence INTEGER,
                acknowledgment INTEGER,
                flags INTEGER,
                payload_offset INTEGER,
                payload_bytes INTEGER,
                captured_payload_bytes INTEGER,
                PRIMARY KEY (source_id, number),
                FOREIGN KEY (source_id, section, interface_id)
                    REFERENCES offline_interfaces(source_id, section, interface_id) ON DELETE CASCADE
            )
        """)
        self._db.execute("""
            CREATE TABLE offline_statistics (
                id INTEGER PRIMARY KEY,
                source_id INTEGER NOT NULL,
                section INTEGER NOT NULL,
                interface_id INTEGER NOT NULL,
                timestamp_ticks TEXT NOT NULL,
                timestamp_ns TEXT NOT NULL,
                interface_drops TEXT,
                operating_system_drops TEXT,
                FOREIGN KEY (source_id, section, interface_id)
                    REFERENCES offline_interfaces(source_id, section, interface_id) ON DELETE CASCADE
            )
        """)
        self._db.execute("CREATE INDEX offline_statistics_source ON offline_statistics(source_id, id)")
        self.add_tcp_pair_index()
        self.add_http_opening_index()

    def add_tcp_pair_index(self) -> None:
        self._db.execute(f"""
            CREATE INDEX offline_packets_tcp_pair ON offline_packets (
                source_id, section, interface_id, {_TCP_PAIR_FIRST}, {_TCP_PAIR_SECOND}, number
            ) WHERE {_TCP_PAIR_ROWS}
        """)

    def add_http_opening_index(self) -> None:
        self._db.execute(f"""
            CREATE INDEX IF NOT EXISTS offline_packets_http_opening ON offline_packets (
                source_id, source_endpoint, destination_endpoint, {_HTTP_OPENING_TIMESTAMP}, number
            ) WHERE {_HTTP_OPENING_ROWS}
        """)

    def validate(self) -> None:
        """Check archive table columns during project open without reading stored data."""
        columns = (
            ("offline_captures", "id, name, input_bytes, imported_ns, sha256, " + _SOURCE_COUNTERS),
            ("offline_packets", "source_id, number, " + _PACKET_COLUMNS),
            (
                "offline_interfaces",
                "source_id, section, interface_id, link_type, snapshot_bytes, ticks_per_second, "
                "time_offset_seconds, byte_order",
            ),
            (
                "offline_statistics",
                "id, source_id, section, interface_id, timestamp_ticks, timestamp_ns, "
                "interface_drops, operating_system_drops",
            ),
        )
        for table, fields in columns:
            self._db.execute(f"SELECT {fields} FROM {table} LIMIT 0")

    def import_capture(
        self, path: Path, *, limits: ImportLimits = ImportLimits(), cancelled: Callable[[], bool] | None = None,
    ) -> ImportSummary:
        """Import an explicit file atomically, on a connection idle before the call."""
        if self._db.in_transaction:
            raise RuntimeError("Capture import requires a connection outside another transaction.")
        path = Path(path)
        name = _display_name(path)
        imported_ns = time.time_ns()
        with _open_source(path) as source:
            initial_stat = os.fstat(source.fileno())
            if initial_stat.st_size > limits.input_bytes:
                raise CaptureLimitError(0, "input byte limit exceeded")
            with self._db:
                self._db.execute("BEGIN IMMEDIATE")
                cursor = self._db.execute(
                    "INSERT INTO offline_captures (name, input_bytes, imported_ns, sha256) VALUES (?, ?, ?, '')",
                    (name, initial_stat.st_size, imported_ns),
                )
                source_id = cursor.lastrowid
                assert source_id is not None
                tally = self._write_events(source_id, read_capture(source, limits=limits), cancelled)
                if cancelled is not None and cancelled():
                    raise PacketImportCancelled()
                final_stat = os.fstat(source.fileno())
                if (
                    source.input_bytes != initial_stat.st_size
                    or final_stat.st_size != initial_stat.st_size
                    or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
                ):
                    raise CaptureError(source.input_bytes, "capture changed during import")
                digest = source.digest.hexdigest()
                drops = tally.reported_drops if tally.drop_reports else None
                summary = ImportSummary(
                    source_id, name, source.input_bytes, imported_ns, digest,
                    tally.interfaces, tally.packets, tally.tcp, tally.truncated, tally.inconsistent_lengths,
                    tally.inbound, tally.outbound, tally.drop_reports, drops,
                    tally.statistics, tally.unsupported_sections,
                )
                self._db.execute(
                    f"""
                    UPDATE offline_captures
                    SET sha256 = ?, ({_SOURCE_COUNTERS}) = (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    WHERE id = ?
                    """,
                    (
                        digest, tally.interfaces, tally.packets, tally.tcp, tally.truncated, tally.inconsistent_lengths,
                        tally.inbound, tally.outbound, tally.drop_reports, _decimal(drops),
                        tally.statistics, tally.unsupported_sections, source_id,
                    ),
                )
        return summary

    def _write_events(
        self, source_id: int, events: Iterator[CaptureEvent], cancelled: Callable[[], bool] | None,
    ) -> _Tally:
        tally = _Tally()
        packets: list[tuple] = []
        for event in events:
            if cancelled is not None and cancelled():
                raise PacketImportCancelled()
            if isinstance(event, CaptureInterface):
                self._db.execute(
                    """
                    INSERT INTO offline_interfaces (
                        source_id, section, interface_id, link_type, snapshot_bytes, ticks_per_second,
                        time_offset_seconds, byte_order
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_id, event.section, event.interface_id, event.link_type, event.snapshot_bytes,
                        _decimal(event.ticks_per_second), event.time_offset_seconds, event.byte_order,
                    ),
                )
                tally.interfaces += 1
            elif isinstance(event, CapturePacket):
                packets.append(_packet_values(source_id, event))
                tally.observe(event)
                if len(packets) == _WRITE_BATCH:
                    self._db.executemany(_INSERT_PACKET, packets)
                    packets.clear()
            elif isinstance(event, InterfaceStatistics):
                self._db.execute(
                    """
                    INSERT INTO offline_statistics (
                        source_id, section, interface_id, timestamp_ticks, timestamp_ns,
                        interface_drops, operating_system_drops
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_id, event.interface.section, event.interface.interface_id,
                        _decimal(event.timestamp_ticks), _decimal(event.timestamp_ns),
                        _decimal(event.interface_drops), _decimal(event.operating_system_drops),
                    ),
                )
                tally.statistics += 1
            elif isinstance(event, CaptureNotice):
                tally.unsupported_sections += 1
        if packets:
            self._db.executemany(_INSERT_PACKET, packets)
        return tally

    def sources(self, *, limit: int = PAGE_SIZE, before_id: int | None = None) -> list[ImportSummary]:
        _check_page(limit, before_id)
        where = "WHERE id < ?" if before_id is not None else ""
        parameters = (before_id, limit) if before_id is not None else (limit,)
        cursor = self._db.execute(
            f"""
            SELECT id AS source_id, name, input_bytes, imported_ns, sha256, {_SOURCE_COUNTERS}
            FROM offline_captures {where} ORDER BY id DESC LIMIT ?
            """,
            parameters,
        )
        results = []
        for row in _records(cursor):
            row["reported_packet_drops"] = _number(row["reported_packet_drops"])
            results.append(ImportSummary(**row))
        return results

    def packets(
        self, source_id: int, query: str = "", *, pair: TcpEndpointPair | None = None,
        limit: int = PAGE_SIZE, before_id: int | None = None,
    ) -> list[PacketRow]:
        _check_page(limit, before_id)
        if len(query) > _QUERY_LENGTH:
            raise ValueError(f"Packet search accepts up to {_QUERY_LENGTH} characters.")
        query = query.strip().lower()
        where = ["p.source_id = ?"]
        parameters = [source_id]
        if pair is not None:
            where.append(f"""
                p.section = ? AND p.interface_id = ? AND {_TCP_PAIR_ROWS}
                AND {_TCP_PAIR_FIRST} = ? AND {_TCP_PAIR_SECOND} = ?
            """)
            parameters.extend((pair.section, pair.interface_id, *sorted((pair.first, pair.second))))
        if before_id is not None:
            where.append("p.number < ?")
            parameters.append(before_id)
        if query:
            where.append("""
                (instr(CAST(p.number AS TEXT), ?) > 0 OR instr(p.source_endpoint, ?) > 0
                 OR instr(p.destination_endpoint, ?) > 0 OR instr(p.direction, ?) > 0
                 OR instr(p.decode_issue, ?) > 0)
            """)
            parameters.extend([query] * 5)
        parameters.append(limit)
        cursor = self._db.execute(
            f"""
            SELECT p.number AS id, i.link_type, {_PACKET_COLUMNS}
            FROM offline_packets p
            JOIN offline_interfaces i USING (source_id, section, interface_id)
            WHERE {" AND ".join(where)}
            ORDER BY p.number DESC LIMIT ?
            """,
            parameters,
        )
        return _packet_rows(cursor)

    def http_client_openings(
        self, source_id: int, client_endpoint: str, listener_endpoint: str, accepted_ns: int,
    ) -> list[PacketRow]:
        """List directional opening observations within two seconds before to 100 ms after accept.

        This compares timestamps on the same host clock. A full result may have more candidates.
        """
        if not SQLITE_INT_MIN <= accepted_ns <= SQLITE_INT_MAX:
            return []
        bounds = (
            max(accepted_ns - HTTP_SYN_BEFORE_ACCEPT_NS, SQLITE_INT_MIN),
            min(accepted_ns + HTTP_SYN_AFTER_ACCEPT_NS, SQLITE_INT_MAX),
        )
        cursor = self._db.execute(
            f"""
            SELECT p.number AS id, i.link_type, {_PACKET_COLUMNS}
            FROM offline_packets p
            JOIN offline_interfaces i USING (source_id, section, interface_id)
            WHERE p.source_id = ? AND p.source_endpoint = ? AND p.destination_endpoint = ?
                AND {_HTTP_OPENING_ROWS} AND {_HTTP_OPENING_TIMESTAMP} BETWEEN ? AND ?
            ORDER BY {_HTTP_OPENING_TIMESTAMP}, p.number LIMIT ?
            """,
            (source_id, client_endpoint, listener_endpoint, *bounds, HTTP_CLIENT_OPENING_LIMIT),
        )
        return _packet_rows(cursor)

    def statistics(
        self, source_id: int, *, limit: int = PAGE_SIZE, before_id: int | None = None,
    ) -> list[StatisticsRow]:
        _check_page(limit, before_id)
        page = "AND id < ?" if before_id is not None else ""
        parameters = (source_id, before_id, limit) if before_id is not None else (source_id, limit)
        cursor = self._db.execute(
            f"""
            SELECT id, section, interface_id, timestamp_ticks, timestamp_ns, interface_drops, operating_system_drops
            FROM offline_statistics WHERE source_id = ? {page} ORDER BY id DESC LIMIT ?
            """,
            parameters,
        )
        results = []
        for row in _records(cursor):
            for key in ("timestamp_ticks", "timestamp_ns", "interface_drops", "operating_system_drops"):
                row[key] = _number(row[key])
            results.append(StatisticsRow(**row))
        return results
