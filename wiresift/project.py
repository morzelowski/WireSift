import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager
from functools import partial
from ipaddress import ip_address
from itertools import chain
from pathlib import Path

from . import project_cipher
from .diagnostics import MAX_EVENTS, DiagnosticDetail, DiagnosticRecord, Event
from .listener_settings import DEFAULT_LISTENER_SETTINGS, LISTENER_SETTINGS_BYTES, encode_listener_settings
from .model import (
    HTTP_METHODS, Annotation, BodyChunk, Exchange, HarProvenance, HistoryRow, HttpBodyChunk, HttpClientSocket, HttpExchangeMetrics,
    HttpExchangePreview, HttpMessagePreview, HttpOpeningCandidate, HttpTimelineTiming,
    ImportedHarExchange, RecordedResponseHead, RelayConnection, RelayRow, SavedHistoryFilter, TlsMetadata,
)
from .packet_archive import (
    HTTP_SYN_AFTER_ACCEPT_NS, HTTP_SYN_BEFORE_ACCEPT_NS, SQLITE_INT_MAX, PacketArchive, is_http_opening_timestamp,
)
from .project_cipher import ENCRYPTED_PROJECT_SUFFIX, ProjectEncryptionUnavailable, ProjectUnlockError
from .resource_map import (
    HTTP_RESOURCE_PAGE_SIZE, SCOPE_DOCUMENT_BYTES, HttpResourcePage, InvalidProjectScope, ProjectScope,
    compile_project_scope, resource_observation,
)

APPLICATION_ID = 0x57534946  # WSIF
SCHEMA_VERSION = 11
HISTORY_PAGE_SIZE = 500
HISTORY_FILTER_NAME_LIMIT = 80
HISTORY_FILTER_QUERY_LIMIT = 1024
HISTORY_FILTER_LIMIT = 100
HISTORY_SOURCES = ("recorded", "har")
HAR_IMPORT_ENTRY_LIMIT = 256
HAR_SOURCE_NAME_LIMIT = 180
HTTP_OPENING_CANDIDATE_LIMIT = 9
NOTE_LIMIT = 4096
WORKBENCH_SNAPSHOT_LIMIT = 4 * 1024 * 1024
WORKBENCH_DRAFT_LIMIT = 12
ORGANIZER_DOCUMENT_LIMIT = 4 * 1024 * 1024
ORGANIZER_COLLECTION_LIMIT = 16
ORGANIZER_ITEM_LIMIT = 64
PROJECT_ERRORS = (OSError, sqlite3.Error, ValueError, *project_cipher.SQLCIPHER_ERRORS)
_SQL_BATCH_LIMIT = 32
_PREVIEW_METHOD_CHARS = 256
_PREVIEW_URL_CHARS = 8192
_PREVIEW_HEADER_BYTES = 512 * 1024
_REVIEW_HEADER_COUNT = 2048
_PREVIEW_BODY_BYTES = 16 * 1024
_PREVIEW_LENGTH_LIMIT = 2 * 1024 * 1024
BODY_CHUNK_BYTES = 64 * 1024
# Protocol heads are capped at 64 KiB, but JSON storage expands quoted and non-ASCII fields.
_RECORDED_HEAD_BYTES = 512 * 1024
_HTTP_ENDPOINT_MAX_CHARS = 47  # A bracketed IPv6 address and port.
_ANNOTATION_BOOKMARK_CHECK = "bookmarked IN (0, 1)"
_ANNOTATION_INDEX_WHERE = "bookmarked = 1"
_WORKBENCH_TABLE = "workbench_snapshot"
_SCOPE_TABLE = "project_scope"
_LISTENER_SETTINGS_TABLE = "project_listener_settings"
_ORGANIZER_TABLE = "organizer_snapshot"
_HISTORY_FILTER_DEFINITION = f"""CREATE TABLE history_filters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK(
        typeof(name) = 'text' AND length(name) BETWEEN 1 AND {HISTORY_FILTER_NAME_LIMIT}),
    name_key TEXT NOT NULL UNIQUE,
    query TEXT NOT NULL CHECK(typeof(query) = 'text' AND length(query) <= {HISTORY_FILTER_QUERY_LIMIT}),
    status_class INTEGER CHECK(status_class IS NULL OR
        (typeof(status_class) = 'integer' AND status_class BETWEEN 1 AND 5)),
    bookmarked_only INTEGER NOT NULL CHECK(bookmarked_only IN (0, 1))
)"""
_HAR_IMPORT_TABLE = "har_imported_exchanges"
_HAR_IMPORT_INDEX = f"sqlite_autoindex_{_HAR_IMPORT_TABLE}_1"
_HAR_IMPORT_DEFINITION = f"""CREATE TABLE {_HAR_IMPORT_TABLE} (
    exchange_id INTEGER PRIMARY KEY REFERENCES exchanges(id) ON DELETE CASCADE,
    source_digest TEXT NOT NULL CHECK (
        length(source_digest) = 64 AND source_digest NOT GLOB '*[^0-9a-f]*'
    ),
    source_name TEXT NOT NULL CHECK (length(source_name) BETWEEN 1 AND {HAR_SOURCE_NAME_LIMIT}),
    source_index INTEGER NOT NULL CHECK (typeof(source_index) = 'integer' AND source_index > 0),
    request_incomplete INTEGER NOT NULL CHECK (request_incomplete IN (0, 1)),
    response_incomplete INTEGER NOT NULL CHECK (response_incomplete IN (0, 1)),
    duration_known INTEGER NOT NULL CHECK (duration_known IN (0, 1)),
    UNIQUE(source_digest, source_index)
)"""
_ORGANIZER_EXCHANGE_FIELDS = {"id", "method", "url", "status", "request", "response"}
ORGANIZER_PREVIEW_FIELDS = ("raw", "hex", "bodyBytes", "bodyPreviewBytes", "previewTruncated", "headersOmitted")

_BASE_EXCHANGE_COLUMNS = (
    "started_ns", "duration_ns", "method", "url", "status", "request_headers", "response_headers",
    "request_preview", "response_preview", "request_bytes", "response_bytes",
)
_TLS_EXCHANGE_COLUMNS = {
    "tls_protocol": "TEXT",
    "tls_cipher": "TEXT",
    "tls_peer_sha256": "TEXT",
    "tls_not_after_ns": "INTEGER",
}
_HTTP_CLIENT_SOCKET_COLUMNS = {"client_endpoint": "TEXT", "listener_endpoint": "TEXT", "accepted_ns": "INTEGER"}
_EXCHANGE_CONTENT_COLUMNS = ", ".join((*_BASE_EXCHANGE_COLUMNS, *_TLS_EXCHANGE_COLUMNS))
_BODY_STATE_COLUMNS = ("request_available_bytes", "response_available_bytes")
_FIRST_LINE_COLUMNS = ("request_first_line", "response_first_line")
_EXCHANGE_COLUMN_NAMES = (*_BASE_EXCHANGE_COLUMNS, *_TLS_EXCHANGE_COLUMNS, *_HTTP_CLIENT_SOCKET_COLUMNS,
                          *_BODY_STATE_COLUMNS, *_FIRST_LINE_COLUMNS)
_PRE_V10_EXCHANGE_COLUMNS = (*_BASE_EXCHANGE_COLUMNS, *_TLS_EXCHANGE_COLUMNS, *_HTTP_CLIENT_SOCKET_COLUMNS)
_EXCHANGE_COLUMNS = ", ".join(_EXCHANGE_COLUMN_NAMES)
_INSERT_EXCHANGE_PREFIX = f"INSERT INTO exchanges ({_EXCHANGE_COLUMNS}) VALUES "
_EXCHANGE_PLACEHOLDERS = f"({', '.join('?' for _ in _EXCHANGE_COLUMN_NAMES)})"
_INSERT_EXCHANGE = _INSERT_EXCHANGE_PREFIX + _EXCHANGE_PLACEHOLDERS
_INSERT_EXCHANGE_GROUPS = tuple(
    _INSERT_EXCHANGE_PREFIX + ", ".join([_EXCHANGE_PLACEHOLDERS] * size)
    for size in range(1, _SQL_BATCH_LIMIT + 1)
)
# Use raw byte bounds for both reads and index entries, allowing two bytes per ASCII character in UTF-16.
_HTTP_ENDPOINT_ELIGIBLE = (
    f"typeof({{column}}) = 'text' AND length(CAST({{column}} AS BLOB)) <= {2 * _HTTP_ENDPOINT_MAX_CHARS}"
)
_CLIENT_ENDPOINT_ELIGIBLE = _HTTP_ENDPOINT_ELIGIBLE.format(column="client_endpoint")
_LISTENER_ENDPOINT_ELIGIBLE = _HTTP_ENDPOINT_ELIGIBLE.format(column="listener_endpoint")
_HTTP_ACCEPT_ELIGIBLE = "typeof(accepted_ns) = 'integer' AND accepted_ns > 0"
_HTTP_CLIENT_SOCKET_PROJECTION = f"""
    CASE WHEN {_CLIENT_ENDPOINT_ELIGIBLE} THEN CAST(client_endpoint AS BLOB) END AS client_endpoint,
    CASE WHEN {_LISTENER_ENDPOINT_ELIGIBLE} THEN CAST(listener_endpoint AS BLOB) END AS listener_endpoint,
    CASE WHEN {_HTTP_ACCEPT_ELIGIBLE} THEN accepted_ns END AS accepted_ns
"""
_HTTP_OPENING_CANDIDATE_ROWS = f"""
    {_CLIENT_ENDPOINT_ELIGIBLE} AND {_LISTENER_ENDPOINT_ELIGIBLE} AND {_HTTP_ACCEPT_ELIGIBLE}
"""
_HTTP_OPENING_ENDPOINT_MATCH = "client_endpoint COLLATE BINARY = ? AND listener_endpoint COLLATE BINARY = ?"

_RELAY_METADATA_COLUMNS = """
    started_ns, duration_ns, client_endpoint, upstream_endpoint,
    client_bytes, upstream_bytes, client_eof, upstream_eof, outcome
"""
_RELAY_COLUMNS = _RELAY_METADATA_COLUMNS + ", client_preview, upstream_preview"


class ProjectFormatError(ValueError):
    """The file does not use a supported WireSift project format."""


class ProjectBusyError(OSError):
    """The selected project needs its normal writer to finish and close."""


class ProjectChangedError(OSError):
    """The selected file no longer matches the approved project."""


class AnnotationSaveUnconfirmed(OSError):
    """An annotation commit was attempted but the settled snapshot could not be verified."""


class DiagnosticSaveUnconfirmed(OSError):
    """A diagnostic commit was attempted but the settled project could not be verified."""


class WorkbenchSaveUnconfirmed(OSError):
    """A Workbench commit was attempted but the settled snapshot could not be verified."""


class ScopeSaveUnconfirmed(OSError):
    """A scope commit was attempted but the settled snapshot could not be verified."""


class ListenerSettingsSaveUnconfirmed(OSError):
    """A listener settings commit was attempted but the settled project could not be verified."""


class OrganizerSaveUnconfirmed(OSError):
    """An Organizer commit was attempted but the settled snapshot could not be verified."""


class HarImportUnconfirmed(OSError):
    """A HAR import was attempted but the settled project could not be verified."""


class HistoryFilterSaveUnconfirmed(OSError):
    """A filter change was attempted but the settled project could not be verified."""


class InvalidOrganizer(ValueError):
    """The Organizer document or one of its entries is invalid."""


class InvalidWorkbenchSnapshot(ValueError):
    """The Workbench snapshot could not be decoded or is outside its format limits."""


def _project_signature(path: Path, *, follow_symlinks: bool = True) -> tuple[int, int, int, int, int]:
    metadata = path.stat(follow_symlinks=follow_symlinks)
    if not stat.S_ISREG(metadata.st_mode):
        raise ProjectFormatError("The project is not a regular file")
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def closed_project_signature(path: Path) -> tuple[int, int, int, int, int]:
    signature = _project_signature(path)
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise ProjectBusyError("Close the selected project before opening the preview")
    return signature


class HistoryFilterConflict(ValueError):
    """A saved filter already uses this name."""


class HistoryFilterLimit(ValueError):
    """The project already contains the maximum number of saved filters."""


def _project_backend(path: Path, password: str | None):
    if path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX:
        phrase = project_cipher.key_phrase(password)
        return project_cipher.require_sqlcipher(), phrase
    if password is not None:
        raise ProjectFormatError("An encrypted project requires the encrypted project file extension")
    return sqlite3, None


def _configure_project_encryption(db, backend, phrase: str, *, created: bool, annotation_write: bool = False) -> None:
    try:
        project_cipher.configure_encryption(db, phrase)
        if not created and db.execute("PRAGMA application_id").fetchone() != (APPLICATION_ID,):
            raise ProjectUnlockError("The encrypted project could not be unlocked")
    except backend.DatabaseError as error:
        if annotation_write:
            _check_annotation_lock_error(error)
            if _sqlite_primary_error(error) not in (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT):
                raise
        if not created:
            raise ProjectUnlockError("The encrypted project could not be unlocked") from None
        raise


def _project_version(db) -> int:
    application_id = db.execute("PRAGMA application_id").fetchone()[0]
    if application_id != APPLICATION_ID:
        raise ProjectFormatError("The selected file is not a WireSift project")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if not 1 <= version <= SCHEMA_VERSION:
        raise ProjectFormatError(f"Unsupported WireSift project version {version}")
    return version


class Project:
    """A thread-owned connection to a persistent capture project."""

    def __init__(
        self, path: Path, *, create: bool = True, password: str | None = None, read_only: bool = False,
        capture_signature: tuple[int, int, int, int, int] | None = None,
    ) -> None:
        if create and read_only:
            raise ValueError("A read-only project must already exist")
        if capture_signature is not None and (create or read_only):
            raise ValueError("A capture writer requires an existing project")
        path = Path(path).resolve(strict=True) if read_only else Path(path).absolute()
        if read_only:
            closed_project_signature(path)
        if capture_signature is not None:
            _assert_project_signature(path, capture_signature)
            if closed_project_signature(path) != capture_signature:
                raise ProjectChangedError("The selected project changed")
        self._capture_target = (path, capture_signature[:2]) if capture_signature is not None else None
        backend, phrase = _project_backend(path, password)
        self.encrypted = phrase is not None
        self._bounded_cipher = self.encrypted and (read_only or self._capture_target is not None)

        created = False
        if create:
            try:
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(descriptor)
                created = True

        # Immutable reads of a closed snapshot avoid creating WAL/SHM sidecars.
        options = "mode=ro&immutable=1" if read_only else "mode=rw"
        self._db = backend.connect(f"{path.as_uri()}?{options}", uri=True, timeout=1.0)
        self.packet_archive = PacketArchive(self._db)
        try:
            if capture_signature is not None:
                _assert_project_signature(path, capture_signature)
                if self._db.execute("PRAGMA locking_mode = EXCLUSIVE").fetchone()[0] != "exclusive":
                    raise ProjectBusyError("An exclusive project lock is unavailable")
            if phrase is not None:
                _configure_project_encryption(
                    self._db, backend, phrase, created=created, annotation_write=capture_signature is not None,
                )
            self._db.row_factory = backend.Row
            self._db.execute("PRAGMA trusted_schema = OFF")
            self._db.execute("PRAGMA foreign_keys = ON")
            if read_only:
                if not self._bounded_cipher:
                    self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _PREVIEW_LENGTH_LIMIT)
                self._db.execute("PRAGMA query_only = ON")
                if _project_version(self._db) != SCHEMA_VERSION:
                    raise ProjectFormatError("Open this project in the desktop workspace to update it")
                self._open_existing()
                _validate_stored_table(self._db, "exchanges", "id", _EXCHANGE_COLUMN_NAMES)
                _validate_stored_table(self._db, "exchange_annotations", "exchange_id", ("note", "bookmarked"))
            else:
                self._db.execute("PRAGMA synchronous = FULL")
                if capture_signature is not None:
                    self._db.execute("BEGIN EXCLUSIVE")
                    _assert_project_signature(path, capture_signature)
                    if _project_version(self._db) != SCHEMA_VERSION:
                        raise ProjectFormatError("Open this project in the desktop workspace to update it")
                    self._open_existing()
                    _validate_stored_table(self._db, "exchanges", "id", _EXCHANGE_COLUMN_NAMES)
                    _validate_stored_table(self._db, "exchange_annotations", "exchange_id", ("note", "bookmarked"))
                    if self._db.execute(
                        """SELECT 1 FROM main.sqlite_schema WHERE type = 'trigger'
                           AND lower(tbl_name) IN ('exchanges', 'diagnostic_events') LIMIT 1"""
                    ).fetchone() is not None:
                        raise ProjectFormatError("Capture tables must not contain triggers")
                    self._db.rollback()
                elif created:
                    self._initialize()
                else:
                    self._open_existing()
                journal_mode = self._db.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                if journal_mode != "wal":
                    raise sqlite3.OperationalError("Could not enable the project write-ahead log")
            self._text_encoding = self._db.execute("PRAGMA encoding").fetchone()[0]
            self._db.create_function("casefold", 1, str.casefold, deterministic=True)
        except BaseException as error:
            self._db.close()
            if capture_signature is not None:
                _check_annotation_lock_error(error)
            raise

    def _initialize(self) -> None:
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("""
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
                    response_bytes INTEGER NOT NULL CHECK(response_bytes >= length(response_preview)),
                    request_available_bytes INTEGER,
                    response_available_bytes INTEGER,
                    request_first_line TEXT,
                    response_first_line TEXT
                )
            """)
            self._create_body_chunk_table()
            self._create_relay_table()
            self._create_annotation_table()
            self._create_history_filter_table()
            self._create_diagnostic_table()
            self._add_exchange_columns(_TLS_EXCHANGE_COLUMNS)
            self._add_exchange_columns(_HTTP_CLIENT_SOCKET_COLUMNS)
            self.packet_archive.initialize()
            self._add_http_opening_candidates_index()
            self._db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _create_body_chunk_table(self) -> None:
        # In-flight rows stay in this encrypted database. No plaintext spool is written beside a project.
        self._db.execute("""
            CREATE TABLE exchange_body_chunks (
                id INTEGER PRIMARY KEY,
                exchange_id INTEGER REFERENCES exchanges(id) ON DELETE CASCADE,
                capture_token TEXT,
                direction INTEGER NOT NULL CHECK(direction IN (0, 1)),
                offset INTEGER NOT NULL CHECK(offset >= 0),
                data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 65536),
                CHECK((exchange_id IS NULL) <> (capture_token IS NULL))
            )
        """)
        self._db.execute("""
            CREATE UNIQUE INDEX exchange_body_chunks_staging
            ON exchange_body_chunks(capture_token, direction, offset) WHERE capture_token IS NOT NULL
        """)
        self._db.execute("""
            CREATE UNIQUE INDEX exchange_body_chunks_recorded
            ON exchange_body_chunks(exchange_id, direction, offset) WHERE exchange_id IS NOT NULL
        """)

    def _create_relay_table(self) -> None:
        self._db.execute("""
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
            )
        """)

    def _create_annotation_table(self) -> None:
        self._db.execute(f"""
            CREATE TABLE exchange_annotations (
                exchange_id INTEGER PRIMARY KEY REFERENCES exchanges(id) ON DELETE CASCADE,
                note TEXT NOT NULL,
                bookmarked INTEGER NOT NULL CHECK({_ANNOTATION_BOOKMARK_CHECK})
            )
        """)
        self._db.execute(f"""
            CREATE INDEX bookmarked_exchanges ON exchange_annotations(exchange_id) WHERE {_ANNOTATION_INDEX_WHERE}
        """)

    def _create_history_filter_table(self) -> None:
        self._db.execute(_HISTORY_FILTER_DEFINITION)

    def _create_diagnostic_table(self) -> None:
        # Diagnostics live in the approved project, including inside SQLCipher projects.
        self._db.execute("""
            CREATE TABLE diagnostic_events (
                id INTEGER PRIMARY KEY,
                time_utc TEXT NOT NULL CHECK(length(time_utc) = 24),
                event TEXT NOT NULL CHECK(length(event) BETWEEN 1 AND 64),
                session TEXT CHECK(session IS NULL OR length(session) = 36),
                count INTEGER NOT NULL CHECK(count BETWEEN 1 AND 9223372036854775807),
                code TEXT CHECK(code IS NULL OR length(code) BETWEEN 1 AND 64),
                stage TEXT CHECK(stage IS NULL OR length(stage) BETWEEN 1 AND 64),
                host TEXT CHECK(host IS NULL OR length(host) BETWEEN 1 AND 255),
                reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 256)
            )
        """)

    def _add_exchange_columns(self, columns: dict[str, str]) -> None:
        for column, declared_type in columns.items():
            self._db.execute(f"ALTER TABLE exchanges ADD COLUMN {column} {declared_type}")

    def _add_http_opening_candidates_index(self) -> None:
        self._db.execute(f"""
            CREATE INDEX exchanges_http_opening ON exchanges (
                client_endpoint COLLATE BINARY, listener_endpoint COLLATE BINARY, accepted_ns
            ) WHERE {_HTTP_OPENING_CANDIDATE_ROWS}
        """)

    def _validate_history_filter_table(self) -> None:
        invalid = "The project does not have a supported saved history filter table"
        table = self._db.execute("PRAGMA main.table_list('history_filters')").fetchone()
        if table is None or table["schema"] != "main" or table["type"] != "table" or table["wr"] != 0:
            raise ProjectFormatError(invalid)
        columns = self._db.execute("PRAGMA main.table_xinfo('history_filters')").fetchall()
        stored = {column["name"]: column["type"] for column in columns if column["hidden"] == 0}
        primary_key = {column["name"]: column["pk"] for column in columns if column["pk"]}
        required = {
            "id": "INTEGER", "name": "TEXT", "name_key": "TEXT", "query": "TEXT",
            "status_class": "INTEGER", "bookmarked_only": "INTEGER",
        }
        # A separate PK index means id does not alias rowid, including the INTEGER PRIMARY KEY DESC case.
        indexes = self._db.execute("PRAGMA main.index_list('history_filters')")
        separate_key = any(index["origin"] == "pk" for index in indexes)
        if primary_key != {"id": 1} or separate_key or any(stored.get(name) != kind for name, kind in required.items()):
            raise ProjectFormatError(invalid)

    def _open_existing(self) -> None:
        if _project_version(self._db) < SCHEMA_VERSION:
            self._migrate()
        self._db.execute(f"SELECT id, {_EXCHANGE_COLUMNS} FROM exchanges LIMIT 0")
        self._db.execute(f"SELECT id, {_RELAY_COLUMNS} FROM relay_connections LIMIT 0")
        self._db.execute("SELECT exchange_id, note, bookmarked FROM exchange_annotations LIMIT 0")
        _validate_stored_table(
            self._db, "exchange_body_chunks", "id",
            ("exchange_id", "capture_token", "direction", "offset", "data"),
        )
        self._validate_history_filter_table()
        _validate_stored_table(
            self._db, "diagnostic_events", "id",
            ("time_utc", "event", "session", "count", "code", "stage", "host", "reason"),
        )
        self.packet_archive.validate()

    def _migrate(self) -> None:
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            version = _project_version(self._db)
            if version == SCHEMA_VERSION:
                return
            base_columns = ", ".join(_BASE_EXCHANGE_COLUMNS)
            self._db.execute(f"SELECT id, {base_columns} FROM exchanges LIMIT 0")
            if version < 2:
                self._create_relay_table()
            else:
                self._db.execute(f"SELECT id, {_RELAY_COLUMNS} FROM relay_connections LIMIT 0")
            if version < 3:
                self._create_annotation_table()
            else:
                self._db.execute("SELECT exchange_id, note, bookmarked FROM exchange_annotations LIMIT 0")
            if version < 4:
                self._add_exchange_columns(_TLS_EXCHANGE_COLUMNS)
            else:
                self._db.execute(f"SELECT id, {_EXCHANGE_CONTENT_COLUMNS} FROM exchanges LIMIT 0")
            if version < 7:
                self._add_exchange_columns(_HTTP_CLIENT_SOCKET_COLUMNS)
            else:
                self._db.execute(f"SELECT id, {', '.join(_PRE_V10_EXCHANGE_COLUMNS)} FROM exchanges LIMIT 0")
            if version < 5:
                self.packet_archive.initialize()
            else:
                self.packet_archive.validate()
                if version < 6:
                    self.packet_archive.add_tcp_pair_index()
                if version < 7:
                    self.packet_archive.add_http_opening_index()
            if version < 8:
                self._add_http_opening_candidates_index()
            if version < 10:
                existing = {row[1] for row in self._db.execute("PRAGMA table_info(exchanges)")}
                for column in _BODY_STATE_COLUMNS:
                    if column not in existing:
                        self._db.execute(f"ALTER TABLE exchanges ADD COLUMN {column} INTEGER")
                for column in _FIRST_LINE_COLUMNS:
                    if column not in existing:
                        self._db.execute(f"ALTER TABLE exchanges ADD COLUMN {column} TEXT")
                if self._db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'exchange_body_chunks'"
                ).fetchone() is None:
                    self._create_body_chunk_table()
            if version < 9:
                self._create_history_filter_table()
            if version < 11:
                if self._db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'diagnostic_events'"
                ).fetchone() is None:
                    self._create_diagnostic_table()
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def append_diagnostic(self, record: DiagnosticRecord) -> None:
        """Append one bounded event to this project's own rolling diagnostics."""
        if type(record) is not DiagnosticRecord:
            raise ValueError("Invalid diagnostics record")
        with self._db:
            if self._capture_target is not None:
                self._capture_identity()
            _insert_diagnostic(self._db, record)
            if self._capture_target is not None:
                self._capture_identity()

    def recent_diagnostics(self, *, limit: int = MAX_EVENTS) -> list[DiagnosticRecord]:
        if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
            raise ValueError("Invalid diagnostics limit")
        rows = self._db.execute(
            """SELECT time_utc, event, session, count, code, stage, host, reason
               FROM diagnostic_events ORDER BY id DESC LIMIT ?""", (limit,),
        ).fetchall()
        return [DiagnosticRecord(row[0], Event(row[1]), row[2], row[3],
                                 DiagnosticDetail(*row[4:8]) if any(value is not None for value in row[4:8]) else None)
                for row in rows]

    def append(self, exchange: Exchange) -> int:
        with self._db:
            return self._insert_exchange(exchange)

    def _insert_exchange(self, exchange: Exchange) -> int:
        cursor = self._db.execute(_INSERT_EXCHANGE, _exchange_values(exchange))
        if exchange.capture_token is not None:
            self._finalize_body_chunks(cursor.lastrowid, exchange)
        return cursor.lastrowid

    def append_body_chunk(self, chunk: BodyChunk) -> None:
        """Stage one bounded body fragment in the project database before the exchange completes."""
        self.append_recorded_http_batch((chunk,))

    def _insert_body_chunk(self, chunk: BodyChunk) -> None:
        if (not isinstance(chunk.capture_token, str) or not 1 <= len(chunk.capture_token) <= 80
                or not chunk.capture_token.isascii() or not all(char.isalnum() or char == ':'
                                                                for char in chunk.capture_token)
                or chunk.direction not in ("request", "response") or type(chunk.offset) is not int
                or chunk.offset < 0 or type(chunk.data) is not bytes
                or not 1 <= len(chunk.data) <= BODY_CHUNK_BYTES):
            raise ValueError("Invalid captured body chunk")
        direction = 0 if chunk.direction == "request" else 1
        self._db.execute(
            "INSERT INTO exchange_body_chunks(capture_token, direction, offset, data) VALUES (?, ?, ?, ?)",
            (chunk.capture_token, direction, chunk.offset, chunk.data),
        )

    def append_recorded_http_batch(self, events: Sequence[BodyChunk | Exchange]) -> None:
        """Commit bounded body fragments and their completed exchanges in arrival order."""
        if not events:
            return
        clean_staging = not getattr(self, "_staging_cleaned", False) and any(
            isinstance(event, BodyChunk) for event in events
        )
        with self._db:
            if self._capture_target is not None:
                self._capture_identity()
            if clean_staging:
                self._db.execute("DELETE FROM exchange_body_chunks WHERE exchange_id IS NULL")
            for event in events:
                if isinstance(event, BodyChunk):
                    self._insert_body_chunk(event)
                else:
                    self._insert_exchange(event)
            if self._capture_target is not None:
                self._capture_identity()
        if clean_staging:
            self._staging_cleaned = True

    def discard_staged_body_chunks(self) -> None:
        """Remove fragments of exchanges that never completed before settling a capture."""
        with self._db:
            if self._capture_target is not None:
                self._capture_identity()
            self._db.execute("DELETE FROM exchange_body_chunks WHERE exchange_id IS NULL")
            if self._capture_target is not None:
                self._capture_identity()

    def _finalize_body_chunks(self, exchange_id: int, exchange: Exchange) -> None:
        token = exchange.capture_token
        if not isinstance(token, str) or not 1 <= len(token) <= 80:
            raise ValueError("Invalid captured body token")
        available = []
        for direction, preview, total in ((0, exchange.request_preview, exchange.request_bytes),
                                          (1, exchange.response_preview, exchange.response_bytes)):
            contiguous = 0
            for offset, length in self._db.execute(
                "SELECT offset, length(data) FROM exchange_body_chunks "
                "WHERE capture_token = ? AND direction = ? ORDER BY offset", (token, direction),
            ):
                if offset != contiguous:
                    break
                contiguous += length
            available.append(min(total, max(contiguous, len(preview))))
        self._db.execute(
            "UPDATE exchange_body_chunks SET exchange_id = ?, capture_token = NULL WHERE capture_token = ?",
            (exchange_id, token),
        )
        self._db.execute(
            "UPDATE exchanges SET request_available_bytes = ?, response_available_bytes = ? WHERE id = ?",
            (*available, exchange_id),
        )

    def append_http_batch(self, exchanges: Sequence[Exchange]) -> None:
        """Append a sequence of HTTP exchanges as one transaction."""
        if exchanges:
            with self._db:
                if self._capture_target is not None:
                    self._capture_identity()
                if any(exchange.capture_token is not None for exchange in exchanges):
                    for exchange in exchanges:
                        self._insert_exchange(exchange)
                else:
                    # Preserve the fast bounded batch path for imports and older producers.
                    for start in range(0, len(exchanges), _SQL_BATCH_LIMIT):
                        group = exchanges[start:start + _SQL_BATCH_LIMIT]
                        bindings = tuple(chain.from_iterable(map(_exchange_values, group)))
                        statement = _INSERT_EXCHANGE_GROUPS[len(group) - 1]
                        if self._capture_target is not None:
                            statement = statement.replace("INSERT INTO", "INSERT OR ABORT INTO", 1)
                        self._db.execute(statement, bindings)
                if self._capture_target is not None:
                    self._capture_identity()

    def _capture_identity(self) -> tuple[int, int, int, int, int]:
        if self._capture_target is None:
            raise ProjectFormatError("An approved capture writer is required")
        path, identity = self._capture_target
        try:
            current = _project_signature(path, follow_symlinks=False)
        except (FileNotFoundError, ProjectFormatError):
            raise ProjectChangedError("The selected project moved during capture") from None
        if current[:2] != identity:
            raise ProjectChangedError("The selected project changed during capture")
        return current

    @contextmanager
    def capture_snapshot(self, interrupted: Callable[[], bool]) -> Iterator[None]:
        """Read committed rows on the verified writer without releasing its lock."""
        self._capture_identity()
        if interrupted():
            raise ProjectBusyError("Capture history read did not start")

        previous_limit = None
        self._db.execute("PRAGMA query_only = ON")
        try:
            if not self.encrypted:
                previous_limit = self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _PREVIEW_LENGTH_LIMIT)
            self._db.set_progress_handler(interrupted, 1000)
            yield
            if interrupted():
                raise ProjectBusyError("Capture history read was interrupted")
        except PROJECT_ERRORS as error:
            if _sqlite_primary_error(error) == sqlite3.SQLITE_INTERRUPT:
                raise ProjectBusyError("Capture history read was interrupted") from None
            raise
        finally:
            self._db.set_progress_handler(None, 0)
            if previous_limit is not None:
                self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, previous_limit)
            self._db.execute("PRAGMA query_only = OFF")
            self._capture_identity()

    def settle_capture(self) -> tuple[int, int, int, int, int]:
        """Checkpoint the accepted exchanges while the capture writer still holds its lock."""
        self._capture_identity()
        if self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
            raise ProjectBusyError("The capture checkpoint did not settle")
        return self._capture_identity()

    def history_filters(self) -> list[SavedHistoryFilter]:
        """List this project's saved HTTP filters in creation order."""
        # Bound each value before SQLite converts it to a Python object, including malformed text.
        rows = self._db.execute(
            f"""
            SELECT CASE WHEN typeof(id) = 'integer' AND id > 0 THEN id END,
                   CASE WHEN typeof(name) = 'text' AND {self._byte_length('name')} <= ?
                        THEN CAST(name AS BLOB) END,
                   CASE WHEN typeof(query) = 'text' AND {self._byte_length('query')} <= ?
                        THEN CAST(query AS BLOB) END,
                   CASE WHEN status_class IS NULL THEN 0
                        WHEN typeof(status_class) = 'integer' AND status_class BETWEEN 1 AND 5 THEN status_class END,
                   CASE WHEN typeof(bookmarked_only) = 'integer' AND bookmarked_only IN (0, 1) THEN bookmarked_only END
            FROM history_filters ORDER BY id LIMIT ?
            """,
            (4 * HISTORY_FILTER_NAME_LIMIT, 4 * HISTORY_FILTER_QUERY_LIMIT, HISTORY_FILTER_LIMIT + 1),
        )
        filters = []
        for filter_id, raw_name, raw_query, status, bookmarked in rows:
            if len(filters) == HISTORY_FILTER_LIMIT:
                raise ProjectFormatError("The project contains too many saved history filters")
            if None in (filter_id, raw_name, raw_query, status, bookmarked):
                raise ProjectFormatError("A saved history filter has invalid fields")
            try:
                name, query = raw_name.decode(self._text_encoding), raw_query.decode(self._text_encoding)
                if (not name or _history_filter_text(name, HISTORY_FILTER_NAME_LIMIT) != name
                        or _history_filter_text(query, HISTORY_FILTER_QUERY_LIMIT) != query):
                    raise ValueError
            except ValueError:
                raise ProjectFormatError("A saved history filter has invalid text") from None
            filters.append(SavedHistoryFilter(filter_id, name, query, status or None, bool(bookmarked)))
        return filters

    def save_history_filter(
        self, name: str, query: str, *, status_class: int | None = None, bookmarked_only: bool = False,
    ) -> SavedHistoryFilter:
        """Save a new HTTP filter without replacing a conflicting name."""
        name, query = _validated_history_filter(name, query, status_class, bookmarked_only)
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            return _insert_history_filter(self._db, name, query, status_class, bookmarked_only)

    def delete_history_filter(self, preset: SavedHistoryFilter) -> bool:
        """Delete the filter only if it still matches the specified saved snapshot."""
        if (not isinstance(preset, SavedHistoryFilter) or type(preset.id) is not int
                or not 1 <= preset.id <= SQLITE_INT_MAX):
            raise ValueError("A saved filter requires a valid positive identifier")
        with self._db:
            cursor = self._db.execute(
                """
                DELETE FROM history_filters WHERE id = ?
                    AND name COLLATE BINARY = ? AND query COLLATE BINARY = ?
                    AND status_class IS ? AND bookmarked_only = ?
                """,
                (preset.id, preset.name, preset.query, preset.status_class, preset.bookmarked_only),
            )
            return cursor.rowcount == 1

    def history_revision(self) -> tuple[int, int] | None:
        """Return a revision for comparing history reads on this connection."""
        try:
            if not self._db.in_transaction:
                # data_version tracks other connections. total_changes tracks this one.
                version = self._db.execute("PRAGMA main.data_version").fetchone()[0]
                return version, self._db.total_changes
        except PROJECT_ERRORS:
            # A revision failure should only disable reuse of a previous read.
            pass
        return None

    def history(
        self,
        query: str = "",
        *,
        limit: int = HISTORY_PAGE_SIZE,
        before_id: int | None = None,
        after_id: int | None = None,
        through_id: int | None = None,
        bookmarked_only: bool = False,
        status_class: int | None = None,
        scope_only: bool = False,
        source: str | None = None,
    ) -> list[HistoryRow]:
        _validate_status_class(status_class)
        if before_id is not None and after_id is not None:
            raise ValueError("History cursors cannot be combined")
        for cursor in (before_id, after_id, through_id):
            if cursor is not None and (type(cursor) is not int or not 1 <= cursor <= SQLITE_INT_MAX):
                raise ValueError("Invalid history cursor")
        if type(scope_only) is not bool:
            raise ValueError("The project scope filter must be a boolean")
        if source is not None and source not in HISTORY_SOURCES:
            raise ValueError("Invalid HTTP history source")
        required = ["a.bookmarked = 1"] if bookmarked_only else []
        started, method, url = "e.started_ns", "e.method", "e.url"
        status, duration, bookmarked = "e.status", "e.duration_ns", "COALESCE(a.bookmarked, 0)"
        if self._bounded_cipher:
            method = f"COALESCE({self._cipher_value(method, 'text', 4 * _PREVIEW_METHOD_CHARS)}, '')"
            url = f"COALESCE({self._cipher_value(url, 'text', 4 * _PREVIEW_URL_CHARS)}, '')"
            started, status, duration = (self._cipher_value(column, "integer") for column in (started, status, duration))
            bookmarked = f"COALESCE({self._cipher_value('a.bookmarked', 'integer')}, 0)"
            if bookmarked_only:
                required = [f"{bookmarked} = 1"]
        bounds: tuple[int, ...] = ()
        if status_class is not None:
            required.append(f"{status} BETWEEN ? AND ?")
            minimum = status_class * 100
            bounds = (minimum, minimum + 99)
        if scope_only:
            required.append(self._scope_predicate("e.url"))
        if source is not None:
            if _has_har_import_table(self._db):
                # Drive sparse imports from their primary keys without traversing unrelated exchanges.
                required.append(
                    f"e.id IN (SELECT exchange_id FROM main.{_HAR_IMPORT_TABLE})" if source == "har" else
                    f"NOT EXISTS (SELECT 1 FROM main.{_HAR_IMPORT_TABLE} WHERE exchange_id = e.id)"
                )
            elif source == "har":
                required.append("0")
        where, parameters = _history_filter(
            query,
            (f"casefold({method})", f"casefold({url})", f"CAST({status} AS TEXT)"),
            limit,
            before_id,
            required=required,
            required_parameters=bounds,
            after_id=after_id,
            through_id=through_id,
        )
        rows = self._db.execute(
            f"""
            SELECT e.id, {started} AS started_ns, {method} AS method, {url} AS url,
                   {status} AS status, {duration} AS duration_ns,
                   CASE WHEN typeof(e.response_bytes) = 'integer' AND e.response_bytes >= 0
                        THEN e.response_bytes END AS response_bytes,
                   {bookmarked} AS bookmarked
            FROM exchanges e LEFT JOIN exchange_annotations a ON a.exchange_id = e.id
            {where} ORDER BY e.id {'ASC' if after_id is not None else 'DESC'} LIMIT ?
            """,
            parameters,
        )
        return [
            HistoryRow(
                id=row["id"],
                started_ns=row["started_ns"],
                method=row["method"],
                url=row["url"],
                status=row["status"],
                duration_ns=row["duration_ns"],
                bookmarked=bool(row["bookmarked"]),
                response_bytes=row["response_bytes"],
            )
            for row in rows
        ]

    def _byte_length(self, column: str) -> str:
        # SQLite 3.43+ can measure a column without loading overflow text/blob pages.
        has_octet_length = self._bounded_cipher or (not self.encrypted and sqlite3.sqlite_version_info >= (3, 43))
        return f"octet_length({column})" if has_octet_length else f"length(CAST({column} AS BLOB))"

    def _cipher_value(self, column: str, kind: str, limit: int | None = None) -> str:
        size = f" AND {self._byte_length(column)} <= {limit}" if limit is not None else ""
        return f"CASE WHEN typeof({column}) = '{kind}'{size} THEN {column} END"

    def http_resource_page(self, *, before_id: int | None = None, scope_only: bool = False) -> HttpResourcePage:
        """Read one page of recorded HTTP URLs without loading message content."""
        if before_id is not None and (type(before_id) is not int or not 1 <= before_id <= SQLITE_INT_MAX):
            raise ValueError("Invalid HTTP resource cursor")
        if type(scope_only) is not bool:
            raise ValueError("The project scope filter must be a boolean")
        last_id = SQLITE_INT_MAX if before_id is None else before_id - 1
        # Validate the rowid alias and read its bounded range in the same schema snapshot.
        self._db.execute("SAVEPOINT http_resource_page")
        try:
            self._validate_resource_table()
            scope_predicate = f" AND {self._scope_predicate('url')}" if scope_only else ""
            rows = self._db.execute(
                f"""
                SELECT id,
                       CASE WHEN typeof(url) = 'text' AND {self._byte_length('url')} <= :url_bytes
                            THEN CAST(url AS BLOB) END,
                       CASE WHEN typeof(method) = 'text' AND {self._byte_length('method')} <= :method_bytes
                            THEN CAST(method AS BLOB) END,
                       CASE WHEN typeof(status) = 'integer' AND status BETWEEN 100 AND 599 THEN status END
                FROM main.exchanges WHERE id BETWEEN 1 AND :last_id{scope_predicate}
                ORDER BY id DESC LIMIT :limit
                """,
                {
                    "url_bytes": 4 * _PREVIEW_URL_CHARS,
                    "method_bytes": 4 * _PREVIEW_METHOD_CHARS,
                    "last_id": last_id,
                    "limit": HTTP_RESOURCE_PAGE_SIZE + 1,
                },
            ).fetchall()
        finally:
            self._db.execute("RELEASE http_resource_page")
        observations = []
        omitted = 0
        for exchange_id, raw_url, raw_method, status in rows[:HTTP_RESOURCE_PAGE_SIZE]:
            observation = None
            if raw_url is not None and raw_method is not None and status is not None:
                try:
                    url, method = raw_url.decode(self._text_encoding), raw_method.decode(self._text_encoding)
                except UnicodeDecodeError:
                    pass
                else:
                    if len(url) <= _PREVIEW_URL_CHARS and len(method) <= _PREVIEW_METHOD_CHARS:
                        observation = resource_observation(exchange_id, url, method, status)
            if observation is None:
                omitted += 1
            else:
                observations.append(observation)
        next_before_id = rows[HTTP_RESOURCE_PAGE_SIZE - 1][0] if len(rows) > HTTP_RESOURCE_PAGE_SIZE else None
        return HttpResourcePage(tuple(observations), omitted, next_before_id)

    def _validate_resource_table(self) -> None:
        _validate_stored_table(self._db, "exchanges", "id", ("url", "method", "status"))

    def recorded_response_heads(self, *, limit: int, scope_only: bool) -> Iterator[RecordedResponseHead | None]:
        """Stream newest bounded response headers, including placeholders for unavailable records."""
        if type(limit) is not int or not 1 <= limit <= HISTORY_PAGE_SIZE or type(scope_only) is not bool:
            raise ValueError("Invalid response header sample")
        scope_predicate = f" AND {self._scope_predicate('e.url')}" if scope_only else ""
        source_join, source_fields = "", "0, 0"
        if _has_har_import_table(self._db):
            source_join = f"LEFT JOIN main.{_HAR_IMPORT_TABLE} AS archive ON archive.exchange_id = e.id"
            source_fields = "archive.exchange_id IS NOT NULL, archive.exchange_id IS NOT NULL AND archive.response_incomplete IS NOT 0"
        with closing(self._db.execute(
            f"""
            SELECT e.id,
                   CASE WHEN typeof(e.url) = 'text' AND {self._byte_length('e.url')} <= :url_bytes
                        THEN CAST(e.url AS BLOB) END,
                   CASE WHEN typeof(e.method) = 'text' AND {self._byte_length('e.method')} <= :method_bytes
                        THEN CAST(e.method AS BLOB) END,
                   CASE WHEN typeof(e.status) = 'integer' AND e.status BETWEEN 100 AND 599 THEN e.status END,
                   CASE WHEN typeof(e.response_headers) = 'text'
                            AND {self._byte_length('e.response_headers')} <= :header_bytes
                        THEN CAST(e.response_headers AS BLOB) END,
                   {source_fields}
            FROM main.exchanges AS e {source_join} WHERE e.id > 0{scope_predicate}
            ORDER BY e.id DESC LIMIT :limit
            """,
            {
                "url_bytes": 4 * _PREVIEW_URL_CHARS,
                "method_bytes": 4 * _PREVIEW_METHOD_CHARS,
                "header_bytes": _PREVIEW_HEADER_BYTES,
                "limit": limit,
            },
        )) as rows:
            for exchange_id, raw_url, raw_method, status, raw_headers, imported, incomplete in rows:
                if incomplete or None in (raw_url, raw_method, status, raw_headers):
                    yield None
                    continue
                try:
                    url, method = raw_url.decode(self._text_encoding), raw_method.decode(self._text_encoding)
                    headers = json.loads(raw_headers.decode(self._text_encoding))
                except (ValueError, RecursionError):
                    yield None
                    continue
                if (len(url) > _PREVIEW_URL_CHARS or len(method) > _PREVIEW_METHOD_CHARS
                        or not isinstance(headers, list) or len(headers) > _REVIEW_HEADER_COUNT
                        or any(not isinstance(field, list) or len(field) != 2
                               or any(not isinstance(value, str) for value in field) for field in headers)):
                    yield None
                    continue
                yield RecordedResponseHead(exchange_id, url, method, status,
                                           tuple((name, value) for name, value in headers), bool(imported))

    def _scope_predicate(self, column: str) -> str:
        _, scope = self._read_project_scope()
        if not scope.includes:
            return "0"

        def contains(raw_url: bytes | None) -> int:
            if raw_url is None:
                return 0
            try:
                url = raw_url.decode(self._text_encoding)
            except UnicodeDecodeError:
                return 0
            return int(len(url) <= _PREVIEW_URL_CHARS and scope.contains(url))

        self._db.create_function("wiresift_url_in_scope", 1, contains, deterministic=True)
        return (f"wiresift_url_in_scope(CASE WHEN typeof({column}) = 'text' AND "
                f"{self._byte_length(column)} <= {4 * _PREVIEW_URL_CHARS} THEN CAST({column} AS BLOB) END)")

    def message_search_candidates(self, before_id: int | None, limit: int, *, scope_only: bool) -> list[tuple[int, bool]]:
        """Step a bounded ID range, including IDs outside scope so the cursor can advance."""
        last_id = SQLITE_INT_MAX if before_id is None else before_id - 1
        in_scope = self._scope_predicate("url") if scope_only else "1"
        with closing(self._db.execute(
            f"SELECT id, {in_scope} FROM main.exchanges WHERE id BETWEEN 1 AND ? ORDER BY id DESC LIMIT ?",
            (last_id, limit),
        )) as rows:
            return [(exchange_id, bool(included)) for exchange_id, included in rows]

    def get(self, exchange_id: int) -> Exchange | None:
        row = self._db.execute(
            f"SELECT {_EXCHANGE_CONTENT_COLUMNS}, request_first_line, response_first_line, "
            f"{_HTTP_CLIENT_SOCKET_PROJECTION} FROM exchanges WHERE id = ?",
            (exchange_id,),
        ).fetchone()
        if row is None:
            return None
        tls = None
        if row["tls_protocol"] and row["tls_cipher"] and row["tls_peer_sha256"]:
            tls = TlsMetadata(
                protocol=row["tls_protocol"],
                cipher=row["tls_cipher"],
                peer_sha256=row["tls_peer_sha256"],
                not_after_ns=row["tls_not_after_ns"],
            )
        return Exchange(
            started_ns=row["started_ns"],
            duration_ns=row["duration_ns"],
            method=row["method"],
            url=row["url"],
            status=row["status"],
            request_headers=tuple((name, value) for name, value in json.loads(row["request_headers"])),
            response_headers=tuple((name, value) for name, value in json.loads(row["response_headers"])),
            request_preview=row["request_preview"],
            response_preview=row["response_preview"],
            request_bytes=row["request_bytes"],
            response_bytes=row["response_bytes"],
            tls=tls,
            client_socket=_http_client_socket(row, self._text_encoding),
            request_first_line=row["request_first_line"],
            response_first_line=row["response_first_line"],
        )

    def get_http_client_socket(self, exchange_id: int) -> HttpClientSocket | None:
        """Find recorded client socket metadata without loading the HTTP messages."""
        row = self._db.execute(
            f"SELECT {_HTTP_CLIENT_SOCKET_PROJECTION} FROM exchanges WHERE id = ?", (exchange_id,),
        ).fetchone()
        return _http_client_socket(row, self._text_encoding) if row is not None else None

    def get_http_timeline_timing(self, exchange_id: int, expected_socket: HttpClientSocket) -> HttpTimelineTiming | None:
        """Read timing only while the recorded socket still matches the expected opening."""
        client, listener, accepted = (
            expected_socket.client_endpoint, expected_socket.listener_endpoint, expected_socket.accepted_ns,
        )
        if not is_http_opening_timestamp(accepted) or accepted < 0:
            return None
        if not (_is_canonical_endpoint(client) and _is_canonical_endpoint(listener)):
            return None
        row = self._db.execute(
            f"""
            SELECT accepted_ns,
                   CASE WHEN typeof(started_ns) = 'integer' AND started_ns > 0 THEN started_ns END,
                   CASE WHEN typeof(duration_ns) = 'integer' AND duration_ns >= 0 THEN duration_ns END
            FROM exchanges WHERE id = ? AND {_HTTP_OPENING_ENDPOINT_MATCH}
                AND {_HTTP_OPENING_CANDIDATE_ROWS} AND accepted_ns = ?
            """,
            (exchange_id, client, listener, accepted),
        ).fetchone()
        return HttpTimelineTiming(*row) if row is not None else None

    def http_opening_candidates(
        self, client_endpoint: str, listener_endpoint: str, syn_ns: int,
    ) -> list[HttpOpeningCandidate]:
        """List HTTP accepts on the same host clock, from 100 ms before to 2 s after the SYN."""
        if not is_http_opening_timestamp(syn_ns):
            return []
        first = max(syn_ns - HTTP_SYN_AFTER_ACCEPT_NS, 1)
        last = min(syn_ns + HTTP_SYN_BEFORE_ACCEPT_NS, SQLITE_INT_MAX)
        if first > last or not (_is_canonical_endpoint(client_endpoint) and _is_canonical_endpoint(listener_endpoint)):
            return []
        rows = self._db.execute(
            f"""
            SELECT id, accepted_ns FROM exchanges INDEXED BY exchanges_http_opening
            WHERE {_HTTP_OPENING_ENDPOINT_MATCH} AND {_HTTP_OPENING_CANDIDATE_ROWS} AND accepted_ns BETWEEN ? AND ?
            ORDER BY accepted_ns, id LIMIT ?
            """,
            (client_endpoint, listener_endpoint, first, last, HTTP_OPENING_CANDIDATE_LIMIT),
        )
        return [HttpOpeningCandidate(row["id"], row["accepted_ns"]) for row in rows]

    def get_exchange_preview(
        self, exchange_id: int, *, include_headers: bool = True, include_bodies: bool = True, include_response: bool = True,
    ) -> HttpExchangePreview | None:
        """Fetch bounded inspector fields without loading the complete stored messages."""
        method, url, status = "method", "url", "status"
        request, response = "request_preview", "response_preview"
        request_bytes, response_bytes = "request_bytes", "response_bytes"
        summary_omitted = ""
        has_tls = "tls_protocol <> '' AND tls_cipher <> '' AND tls_peer_sha256 <> ''"
        if self._bounded_cipher:
            method = self._cipher_value(method, "text", 4 * _PREVIEW_METHOD_CHARS)
            url = self._cipher_value(url, "text", 4 * _PREVIEW_URL_CHARS)
            summary_omitted = f"{method} IS NULL OR {url} IS NULL OR "
            status = self._cipher_value(status, "integer")
            request, response = (self._cipher_value(column, "blob", _PREVIEW_LENGTH_LIMIT)
                                 for column in (request, response))
            request_bytes, response_bytes = (f"COALESCE({self._cipher_value(column, 'integer')}, 0)"
                                             for column in (request_bytes, response_bytes))
            has_tls = "octet_length(tls_protocol) > 0 AND octet_length(tls_cipher) > 0 AND octet_length(tls_peer_sha256) > 0"
        url_shortened = f"{url} COLLATE BINARY <> substr({url}, 1, :url_chars)"
        row = self._db.execute(
            f"""
            SELECT COALESCE(substr({method}, 1, :method_chars), '') AS method,
                   COALESCE(substr({url}, 1, :url_chars), '') AS url,
                   ({summary_omitted}{method} COLLATE BINARY <> substr({method}, 1, :method_chars)
                        OR {url_shortened}) AS summary_truncated,
                   ({url} IS NULL OR {url_shortened}) AS url_truncated,
                   {status} AS status,
                   CASE WHEN :include_headers AND {self._byte_length('request_headers')} <= :header_bytes
                        THEN request_headers END AS request_headers,
                   CASE WHEN :include_response AND :include_headers AND {self._byte_length('response_headers')} <= :header_bytes
                        THEN response_headers END AS response_headers,
                   CASE WHEN :include_bodies THEN COALESCE(substr(CAST({request} AS BLOB), 1, :body_bytes), x'')
                        ELSE x'' END AS request_preview,
                   CASE WHEN :include_response AND :include_bodies THEN COALESCE(substr(CAST({response} AS BLOB), 1, :body_bytes), x'')
                        ELSE x'' END AS response_preview,
                   {request_bytes} AS request_bytes, {response_bytes} AS response_bytes,
                   ({has_tls}) AS has_tls
            FROM exchanges WHERE id = :id
            """,
            {
                "method_chars": _PREVIEW_METHOD_CHARS,
                "url_chars": _PREVIEW_URL_CHARS,
                "header_bytes": _PREVIEW_HEADER_BYTES,
                "body_bytes": _PREVIEW_BODY_BYTES,
                "include_headers": include_headers,
                "include_bodies": include_bodies,
                "include_response": include_response,
                "id": exchange_id,
            },
        ).fetchone()
        if row is None:
            return None
        return HttpExchangePreview(
            method=row["method"], url=row["url"], summary_truncated=bool(row["summary_truncated"]),
            status=row["status"], request=_message_preview(row, "request"), response=_message_preview(row, "response"),
            has_tls=bool(row["has_tls"]), url_truncated=bool(row["url_truncated"]),
        )

    def get_exchange_body_chunk(
        self, exchange_id: int, direction: str, offset: int, limit: int = BODY_CHUNK_BYTES,
    ) -> HttpBodyChunk | None:
        """Return a bounded body slice and the exact durable prefix available in this project."""
        if (direction not in ("request", "response") or type(offset) is not int or offset < 0
                or type(limit) is not int or not 1 <= limit <= BODY_CHUNK_BYTES):
            raise ValueError("Invalid body chunk request")
        total_column = f"{direction}_bytes"
        preview_column = f"{direction}_preview"
        available_column = f"{direction}_available_bytes"
        row = self._db.execute(
            f"SELECT {total_column} AS total, length({preview_column}) AS preview_length, "
            f"COALESCE({available_column}, length({preview_column})) AS available "
            "FROM exchanges WHERE id = ?", (exchange_id,),
        ).fetchone()
        if row is None:
            return None
        total, preview_length, stored_available = row
        available = max(preview_length, stored_available) if (type(preview_length) is int
                                                              and type(stored_available) is int) else stored_available
        if (type(total) is not int or type(preview_length) is not int or type(available) is not int
                or not 0 <= preview_length <= available <= total <= SQLITE_INT_MAX):
            raise ProjectFormatError("Invalid recorded body length")
        if offset > available:
            raise ValueError("Body offset exceeds the available recorded bytes")
        provenance = self.har_provenance(exchange_id)
        incomplete = provenance is not None and (
            provenance.request_incomplete if direction == "request" else provenance.response_incomplete
        )
        end = min(offset + limit, available)
        data = bytearray()
        position = offset
        if position < end and position < preview_length:
            prefix = self._db.execute(
                f"SELECT substr({preview_column}, ?, ?) FROM exchanges WHERE id = ?",
                (position + 1, min(end, preview_length) - position, exchange_id),
            ).fetchone()[0]
            data.extend(prefix)
            position += len(prefix)
        if position < end:
            # Each stored fragment is at most 64 KiB; the cursor does not materialize the body.
            for start, fragment in self._db.execute(
                "SELECT offset, data FROM exchange_body_chunks WHERE exchange_id = ? AND direction = ? "
                "AND offset >= ? AND offset < ? ORDER BY offset LIMIT ?",
                (exchange_id, 0 if direction == "request" else 1,
                 max(0, position - BODY_CHUNK_BYTES + 1), end, BODY_CHUNK_BYTES),
            ):
                if start > position:
                    break
                begin = position - start
                if begin < len(fragment):
                    piece = fragment[begin:begin + end - position]
                    data.extend(piece)
                    position += len(piece)
                if position == end:
                    break
        if position != end:
            raise ProjectFormatError("Recorded body chunks are missing")
        return HttpBodyChunk(offset, bytes(data), available, total, available == total and not incomplete)

    def get_exchange_message_head(
        self, exchange_id: int, direction: str,
    ) -> tuple[str, tuple[tuple[str, str], ...] | None, bool] | None:
        """Return every recorded header, preserving order and duplicates, for the full viewer."""
        if direction not in ("request", "response"):
            raise ValueError("Invalid message direction")
        column = f"{direction}_headers"
        first_column = f"{direction}_first_line"
        method = f"CASE WHEN {self._byte_length('method')} <= {_RECORDED_HEAD_BYTES} THEN method END"
        url = f"CASE WHEN {self._byte_length('url')} <= {_RECORDED_HEAD_BYTES} THEN url END"
        row = self._db.execute(
            f"SELECT {method} AS method, {url} AS url, status, "
            f"CASE WHEN typeof({first_column}) = 'text' AND {self._byte_length(first_column)} <= ? "
            f"THEN {first_column} END AS first_line, "
            f"CASE WHEN {self._byte_length(column)} <= ? THEN {column} END AS headers "
            "FROM exchanges WHERE id = ?",
            (_RECORDED_HEAD_BYTES, _RECORDED_HEAD_BYTES, exchange_id),
        ).fetchone()
        if row is None:
            return None
        if not isinstance(row["method"], str) or not isinstance(row["url"], str) or type(row["status"]) is not int:
            return "", None, False
        if direction == "request":
            summary = f"{row['method']} {row['url']}"
        else:
            summary = f"HTTP {row['status']}"
        first_line = row["first_line"] if isinstance(row["first_line"], str) else summary
        if len(first_line.encode("utf-8")) > _RECORDED_HEAD_BYTES or row["headers"] is None:
            return "", None, False
        try:
            headers = json.loads(row["headers"])
        except (ValueError, TypeError, RecursionError):
            return first_line, None, False
        if not (isinstance(headers, list) and all(
            isinstance(field, list) and len(field) == 2 and all(isinstance(item, str) for item in field)
            for field in headers
        )):
            return first_line, None, False
        return first_line, tuple((name, value) for name, value in headers), row["first_line"] is not None

    def get_exchange_metrics(self, exchange_id: int) -> HttpExchangeMetrics | None:
        """Read only fixed-vocabulary methods and numeric metrics from a saved exchange."""
        methods = ", ".join("?" for _ in HTTP_METHODS)
        json_int_max = 2**53 - 1
        origin_join = ""
        duration_known = request_size_known = response_size_known = "1"
        if _has_har_import_table(self._db):
            origin_join = f"LEFT JOIN main.{_HAR_IMPORT_TABLE} AS origin ON origin.exchange_id = exchanges.id"
            duration_known = "COALESCE(origin.duration_known, 1) = 1"
            request_size_known = "COALESCE(origin.request_incomplete, 0) = 0"
            response_size_known = "COALESCE(origin.response_incomplete, 0) = 0"
        row = self._db.execute(
            f"""
            SELECT CASE WHEN method COLLATE BINARY IN ({methods}) THEN method END,
                   CASE WHEN typeof(status) = 'integer' AND status BETWEEN 100 AND 599 THEN status END,
                   CASE WHEN typeof(duration_ns) = 'integer' AND duration_ns >= 0 AND {duration_known}
                        THEN duration_ns END,
                   CASE WHEN typeof(request_bytes) = 'integer' AND request_bytes BETWEEN 0 AND ? AND {request_size_known}
                        THEN request_bytes END,
                   CASE WHEN typeof(response_bytes) = 'integer' AND response_bytes BETWEEN 0 AND ? AND {response_size_known}
                        THEN response_bytes END,
                   CASE WHEN typeof(started_ns) = 'integer' AND started_ns >= 0 THEN started_ns END
            FROM exchanges {origin_join} WHERE exchanges.id = ?
            """,
            (*HTTP_METHODS, json_int_max, json_int_max, exchange_id),
        ).fetchone()
        return HttpExchangeMetrics(*row) if row is not None else None

    def har_provenance(self, exchange_id: int) -> HarProvenance | None:
        """Return the bounded archive reference for an imported exchange."""
        if not _has_har_import_table(self._db):
            return None
        row = self._db.execute(
            f"""
            SELECT CASE WHEN typeof(source_digest) = 'text' AND {self._byte_length('source_digest')} <= 128
                        THEN CAST(source_digest AS BLOB) END,
                   CASE WHEN typeof(source_name) = 'text' AND {self._byte_length('source_name')} <= ?
                        THEN CAST(source_name AS BLOB) END,
                   CASE typeof(source_index) WHEN 'integer' THEN source_index END,
                   CASE typeof(request_incomplete) WHEN 'integer' THEN request_incomplete END,
                   CASE typeof(response_incomplete) WHEN 'integer' THEN response_incomplete END,
                   CASE typeof(duration_known) WHEN 'integer' THEN duration_known END
            FROM main.{_HAR_IMPORT_TABLE} WHERE exchange_id = ?
            """,
            (4 * HAR_SOURCE_NAME_LIMIT, exchange_id),
        ).fetchone()
        if row is None:
            return None
        raw_digest, raw_name, source_index, *flags = row
        try:
            source_digest = raw_digest.decode(self._text_encoding) if raw_digest is not None else ""
            source_name = raw_name.decode(self._text_encoding) if raw_name is not None else ""
        except UnicodeDecodeError:
            raise ProjectFormatError("Invalid HAR provenance text") from None
        if (not _valid_har_source_digest(source_digest) or not _valid_har_source_name(source_name)
                or type(source_index) is not int or source_index < 1
                or any(type(flag) is not int or flag not in (0, 1) for flag in flags)):
            raise ProjectFormatError("Invalid HAR provenance")
        return HarProvenance(source_digest, source_name, source_index, *(bool(flag) for flag in flags))

    def har_imported_duration_flags(self, exchange_ids: Sequence[int]) -> dict[int, bool]:
        """Find imported entries and their duration availability for one existing page."""
        return {exchange_id: duration_known for exchange_id, (duration_known, _) in
                self.har_imported_history_flags(exchange_ids).items()}

    def har_imported_history_flags(self, exchange_ids: Sequence[int]) -> dict[int, tuple[bool, bool]]:
        """Find the duration and response size availability of imported history entries."""
        if len(exchange_ids) > HISTORY_PAGE_SIZE + 1:
            raise ValueError("The HAR provenance query exceeds one history page")
        if not exchange_ids or not _has_har_import_table(self._db):
            return {}
        placeholders = ", ".join("?" for _ in exchange_ids)
        rows = self._db.execute(
            f"""
            SELECT exchange_id, CASE typeof(duration_known) WHEN 'integer' THEN duration_known END,
                   CASE typeof(response_incomplete) WHEN 'integer' THEN response_incomplete END
            FROM main.{_HAR_IMPORT_TABLE} WHERE exchange_id IN ({placeholders})
            """,
            tuple(exchange_ids),
        )
        flags = {}
        for exchange_id, duration_known, response_incomplete in rows:
            if duration_known not in (0, 1) or response_incomplete not in (0, 1):
                raise ProjectFormatError("Invalid HAR history flags")
            flags[exchange_id] = bool(duration_known), not response_incomplete
        return flags

    def annotation(self, exchange_id: int) -> Annotation:
        row = self._db.execute(
            "SELECT note, bookmarked FROM exchange_annotations WHERE exchange_id = ?", (exchange_id,)
        ).fetchone()
        if row is None:
            return Annotation()
        return Annotation(note=row["note"], bookmarked=bool(row["bookmarked"]))

    def annotation_preview(self, exchange_id: int) -> Annotation | None:
        """Return editable annotation data only if it can be represented exactly."""
        return _bounded_annotation(self._db, exchange_id, self._text_encoding, self._byte_length("note"))

    def save_annotation(self, exchange_id: int, annotation: Annotation) -> None:
        if len(annotation.note) > NOTE_LIMIT:
            raise ValueError(f"Notes can contain up to {NOTE_LIMIT} characters")
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            _write_annotation(self._db, exchange_id, annotation)

    def append_relay(self, connection: RelayConnection) -> int:
        values = (
            connection.started_ns,
            connection.duration_ns,
            connection.client_endpoint,
            connection.upstream_endpoint,
            connection.client_bytes,
            connection.upstream_bytes,
            connection.client_eof,
            connection.upstream_eof,
            connection.outcome,
            connection.client_preview,
            connection.upstream_preview,
        )
        with self._db:
            cursor = self._db.execute(
                f"INSERT INTO relay_connections ({_RELAY_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                values,
            )
            return cursor.lastrowid

    def relay_history(
        self, query: str = "", *, limit: int = HISTORY_PAGE_SIZE, before_id: int | None = None
    ) -> list[RelayRow]:
        where, parameters = _history_filter(
            query,
            ("casefold(client_endpoint)", "casefold(upstream_endpoint)", "casefold(outcome)"),
            limit,
            before_id,
        )
        rows = self._db.execute(
            f"""
            SELECT id, {_RELAY_METADATA_COLUMNS}
            FROM relay_connections {where} ORDER BY id DESC LIMIT ?
            """,
            parameters,
        )
        return [RelayRow(**_relay_fields(row)) for row in rows]

    def get_relay(self, connection_id: int) -> RelayConnection | None:
        row = self._db.execute(
            f"SELECT {_RELAY_COLUMNS} FROM relay_connections WHERE id = ?", (connection_id,)
        ).fetchone()
        return RelayConnection(**_relay_fields(row)) if row is not None else None

    def workbench_snapshot(self) -> str:
        """Read saved Workbench data from a closed project's immutable connection."""
        snapshot = self._read_snapshot(_WORKBENCH_TABLE, WORKBENCH_SNAPSHOT_LIMIT)
        if snapshot is None:
            return ""
        _encode_workbench_snapshot(snapshot)
        return snapshot

    def scope_document(self) -> str:
        """Return this project's versioned scope rules, or an empty string when unsaved."""
        document, _ = self._read_project_scope()
        return document

    def listener_settings(self) -> str:
        """Return the project's listener settings or the default for an older project."""
        document = self._read_snapshot(_LISTENER_SETTINGS_TABLE, LISTENER_SETTINGS_BYTES)
        if document is None:
            return DEFAULT_LISTENER_SETTINGS
        encode_listener_settings(document)
        return document

    def organizer_snapshot(self) -> tuple[str, dict | None]:
        """Return the immutable evidence and metadata stored in this project."""
        document = self._read_snapshot(_ORGANIZER_TABLE, ORGANIZER_DOCUMENT_LIMIT)
        if document is None:
            return "", None
        try:
            return document, decode_organizer_document(document, stored=True)
        except InvalidOrganizer:
            raise ValueError("Invalid stored Organizer snapshot") from None

    def _read_project_scope(self) -> tuple[str, ProjectScope]:
        try:
            document = self._read_snapshot(_SCOPE_TABLE, SCOPE_DOCUMENT_BYTES)
            if document is not None:
                return document, _decode_scope_document(document)[1]
        except ValueError:
            raise InvalidProjectScope("Invalid stored scope document") from None
        return "", ProjectScope()

    def _read_snapshot(self, table: str, max_bytes: int) -> str | None:
        if not _has_snapshot_table(self._db, table, max_bytes):
            return None
        length_limit = max(_PREVIEW_LENGTH_LIMIT, max_bytes + 4096)
        limit = None if self.encrypted else self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, length_limit)
        try:
            rows = self._db.execute(
                f"""
                SELECT singleton, CASE typeof(snapshot) WHEN 'blob' THEN
                    CASE WHEN length(snapshot) <= ? THEN snapshot END
                END FROM main.{table} LIMIT 2
                """,
                (max_bytes,),
            ).fetchall()
        finally:
            if limit is not None:
                self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
        if not rows:
            return None
        if len(rows) != 1 or rows[0][0] != 1 or rows[0][1] is None:
            raise ValueError("Invalid stored project snapshot")
        return rows[0][1].decode("utf-8")

    def close(self) -> None:
        self._db.close()


def _validate_stored_table(db, table_name: str, key_name: str, required: Sequence[str]) -> None:
    table = db.execute(f"PRAGMA main.table_list('{table_name}')").fetchone()
    columns = db.execute(f"PRAGMA main.table_xinfo('{table_name}')").fetchall()
    key = [(column["name"], column["type"], column["hidden"]) for column in columns if column["pk"]]
    stored = {column["name"] for column in columns if column["hidden"] == 0}
    indexes = db.execute(f"PRAGMA main.index_list('{table_name}')")
    if (table is None or table["type"] != "table" or table["wr"] != 0 or key != [(key_name, "INTEGER", 0)]
            or not stored.issuperset(required) or any(index["origin"] == "pk" for index in indexes)):
        raise ProjectFormatError("The project does not have a supported stored table")


def valid_annotation_note(value: object) -> bool:
    if not isinstance(value, str) or len(value) > NOTE_LIMIT or "\0" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _bounded_annotation(db, exchange_id: int, encoding: str, byte_length: str) -> Annotation | None:
    row = db.execute(
        f"""
        SELECT CASE WHEN typeof(note) = 'text' AND {byte_length} <= ? THEN CAST(note AS BLOB) END,
               CASE WHEN typeof(bookmarked) = 'integer' THEN bookmarked END
        FROM main.exchange_annotations WHERE exchange_id = ?
        """,
        (4 * NOTE_LIMIT, exchange_id),
    ).fetchone()
    if row is None:
        return Annotation()
    note, bookmarked = row
    if note is None or bookmarked not in (0, 1):
        return None
    try:
        note = note.decode(encoding)
    except UnicodeDecodeError:
        return None
    return Annotation(note, bool(bookmarked)) if valid_annotation_note(note) else None


def _write_annotation(db, exchange_id: int, annotation: Annotation) -> None:
    if db.execute("SELECT 1 FROM main.exchanges WHERE id = ?", (exchange_id,)).fetchone() is None:
        raise LookupError(f"HTTP exchange {exchange_id} does not exist")
    if annotation.note or annotation.bookmarked:
        db.execute(
            """
            INSERT INTO main.exchange_annotations (exchange_id, note, bookmarked) VALUES (?, ?, ?)
            ON CONFLICT(exchange_id) DO UPDATE SET note = excluded.note, bookmarked = excluded.bookmarked
            """,
            (exchange_id, annotation.note, annotation.bookmarked),
        )
    else:
        db.execute("DELETE FROM main.exchange_annotations WHERE exchange_id = ?", (exchange_id,))


def _insert_history_filter(db, name: str, query: str, status_class: int | None,
                           bookmarked_only: bool) -> SavedHistoryFilter:
    key = name.casefold()
    if db.execute("SELECT 1 FROM main.history_filters WHERE name_key = ?", (key,)).fetchone() is not None:
        raise HistoryFilterConflict("A saved filter already uses this name")
    if db.execute("SELECT count(*) FROM main.history_filters").fetchone()[0] >= HISTORY_FILTER_LIMIT:
        raise HistoryFilterLimit("The project already contains the maximum number of saved filters")
    cursor = db.execute(
        "INSERT INTO main.history_filters (name, name_key, query, status_class, bookmarked_only) VALUES (?, ?, ?, ?, ?)",
        (name, key, query, status_class, bookmarked_only),
    )
    return SavedHistoryFilter(cursor.lastrowid, name, query, status_class, bookmarked_only)


def _history_filter_authorizer(approved_action: int, action: int, table: str | None, field: str | None,
                               schema: str | None, source: str | None) -> int:
    if source is not None:
        return sqlite3.SQLITE_DENY
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and field in ("count", "typeof", "length"):
        return sqlite3.SQLITE_OK
    if schema == "main" and table == "history_filters" and action in (sqlite3.SQLITE_READ, approved_action):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _authorize_history_filter_write(db, encrypted: bool, action: int) -> None:
    byte_length = "octet_length(sql)" if encrypted else "length(CAST(sql AS BLOB))"
    record = db.execute(f"""
        SELECT type, CASE WHEN {byte_length} <= 4096 THEN sql END FROM main.sqlite_schema
        WHERE name = 'history_filters' COLLATE NOCASE
        """).fetchone()
    definition = record[1] if record is not None and record[0] == "table" else None
    # Use the same definition as Tk and require its automatic unique index. Additional
    # indexes or triggers could have implicit effects outside the approved operation.
    indexes = db.execute("""
        SELECT count(*) = 1,
               count(CASE WHEN type = 'index' AND name = 'sqlite_autoindex_history_filters_1' AND sql IS NULL THEN 1 END) = 1
        FROM main.sqlite_schema WHERE tbl_name = 'history_filters' COLLATE NOCASE AND type IN ('trigger', 'index')
        """).fetchone()
    if (not isinstance(definition, str) or definition.split() != _HISTORY_FILTER_DEFINITION.split()
            or tuple(indexes) != (1, 1)):
        raise ProjectFormatError("The project does not have a supported writable history filter table")
    db.set_authorizer(partial(_history_filter_authorizer, action))


def _annotation_authorizer(action: int, table: str | None, field: str | None,
                           schema: str | None, source: str | None) -> int:
    if source is not None:
        return sqlite3.SQLITE_DENY
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if schema == "main":
        if action == sqlite3.SQLITE_READ and table in ("exchanges", "exchange_annotations"):
            return sqlite3.SQLITE_OK
        if table == "exchange_annotations" and (action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_DELETE)
                                                 or (action == sqlite3.SQLITE_UPDATE and field in ("note", "bookmarked"))):
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _validate_annotation_write_table(db, *, encrypted: bool) -> None:
    columns = [tuple(row)[1:] for row in db.execute("PRAGMA main.table_xinfo('exchange_annotations')")]
    if columns != [
        ("exchange_id", "INTEGER", 0, None, 1, 0),
        ("note", "TEXT", 1, None, 0, 0),
        ("bookmarked", "INTEGER", 1, None, 0, 0),
    ]:
        raise ProjectFormatError("The project does not have a supported annotation table")
    foreign_keys = [tuple(row) for row in db.execute("PRAGMA main.foreign_key_list('exchange_annotations')")]
    if foreign_keys != [(0, 0, "exchanges", "exchange_id", "id", "NO ACTION", "CASCADE", "NONE")]:
        raise ProjectFormatError("The project does not have a supported annotation relation")
    indexes = [tuple(row)[1:] for row in db.execute("PRAGMA main.index_list('exchange_annotations')")]
    keys = [(row["name"], row["desc"], row["coll"]) for row in db.execute("PRAGMA main.index_xinfo('bookmarked_exchanges')")
            if row["key"]]
    if indexes != [("bookmarked_exchanges", 0, "c", 1)] or keys != [("exchange_id", 0, "BINARY")]:
        raise ProjectFormatError("The project does not have a supported annotation index")
    # SQLite's authorizer does not cover CHECK or partial-index expressions evaluated implicitly by DML.
    byte_length = "octet_length(sql)" if encrypted else "length(CAST(sql AS BLOB))"
    definitions = dict(db.execute(f"""
        SELECT name, CASE WHEN {byte_length} <= 4096 THEN sql END FROM main.sqlite_schema
        WHERE name IN ('exchange_annotations', 'bookmarked_exchanges')
        """))
    checks = re.split(r"\bCHECK\b", definitions.get("exchange_annotations") or "", flags=re.IGNORECASE)
    filters = re.split(r"\bWHERE\b", definitions.get("bookmarked_exchanges") or "", flags=re.IGNORECASE)
    if (len(checks) != 2 or _annotation_sql(checks[1]) != _annotation_sql(f"({_ANNOTATION_BOOKMARK_CHECK}))")
            or len(filters) != 2 or _annotation_sql(filters[1]) != _annotation_sql(_ANNOTATION_INDEX_WHERE)):
        raise ProjectFormatError("The project does not have supported annotation constraints")


def _annotation_sql(clause: str) -> str:
    normalized = "".join(clause.casefold().split()).removesuffix(";")
    return normalized.replace('"bookmarked"', "bookmarked").replace("[bookmarked]", "bookmarked").replace("`bookmarked`", "bookmarked")


def _check_annotation_lock_error(error: Exception) -> None:
    if _sqlite_primary_error(error) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        raise ProjectBusyError("The project is in use") from None
    if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_READONLY_DBMOVED:
        raise ProjectChangedError("The project moved during annotation") from None


def _sqlite_primary_error(error: Exception) -> int:
    return (getattr(error, "sqlite_errorcode", 0) or 0) & 0xFF


def _assert_project_signature(path: Path, expected: tuple[int, int, int, int, int]) -> None:
    try:
        current = _project_signature(path, follow_symlinks=False)
    except (FileNotFoundError, ProjectFormatError):
        raise ProjectChangedError("The selected project moved") from None
    if current != expected:
        raise ProjectChangedError("The selected project changed")


def _snapshot_table_definition(table: str, max_bytes: int) -> str:
    return (
        f"CREATE TABLE {table} ("
        "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
        f"snapshot BLOB NOT NULL CHECK (typeof(snapshot) = 'blob' AND length(snapshot) <= {max_bytes}))"
    )


def _has_snapshot_table(db, table: str, max_bytes: int) -> bool:
    definition = _snapshot_table_definition(table, max_bytes)
    row = db.execute(
        "SELECT type, sql = ? FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE",
        (definition, table),
    ).fetchone()
    if row is None:
        return False
    if tuple(row) != ("table", 1) or db.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE tbl_name = ? COLLATE NOCASE AND type IN ('trigger', 'index') LIMIT 1",
        (table,),
    ).fetchone() is not None:
        raise ValueError("Unsupported project snapshot table definition")
    return True


def _has_har_import_table(db) -> bool:
    record = db.execute(
        "SELECT type, sql = ? FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE",
        (_HAR_IMPORT_DEFINITION, _HAR_IMPORT_TABLE),
    ).fetchone()
    if record is None:
        return False
    indexes = db.execute(
        """
        SELECT count(*) = 1, count(CASE WHEN type = 'index' AND name = ? AND sql IS NULL THEN 1 END) = 1
        FROM main.sqlite_schema WHERE tbl_name = ? COLLATE NOCASE AND type IN ('trigger', 'index')
        """,
        (_HAR_IMPORT_INDEX, _HAR_IMPORT_TABLE),
    ).fetchone()
    if tuple(record) != ("table", 1) or tuple(indexes) != (1, 1):
        raise ProjectFormatError("Unsupported HAR provenance table definition")
    return True


def _valid_har_source_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _valid_har_source_name(value: object) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= HAR_SOURCE_NAME_LIMIT and value not in (".", "..")
            and value.isprintable() and "/" not in value and "\\" not in value)


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate object field")
    return result


def _reject_json_constant(_value: str) -> object:
    raise ValueError("Non-JSON constant")


def _encode_workbench_snapshot(snapshot: object) -> bytes:
    if not isinstance(snapshot, str) or len(snapshot) > WORKBENCH_SNAPSHOT_LIMIT:
        raise InvalidWorkbenchSnapshot("Invalid Workbench snapshot size")
    try:
        encoded = snapshot.encode("utf-8")
        if len(encoded) > WORKBENCH_SNAPSHOT_LIMIT:
            raise ValueError("Invalid Workbench snapshot size")
        value = json.loads(snapshot, parse_constant=_reject_json_constant, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise InvalidWorkbenchSnapshot("Invalid Workbench snapshot JSON") from None
    if (not isinstance(value, dict) or value.keys() != {"version", "active", "drafts"}
            or type(value["version"]) is not int or value["version"] != 1
            or value["active"] is not None and not isinstance(value["active"], str)
            or not isinstance(drafts := value["drafts"], list) or len(drafts) > WORKBENCH_DRAFT_LIMIT
            or any(not isinstance(draft, dict) for draft in drafts)):
        raise InvalidWorkbenchSnapshot("Invalid Workbench snapshot format")
    return encoded


def _decode_scope_document(document: object) -> tuple[bytes, ProjectScope]:
    if not isinstance(document, str) or len(document) > SCOPE_DOCUMENT_BYTES:
        raise InvalidProjectScope("Invalid project scope size")
    try:
        encoded = document.encode("utf-8")
        if len(encoded) > SCOPE_DOCUMENT_BYTES:
            raise ValueError("Invalid project scope size")
        value = json.loads(document, parse_constant=_reject_json_constant, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise InvalidProjectScope("Invalid project scope JSON") from None
    return encoded, compile_project_scope(value)


def _organizer_id(value: object) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= 19 and value.isascii() and value.isdecimal()
            and value[0] != "0" and int(value) <= SQLITE_INT_MAX)


def _organizer_text(value: object) -> bool:
    if not isinstance(value, str) or "\0" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _organizer_count(value: object) -> bool:
    return type(value) is int and 0 <= value <= 2**53 - 1


def _organizer_preview(preview: object) -> bool:
    required = set(ORGANIZER_PREVIEW_FIELDS)
    return (isinstance(preview, dict) and required <= preview.keys() <= required | {"archive"}
            and ("archive" not in preview or preview["archive"] in ("partial", "available"))
            and _organizer_text(preview["raw"]) and _organizer_text(preview["hex"])
            and (preview["bodyBytes"] is None or _organizer_count(preview["bodyBytes"]))
            and _organizer_count(preview["bodyPreviewBytes"])
            and type(preview["previewTruncated"]) is bool and type(preview["headersOmitted"]) is bool)


def _validate_organizer(value: object, *, stored: bool) -> dict:
    keys = {"version", "active", "collections", "items"}
    if stored:
        keys.add("snapshots")
    if (not isinstance(value, dict) or value.keys() != keys or type(value["version"]) is not int or value["version"] != 1
            or not isinstance(collections := value["collections"], list) or len(collections) > ORGANIZER_COLLECTION_LIMIT
            or not isinstance(items := value["items"], list) or len(items) > ORGANIZER_ITEM_LIMIT):
        raise InvalidOrganizer("Invalid Organizer document")
    collection_ids = {"inbox"}
    for collection in collections:
        if (not isinstance(collection, dict) or collection.keys() != {"id", "name"}
                or not _organizer_id(collection["id"]) or collection["id"] in collection_ids
                or not _organizer_text(name := collection["name"]) or not name.strip() or len(name) > 80):
            raise InvalidOrganizer("Invalid Organizer collection")
        collection_ids.add(collection["id"])
    if not isinstance(value["active"], str) or value["active"] not in collection_ids:
        raise InvalidOrganizer("Invalid active Organizer collection")
    item_ids, exchange_ids = set(), set()
    for item in items:
        if (not isinstance(item, dict) or item.keys() != {"id", "exchangeId", "collection", "status", "note"}
                or not _organizer_id(item["id"]) or item["id"] in item_ids or not _organizer_id(item["exchangeId"])
                or not isinstance(item["collection"], str) or item["collection"] not in collection_ids
                or item["status"] not in ("new", "review", "done") or not valid_annotation_note(item["note"])):
            raise InvalidOrganizer("Invalid Organizer evidence item")
        item_ids.add(item["id"])
        exchange_ids.add(item["exchangeId"])
    if stored:
        snapshots = value["snapshots"]
        if not isinstance(snapshots, dict) or snapshots.keys() != exchange_ids:
            raise InvalidOrganizer("Invalid Organizer evidence references")
        for exchange_id, message in snapshots.items():
            if (not isinstance(message, dict) or message.keys() != _ORGANIZER_EXCHANGE_FIELDS
                    or message["id"] != exchange_id or not _organizer_text(message["method"]) or not _organizer_text(message["url"])
                    or type(message["status"]) is not int or not 100 <= message["status"] <= 599
                    or not _organizer_preview(message["request"]) or not _organizer_preview(message["response"])):
                raise InvalidOrganizer("Invalid Organizer exchange snapshot")
    return value


def decode_organizer_document(document: object, *, stored: bool = False) -> dict:
    if not isinstance(document, str) or len(document) > ORGANIZER_DOCUMENT_LIMIT:
        raise InvalidOrganizer("Invalid Organizer document size")
    try:
        if len(document.encode("utf-8")) > ORGANIZER_DOCUMENT_LIMIT:
            raise ValueError("Invalid Organizer document size")
        value = json.loads(document, parse_constant=_reject_json_constant, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise InvalidOrganizer("Invalid Organizer JSON") from None
    return _validate_organizer(value, stored=stored)


def _snapshot_authorizer(approved_table: str, action: int, table: str | None, field: str | None,
                         schema: str | None, source: str | None) -> int:
    if source is not None:
        return sqlite3.SQLITE_DENY
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and field in ("typeof", "length"):
        return sqlite3.SQLITE_OK
    if schema == "main" and table == approved_table:
        if action in (sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT) or (action == sqlite3.SQLITE_UPDATE and field == "snapshot"):
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _har_import_authorizer(action: int, table: str | None, field: str | None,
                           schema: str | None, source: str | None) -> int:
    if source is not None:
        return sqlite3.SQLITE_DENY
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and field in ("typeof", "length", "glob"):
        return sqlite3.SQLITE_OK
    if schema == "main" and table in ("exchanges", _HAR_IMPORT_TABLE):
        if action in (sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT):
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def save_closed_har_import(
    path: Path, source_digest: str, source_name: str, entries: Sequence[ImportedHarExchange], *,
    expected_stamp: str, password: str | None = None,
) -> tuple[tuple[int, int, int, int, int], int, int]:
    """Atomically append the approved archive entries and their provenance."""
    if not (_valid_har_source_digest(source_digest) and _valid_har_source_name(source_name)):
        raise ValueError("Invalid HAR source")
    if not 1 <= len(entries) <= HAR_IMPORT_ENTRY_LIMIT:
        raise ValueError("Invalid HAR import selection size")
    selected = tuple(entries)
    indices = set()
    for entry in selected:
        if (not isinstance(entry, ImportedHarExchange) or not isinstance(entry.exchange, Exchange)
                or type(entry.source_index) is not int or not 1 <= entry.source_index <= SQLITE_INT_MAX
                or entry.source_index in indices
                or any(type(flag) is not bool for flag in (
                    entry.request_incomplete, entry.response_incomplete, entry.duration_known,
                ))
                or entry.exchange.tls is not None or entry.exchange.client_socket is not None
                or (not entry.duration_known and entry.exchange.duration_ns != 0)):
            raise ValueError("Invalid HAR import entry")
        indices.add(entry.source_index)

    imported = 0

    def store(db, _encrypted: bool) -> None:
        nonlocal imported
        _validate_stored_table(db, "exchanges", "id", _EXCHANGE_COLUMN_NAMES)
        if db.execute(
            "SELECT 1 FROM main.sqlite_schema WHERE type = 'trigger' AND tbl_name = 'exchanges' COLLATE NOCASE LIMIT 1"
        ).fetchone() is not None:
            raise ProjectFormatError("The exchange table must not contain triggers")
        if not _has_har_import_table(db):
            db.execute(_HAR_IMPORT_DEFINITION)
        db.set_authorizer(_har_import_authorizer)
        duplicate_query = f"""SELECT 1 FROM main.{_HAR_IMPORT_TABLE}
                              WHERE source_digest = ? AND source_index = ?"""
        write_origin = f"""INSERT OR ABORT INTO main.{_HAR_IMPORT_TABLE}
            (exchange_id, source_digest, source_name, source_index, request_incomplete, response_incomplete, duration_known)
            VALUES (?, ?, ?, ?, ?, ?, ?)"""
        insert_exchange = _INSERT_EXCHANGE.replace("INSERT INTO", "INSERT OR ABORT INTO main.", 1)
        for entry in selected:
            if db.execute(duplicate_query, (source_digest, entry.source_index)).fetchone() is not None:
                continue
            cursor = db.execute(insert_exchange, _exchange_values(entry.exchange))
            db.execute(write_origin, (
                cursor.lastrowid, source_digest, source_name, entry.source_index,
                entry.request_incomplete, entry.response_incomplete, entry.duration_known,
            ))
            imported += 1

    stamp = _save_closed_project(
        path.resolve(strict=True), expected_stamp, password, store,
        length_limit=_PREVIEW_LENGTH_LIMIT, unconfirmed=HarImportUnconfirmed,
    )
    return stamp, imported, len(selected) - imported


def save_closed_history_filter(
    path: Path, name: str, query: str, *, expected_stamp: str, status_class: int | None = None,
    bookmarked_only: bool = False, password: str | None = None,
) -> tuple[tuple[int, int, int, int, int], SavedHistoryFilter]:
    """Save a preset in the approved closed project using the existing filter table."""
    name, query = _validated_history_filter(name, query, status_class, bookmarked_only)
    saved = None

    def store(db, encrypted: bool) -> None:
        nonlocal saved
        _authorize_history_filter_write(db, encrypted, sqlite3.SQLITE_INSERT)
        saved = _insert_history_filter(db, name, query, status_class, bookmarked_only)

    stamp = _save_closed_project(
        path.resolve(strict=True), expected_stamp, password, store,
        length_limit=_PREVIEW_LENGTH_LIMIT, unconfirmed=HistoryFilterSaveUnconfirmed,
    )
    assert saved is not None
    return stamp, saved


def delete_closed_history_filter(
    path: Path, filter_id: int, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Delete the named preset ID only from the approved closed project revision."""
    if type(filter_id) is not int or not 1 <= filter_id <= SQLITE_INT_MAX:
        raise ValueError("A saved filter requires a valid positive identifier")

    def store(db, encrypted: bool) -> None:
        _authorize_history_filter_write(db, encrypted, sqlite3.SQLITE_DELETE)
        if db.execute("DELETE FROM main.history_filters WHERE id = ?", (filter_id,)).rowcount != 1:
            raise LookupError("The saved filter does not exist")

    return _save_closed_project(
        path.resolve(strict=True), expected_stamp, password, store,
        length_limit=_PREVIEW_LENGTH_LIMIT, unconfirmed=HistoryFilterSaveUnconfirmed,
    )


def save_closed_annotation(
    path: Path, exchange_id: int, annotation: Annotation, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Write one annotation to the approved closed file without migrating or changing journal mode."""
    if (type(exchange_id) is not int or not 1 <= exchange_id <= SQLITE_INT_MAX
            or not valid_annotation_note(annotation.note) or type(annotation.bookmarked) is not bool):
        raise ValueError("Invalid annotation")

    def store(db, encrypted: bool) -> None:
        _validate_stored_table(db, "exchanges", "id", ())
        _validate_annotation_write_table(db, encrypted=encrypted)
        encoding = db.execute("PRAGMA encoding").fetchone()[0]
        byte_length = "octet_length(note)" if encrypted else "length(CAST(note AS BLOB))"
        if _bounded_annotation(db, exchange_id, encoding, byte_length) is None:
            raise ValueError("The existing annotation is unavailable")
        db.set_authorizer(_annotation_authorizer)
        _write_annotation(db, exchange_id, annotation)

    return _save_closed_project(
        path, expected_stamp, password, store, length_limit=_PREVIEW_LENGTH_LIMIT, unconfirmed=AnnotationSaveUnconfirmed,
    )


def save_closed_workbench(
    path: Path, snapshot: object, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Replace the optional Workbench snapshot in the approved closed file."""
    payload = _encode_workbench_snapshot(snapshot)
    return _save_closed_snapshot(
        path, expected_stamp, password, payload, table=_WORKBENCH_TABLE, max_bytes=WORKBENCH_SNAPSHOT_LIMIT,
        unconfirmed=WorkbenchSaveUnconfirmed,
    )


def save_closed_scope(
    path: Path, document: object, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Replace the optional scope document in the approved closed file."""
    payload, _ = _decode_scope_document(document)
    return _save_closed_snapshot(
        path, expected_stamp, password, payload, table=_SCOPE_TABLE, max_bytes=SCOPE_DOCUMENT_BYTES,
        unconfirmed=ScopeSaveUnconfirmed,
    )


def save_closed_listener_settings(
    path: Path, document: object, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Replace the optional listener settings in the approved closed file."""
    payload = encode_listener_settings(document)
    return _save_closed_snapshot(
        path, expected_stamp, password, payload, table=_LISTENER_SETTINGS_TABLE, max_bytes=LISTENER_SETTINGS_BYTES,
        unconfirmed=ListenerSettingsSaveUnconfirmed,
    )


def save_closed_organizer(
    path: Path, document: dict, *, expected_stamp: str, password: str | None = None,
) -> tuple[tuple[int, int, int, int, int], str]:
    """Replace the evidence snapshot in the approved closed file."""
    _validate_organizer(document, stored=True)
    serialized = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
    payload = serialized.encode("utf-8")
    if len(payload) > ORGANIZER_DOCUMENT_LIMIT:
        raise InvalidOrganizer("Organizer snapshots exceed the project size limit")
    stamp = _save_closed_snapshot(
        path, expected_stamp, password, payload, table=_ORGANIZER_TABLE, max_bytes=ORGANIZER_DOCUMENT_LIMIT,
        unconfirmed=OrganizerSaveUnconfirmed,
    )
    return stamp, serialized


def _save_closed_snapshot(
    path: Path, expected_stamp: str, password: str | None, payload: bytes, *,
    table: str, max_bytes: int, unconfirmed: type[OSError],
) -> tuple[int, int, int, int, int]:
    def store(db, _encrypted: bool) -> None:
        if not _has_snapshot_table(db, table, max_bytes):
            db.execute(_snapshot_table_definition(table, max_bytes))
        elif db.execute(f"SELECT 1 FROM main.{table} WHERE singleton != 1 LIMIT 1").fetchone() is not None:
            raise ValueError("Invalid stored project snapshot singleton")
        db.set_authorizer(partial(_snapshot_authorizer, table))
        db.execute(
            f"""
            INSERT INTO main.{table} (singleton, snapshot) VALUES (1, ?)
            ON CONFLICT(singleton) DO UPDATE SET snapshot = excluded.snapshot
            """,
            (payload,),
        )
    return _save_closed_project(
        path.resolve(strict=True), expected_stamp, password, store,
        length_limit=max(_PREVIEW_LENGTH_LIMIT, max_bytes + 4096), unconfirmed=unconfirmed,
    )


def _insert_diagnostic(db, record: DiagnosticRecord) -> None:
    detail = record.detail
    db.execute(
        """INSERT INTO diagnostic_events
           (time_utc, event, session, count, code, stage, host, reason)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (record.time_utc, record.event.value, record.session, record.count,
         detail.code if detail else None, detail.stage if detail else None,
         detail.host if detail else None, detail.reason if detail else None),
    )
    db.execute("""
        DELETE FROM diagnostic_events WHERE id <= (
            SELECT id FROM diagnostic_events ORDER BY id DESC LIMIT 1 OFFSET ?
        )
    """, (MAX_EVENTS,))


def save_closed_diagnostic(
    path: Path, record: DiagnosticRecord, *, approved_signature: tuple[int, int, int, int, int],
    password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Append a startup failure only to the same approved, closed project revision."""
    if type(record) is not DiagnosticRecord:
        raise ValueError("Invalid diagnostics record")
    if (type(approved_signature) is not tuple or len(approved_signature) != 5 or
            any(type(value) is not int or value < 0 for value in approved_signature)):
        raise ValueError("Invalid approved project signature")
    def store(db, _encrypted: bool) -> None:
        if db.execute(
            """SELECT 1 FROM main.sqlite_schema WHERE type = 'trigger'
               AND lower(tbl_name) = 'diagnostic_events' LIMIT 1"""
        ).fetchone() is not None:
            raise ProjectFormatError("The diagnostics table must not contain triggers")
        _insert_diagnostic(db, record)

    return _save_closed_project(
        path.resolve(strict=True), ":".join(map(str, approved_signature)), password,
        store,
        length_limit=_PREVIEW_LENGTH_LIMIT, unconfirmed=DiagnosticSaveUnconfirmed,
    )


def _save_closed_project(
    path: Path, expected_stamp: str, password: str | None, store: Callable, *,
    length_limit: int, unconfirmed: type[OSError],
) -> tuple[int, int, int, int, int]:
    """Run one approved mutation, preserving the existing journal mode and checking the final stamp."""
    approved = closed_project_signature(path)
    if ":".join(map(str, approved)) != expected_stamp:
        raise ProjectChangedError("The selected project changed")
    backend, phrase = _project_backend(path, password)
    committing = False
    try:
        with closing(backend.connect(f"{path.as_uri()}?mode=rw", uri=True, timeout=0.25, cached_statements=0)) as db:
            _assert_project_signature(path, approved)
            if closed_project_signature(path) != approved:
                raise ProjectChangedError("The selected project changed")
            if db.execute("PRAGMA locking_mode = EXCLUSIVE").fetchone()[0] != "exclusive":
                raise ProjectBusyError("An exclusive project lock is unavailable")
            if phrase is not None:
                _configure_project_encryption(db, backend, phrase, created=False, annotation_write=True)
            else:
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, length_limit)
            db.row_factory = backend.Row
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN EXCLUSIVE")
            _assert_project_signature(path, approved)
            if _project_version(db) != SCHEMA_VERSION:
                raise ProjectFormatError("Open this project in the desktop workspace to update it")
            store(db, phrase is not None)
            _assert_project_signature(path, approved)
            committing = True
            try:
                db.commit()
            except backend.Error as error:
                if db.in_transaction and _sqlite_primary_error(error) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    db.rollback()
                    committing = False
                raise
            db.set_authorizer(None)
            # Settle the one-write WAL under the database lock before checking the post-close stamp.
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
                raise unconfirmed("The project checkpoint did not settle")
            settled = _project_signature(path, follow_symlinks=False)
            if settled[:2] != approved[:2]:
                raise unconfirmed("The selected project changed after committing")
        fresh = closed_project_signature(path)
        if fresh != settled:
            raise unconfirmed("The selected project changed after closing")
        return fresh
    except (*PROJECT_ERRORS, LookupError) as error:
        if committing:
            raise unconfirmed("The project save could not be confirmed") from None
        _check_annotation_lock_error(error)
        raise


def _message_preview(row: sqlite3.Row, direction: str) -> HttpMessagePreview:
    data = row[f"{direction}_headers"]
    headers = None
    if data is not None:
        try:
            fields = json.loads(data)
        except (ValueError, TypeError, RecursionError):
            fields = None
        if isinstance(fields, list) and all(isinstance(field, list) and len(field) == 2 for field in fields):
            headers = tuple((str(name), str(value)) for name, value in fields)
    return HttpMessagePreview(headers, row[f"{direction}_preview"], row[f"{direction}_bytes"])


def _exchange_values(exchange: Exchange) -> tuple[int | str | bytes | None, ...]:
    tls = exchange.tls
    tls_values = (
        (None, None, None, None)
        if tls is None
        else (tls.protocol, tls.cipher, tls.peer_sha256, tls.not_after_ns)
    )
    socket = exchange.client_socket
    socket_values = (
        (None, None, None)
        if socket is None
        else (socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns)
    )
    return (
        exchange.started_ns,
        exchange.duration_ns,
        exchange.method,
        exchange.url,
        exchange.status,
        json.dumps(exchange.request_headers, ensure_ascii=False),
        json.dumps(exchange.response_headers, ensure_ascii=False),
        exchange.request_preview,
        exchange.response_preview,
        exchange.request_bytes,
        exchange.response_bytes,
        *tls_values,
        *socket_values,
        len(exchange.request_preview),
        len(exchange.response_preview),
        exchange.request_first_line,
        exchange.response_first_line,
    )


def _http_client_socket(row: sqlite3.Row, encoding: str) -> HttpClientSocket | None:
    peer, listener, accepted_ns = (row[column] for column in _HTTP_CLIENT_SOCKET_COLUMNS)
    if peer is None or listener is None or accepted_ns is None:
        return None
    try:
        client_endpoint, listener_endpoint = peer.decode(encoding), listener.decode(encoding)
    except UnicodeDecodeError:
        return None
    if not (_is_canonical_endpoint(client_endpoint) and _is_canonical_endpoint(listener_endpoint)):
        return None
    return HttpClientSocket(client_endpoint, listener_endpoint, accepted_ns)


def _is_canonical_endpoint(value: str) -> bool:
    if not isinstance(value, str) or len(value) > _HTTP_ENDPOINT_MAX_CHARS:
        return False
    host, _, digits = value.rpartition(":")
    if "%" in host or not (digits.isascii() and digits.isdecimal()):
        return False
    port = int(digits)
    if not 1 <= port <= 65535:
        return False
    try:
        address = ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        return False
    endpoint = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    return value == endpoint


def _relay_fields(row: sqlite3.Row) -> dict:
    fields = dict(row)
    fields["client_eof"] = bool(fields["client_eof"])
    fields["upstream_eof"] = bool(fields["upstream_eof"])
    return fields


def _validate_status_class(status_class: int | None) -> None:
    if status_class is not None and (type(status_class) is not int or not 1 <= status_class <= 5):
        raise ValueError("HTTP status class must be between 1 and 5")


def _history_filter_text(value: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ValueError("Saved filter text must be a string")
    value = value.strip()
    if len(value) > limit or "\0" in value:
        raise ValueError(f"Saved filter text can contain up to {limit} characters without NUL")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Saved filter text must be valid Unicode") from None
    return value


def _validated_history_filter(name: str, query: str, status_class: int | None, bookmarked_only: bool) -> tuple[str, str]:
    name = _history_filter_text(name, HISTORY_FILTER_NAME_LIMIT)
    query = _history_filter_text(query, HISTORY_FILTER_QUERY_LIMIT)
    if not name:
        raise ValueError("A saved filter needs a name")
    _validate_status_class(status_class)
    if type(bookmarked_only) is not bool:
        raise ValueError("The bookmark filter must be a boolean")
    return name, query


def _history_filter(
    query: str, searchable: tuple[str, ...], limit: int, before_id: int | None,
    *, required: Sequence[str] = (), required_parameters: Sequence[int] = (),
    after_id: int | None = None, through_id: int | None = None,
) -> tuple[str, list[int | str]]:
    if not 1 <= limit <= HISTORY_PAGE_SIZE:
        raise ValueError(f"History limit must be between 1 and {HISTORY_PAGE_SIZE}")
    conditions = list(required)
    parameters: list[int | str] = list(required_parameters)
    if before_id is not None:
        conditions.append("id < ?")
        parameters.append(before_id)
    if after_id is not None:
        conditions.append("id > ?")
        parameters.append(after_id)
    if through_id is not None:
        conditions.append("id <= ?")
        parameters.append(through_id)
    if query:
        matches = " OR ".join(f"instr({field}, ?)" for field in searchable)
        conditions.append(f"({matches})")
        parameters.extend([query.casefold()] * len(searchable))
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    parameters.append(limit)
    return where, parameters
