import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager
from ipaddress import ip_address
from itertools import chain
from pathlib import Path

from . import project_cipher
from .model import (
    HTTP_METHODS, Annotation, Exchange, HistoryRow, HttpClientSocket, HttpExchangeMetrics,
    HttpExchangePreview, HttpMessagePreview, HttpOpeningCandidate, HttpTimelineTiming,
    RelayConnection, RelayRow, SavedHistoryFilter, TlsMetadata,
)
from .packet_archive import (
    HTTP_SYN_AFTER_ACCEPT_NS, HTTP_SYN_BEFORE_ACCEPT_NS, SQLITE_INT_MAX, PacketArchive, is_http_opening_timestamp,
)
from .project_cipher import ENCRYPTED_PROJECT_SUFFIX, ProjectEncryptionUnavailable, ProjectUnlockError
from .resource_map import HTTP_RESOURCE_PAGE_SIZE, HttpResourcePage, resource_observation

APPLICATION_ID = 0x57534946  # WSIF
SCHEMA_VERSION = 9
HISTORY_PAGE_SIZE = 500
HISTORY_FILTER_NAME_LIMIT = 80
HISTORY_FILTER_QUERY_LIMIT = 1024
HISTORY_FILTER_LIMIT = 100
HTTP_OPENING_CANDIDATE_LIMIT = 9
NOTE_LIMIT = 4096
PROJECT_ERRORS = (OSError, sqlite3.Error, ValueError, *project_cipher.SQLCIPHER_ERRORS)
_SQL_BATCH_LIMIT = 32
_PREVIEW_METHOD_CHARS = 256
_PREVIEW_URL_CHARS = 8192
_PREVIEW_HEADER_BYTES = 512 * 1024
_PREVIEW_BODY_BYTES = 16 * 1024
_PREVIEW_LENGTH_LIMIT = 2 * 1024 * 1024
_HTTP_ENDPOINT_MAX_CHARS = 47  # A bracketed IPv6 address and port.
_ANNOTATION_BOOKMARK_CHECK = "bookmarked IN (0, 1)"
_ANNOTATION_INDEX_WHERE = "bookmarked = 1"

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
_EXCHANGE_COLUMN_NAMES = (*_BASE_EXCHANGE_COLUMNS, *_TLS_EXCHANGE_COLUMNS, *_HTTP_CLIENT_SOCKET_COLUMNS)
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
                        "SELECT 1 FROM main.sqlite_schema WHERE type = 'trigger' AND tbl_name = 'exchanges' LIMIT 1"
                    ).fetchone() is not None:
                        raise ProjectFormatError("The capture table must not contain triggers")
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
                    response_bytes INTEGER NOT NULL CHECK(response_bytes >= length(response_preview))
                )
            """)
            self._create_relay_table()
            self._create_annotation_table()
            self._create_history_filter_table()
            self._add_exchange_columns(_TLS_EXCHANGE_COLUMNS)
            self._add_exchange_columns(_HTTP_CLIENT_SOCKET_COLUMNS)
            self.packet_archive.initialize()
            self._add_http_opening_candidates_index()
            self._db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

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
        self._db.execute(f"""
            CREATE TABLE history_filters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL CHECK(
                    typeof(name) = 'text' AND length(name) BETWEEN 1 AND {HISTORY_FILTER_NAME_LIMIT}),
                name_key TEXT NOT NULL UNIQUE,
                query TEXT NOT NULL CHECK(typeof(query) = 'text' AND length(query) <= {HISTORY_FILTER_QUERY_LIMIT}),
                status_class INTEGER CHECK(status_class IS NULL OR
                    (typeof(status_class) = 'integer' AND status_class BETWEEN 1 AND 5)),
                bookmarked_only INTEGER NOT NULL CHECK(bookmarked_only IN (0, 1))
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
        self._validate_history_filter_table()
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
                self._db.execute(f"SELECT id, {_EXCHANGE_COLUMNS} FROM exchanges LIMIT 0")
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
            self._create_history_filter_table()
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def append(self, exchange: Exchange) -> int:
        with self._db:
            cursor = self._db.execute(_INSERT_EXCHANGE, _exchange_values(exchange))
            return cursor.lastrowid

    def append_http_batch(self, exchanges: Sequence[Exchange]) -> None:
        """Append a sequence of HTTP exchanges as one transaction."""
        if exchanges:
            with self._db:
                if self._capture_target is not None:
                    self._capture_identity()
                # Bound SQLite's parameter count and step each group in one statement.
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
            """
            SELECT CASE WHEN typeof(id) = 'integer' AND id > 0 THEN id END,
                   CASE WHEN typeof(name) = 'text' AND length(CAST(name AS BLOB)) <= ?
                        THEN CAST(name AS BLOB) END,
                   CASE WHEN typeof(query) = 'text' AND length(CAST(query AS BLOB)) <= ?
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
        name = _history_filter_text(name, HISTORY_FILTER_NAME_LIMIT)
        query = _history_filter_text(query, HISTORY_FILTER_QUERY_LIMIT)
        if not name:
            raise ValueError("A saved filter needs a name")
        _validate_status_class(status_class)
        if type(bookmarked_only) is not bool:
            raise ValueError("The bookmark filter must be a boolean")
        key = name.casefold()
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if self._db.execute("SELECT 1 FROM history_filters WHERE name_key = ?", (key,)).fetchone() is not None:
                raise HistoryFilterConflict("A saved filter already uses this name")
            if self._db.execute("SELECT count(*) FROM history_filters").fetchone()[0] >= HISTORY_FILTER_LIMIT:
                raise HistoryFilterLimit("The project already contains the maximum number of saved filters")
            cursor = self._db.execute(
                "INSERT INTO history_filters (name, name_key, query, status_class, bookmarked_only) VALUES (?, ?, ?, ?, ?)",
                (name, key, query, status_class, bookmarked_only),
            )
            return SavedHistoryFilter(cursor.lastrowid, name, query, status_class, bookmarked_only)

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
        bookmarked_only: bool = False,
        status_class: int | None = None,
    ) -> list[HistoryRow]:
        _validate_status_class(status_class)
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
        where, parameters = _history_filter(
            query,
            (f"casefold({method})", f"casefold({url})", f"CAST({status} AS TEXT)"),
            limit,
            before_id,
            required=required,
            required_parameters=bounds,
        )
        rows = self._db.execute(
            f"""
            SELECT e.id, {started} AS started_ns, {method} AS method, {url} AS url,
                   {status} AS status, {duration} AS duration_ns,
                   CASE WHEN typeof(e.response_bytes) = 'integer' AND e.response_bytes >= 0
                        THEN e.response_bytes END AS response_bytes,
                   {bookmarked} AS bookmarked
            FROM exchanges e LEFT JOIN exchange_annotations a ON a.exchange_id = e.id
            {where} ORDER BY e.id DESC LIMIT ?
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
        # SQLCipher's pinned SQLite can measure a column without loading overflow text/blob pages.
        return f"octet_length({column})" if self._bounded_cipher else f"length(CAST({column} AS BLOB))"

    def _cipher_value(self, column: str, kind: str, limit: int | None = None) -> str:
        size = f" AND {self._byte_length(column)} <= {limit}" if limit is not None else ""
        return f"CASE WHEN typeof({column}) = '{kind}'{size} THEN {column} END"

    def http_resource_page(self, *, before_id: int | None = None) -> HttpResourcePage:
        """Read one page of recorded HTTP URLs without loading message content."""
        if before_id is not None and (type(before_id) is not int or not 1 <= before_id <= SQLITE_INT_MAX):
            raise ValueError("Invalid HTTP resource cursor")
        last_id = SQLITE_INT_MAX if before_id is None else before_id - 1
        # Validate the rowid alias and read its bounded range in the same schema snapshot.
        self._db.execute("SAVEPOINT http_resource_page")
        try:
            self._validate_resource_table()
            rows = self._db.execute(
                f"""
                SELECT id,
                       CASE WHEN typeof(url) = 'text' AND {self._byte_length('url')} <= :url_bytes
                            THEN CAST(url AS BLOB) END,
                       CASE WHEN typeof(method) = 'text' AND {self._byte_length('method')} <= :method_bytes
                            THEN CAST(method AS BLOB) END,
                       CASE WHEN typeof(status) = 'integer' AND status BETWEEN 100 AND 599 THEN status END
                FROM main.exchanges WHERE id BETWEEN 1 AND :last_id ORDER BY id DESC LIMIT :limit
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

    def get(self, exchange_id: int) -> Exchange | None:
        row = self._db.execute(
            f"SELECT {_EXCHANGE_CONTENT_COLUMNS}, {_HTTP_CLIENT_SOCKET_PROJECTION} FROM exchanges WHERE id = ?",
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

    def get_exchange_preview(self, exchange_id: int) -> HttpExchangePreview | None:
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
        row = self._db.execute(
            f"""
            SELECT COALESCE(substr({method}, 1, :method_chars), '') AS method,
                   COALESCE(substr({url}, 1, :url_chars), '') AS url,
                   ({summary_omitted}{method} COLLATE BINARY <> substr({method}, 1, :method_chars)
                        OR {url} COLLATE BINARY <> substr({url}, 1, :url_chars)) AS summary_truncated,
                   {status} AS status,
                   CASE WHEN {self._byte_length('request_headers')} <= :header_bytes
                        THEN request_headers END AS request_headers,
                   CASE WHEN {self._byte_length('response_headers')} <= :header_bytes
                        THEN response_headers END AS response_headers,
                   COALESCE(substr(CAST({request} AS BLOB), 1, :body_bytes), x'') AS request_preview,
                   COALESCE(substr(CAST({response} AS BLOB), 1, :body_bytes), x'') AS response_preview,
                   {request_bytes} AS request_bytes, {response_bytes} AS response_bytes,
                   ({has_tls}) AS has_tls
            FROM exchanges WHERE id = :id
            """,
            {
                "method_chars": _PREVIEW_METHOD_CHARS,
                "url_chars": _PREVIEW_URL_CHARS,
                "header_bytes": _PREVIEW_HEADER_BYTES,
                "body_bytes": _PREVIEW_BODY_BYTES,
                "id": exchange_id,
            },
        ).fetchone()
        if row is None:
            return None
        return HttpExchangePreview(
            method=row["method"], url=row["url"], summary_truncated=bool(row["summary_truncated"]),
            status=row["status"], request=_message_preview(row, "request"), response=_message_preview(row, "response"),
            has_tls=bool(row["has_tls"]),
        )

    def get_exchange_metrics(self, exchange_id: int) -> HttpExchangeMetrics | None:
        """Read only fixed-vocabulary methods and numeric metrics from a saved exchange."""
        methods = ", ".join("?" for _ in HTTP_METHODS)
        json_int_max = 2**53 - 1
        row = self._db.execute(
            f"""
            SELECT CASE WHEN method COLLATE BINARY IN ({methods}) THEN method END,
                   CASE WHEN typeof(status) = 'integer' AND status BETWEEN 100 AND 599 THEN status END,
                   CASE WHEN typeof(duration_ns) = 'integer' AND duration_ns >= 0 THEN duration_ns END,
                   CASE WHEN typeof(request_bytes) = 'integer' AND request_bytes BETWEEN 0 AND ?
                        THEN request_bytes END,
                   CASE WHEN typeof(response_bytes) = 'integer' AND response_bytes BETWEEN 0 AND ?
                        THEN response_bytes END
            FROM exchanges WHERE id = ?
            """,
            (*HTTP_METHODS, json_int_max, json_int_max, exchange_id),
        ).fetchone()
        return HttpExchangeMetrics(*row) if row is not None else None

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


def save_closed_annotation(
    path: Path, exchange_id: int, annotation: Annotation, *, expected_stamp: str, password: str | None = None,
) -> tuple[int, int, int, int, int]:
    """Write one annotation to the approved closed file without migrating or changing journal mode."""
    if (type(exchange_id) is not int or not 1 <= exchange_id <= SQLITE_INT_MAX
            or not valid_annotation_note(annotation.note) or type(annotation.bookmarked) is not bool):
        raise ValueError("Invalid annotation")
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
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _PREVIEW_LENGTH_LIMIT)
            db.row_factory = backend.Row
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN EXCLUSIVE")
            _assert_project_signature(path, approved)
            if _project_version(db) != SCHEMA_VERSION:
                raise ProjectFormatError("Open this project in the desktop workspace to update it")
            _validate_stored_table(db, "exchanges", "id", ())
            _validate_annotation_write_table(db, encrypted=phrase is not None)
            encoding = db.execute("PRAGMA encoding").fetchone()[0]
            byte_length = "octet_length(note)" if phrase is not None else "length(CAST(note AS BLOB))"
            if _bounded_annotation(db, exchange_id, encoding, byte_length) is None:
                raise ValueError("The existing annotation is unavailable")
            db.set_authorizer(_annotation_authorizer)
            _write_annotation(db, exchange_id, annotation)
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
                raise AnnotationSaveUnconfirmed("The annotation checkpoint did not settle")
            settled = _project_signature(path, follow_symlinks=False)
            if settled[:2] != approved[:2]:
                raise AnnotationSaveUnconfirmed("The selected project changed after committing the annotation")
        fresh = closed_project_signature(path)
        if fresh != settled:
            raise AnnotationSaveUnconfirmed("The selected project changed after closing the annotation")
        return fresh
    except (*PROJECT_ERRORS, LookupError) as error:
        if committing:
            raise AnnotationSaveUnconfirmed("The annotation save could not be confirmed") from None
        _check_annotation_lock_error(error)
        raise


def _message_preview(row: sqlite3.Row, direction: str) -> HttpMessagePreview:
    data = row[f"{direction}_headers"]
    headers = None if data is None else tuple((str(name), str(value)) for name, value in json.loads(data))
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


def _history_filter(
    query: str, searchable: tuple[str, ...], limit: int, before_id: int | None,
    *, required: Sequence[str] = (), required_parameters: Sequence[int] = (),
) -> tuple[str, list[int | str]]:
    if not 1 <= limit <= HISTORY_PAGE_SIZE:
        raise ValueError(f"History limit must be between 1 and {HISTORY_PAGE_SIZE}")
    conditions = list(required)
    parameters: list[int | str] = list(required_parameters)
    if before_id is not None:
        conditions.append("id < ?")
        parameters.append(before_id)
    if query:
        matches = " OR ".join(f"instr({field}, ?)" for field in searchable)
        conditions.append(f"({matches})")
        parameters.extend([query.casefold()] * len(searchable))
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    parameters.append(limit)
    return where, parameters
