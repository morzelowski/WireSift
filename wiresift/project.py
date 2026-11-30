import json
import os
import sqlite3
from pathlib import Path

from .model import Exchange, HistoryRow

APPLICATION_ID = 0x57534946  # WSIF
SCHEMA_VERSION = 1
HISTORY_PAGE_SIZE = 500

_EXCHANGE_COLUMNS = """
    started_ns, duration_ns, method, url, status, request_headers, response_headers,
    request_preview, response_preview, request_bytes, response_bytes
"""


class ProjectFormatError(ValueError):
    """The file does not use a supported WireSift project format."""


class Project:
    """A thread-owned connection to a persistent capture project."""

    def __init__(self, path: Path, *, create: bool = True) -> None:
        path = Path(path).absolute()
        created = False
        if create:
            try:
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(descriptor)
                created = True

        self._db = sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True, timeout=1.0)
        try:
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA trusted_schema = OFF")
            if created:
                self._initialize()
            else:
                self._validate()
            journal_mode = self._db.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if journal_mode != "wal":
                raise sqlite3.OperationalError("Could not enable the project write-ahead log")
            self._db.execute("PRAGMA synchronous = FULL")
            self._db.create_function("casefold", 1, str.casefold, deterministic=True)
        except BaseException:
            self._db.close()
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
            self._db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _validate(self) -> None:
        application_id = self._db.execute("PRAGMA application_id").fetchone()[0]
        if application_id != APPLICATION_ID:
            raise ProjectFormatError("The selected file is not a WireSift project")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            raise ProjectFormatError(f"Unsupported WireSift project version {version}")
        self._db.execute(f"SELECT id, {_EXCHANGE_COLUMNS} FROM exchanges LIMIT 0")

    def append(self, exchange: Exchange) -> int:
        values = (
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
        )
        with self._db:
            cursor = self._db.execute(
                f"INSERT INTO exchanges ({_EXCHANGE_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                values,
            )
            return cursor.lastrowid

    def history(
        self, query: str = "", *, limit: int = HISTORY_PAGE_SIZE, before_id: int | None = None
    ) -> list[HistoryRow]:
        if not 1 <= limit <= HISTORY_PAGE_SIZE:
            raise ValueError(f"History limit must be between 1 and {HISTORY_PAGE_SIZE}")
        conditions = []
        parameters = []
        if before_id is not None:
            conditions.append("id < ?")
            parameters.append(before_id)
        if query:
            conditions.append("""(
                instr(casefold(method), ?) OR instr(casefold(url), ?) OR instr(CAST(status AS TEXT), ?)
            )""")
            parameters.extend([query.casefold()] * 3)
        where = "WHERE " + " AND ".join(conditions) if conditions else ""
        parameters.append(limit)
        rows = self._db.execute(
            f"""
            SELECT id, started_ns, method, url, status, duration_ns
            FROM exchanges {where} ORDER BY id DESC LIMIT ?
            """,
            parameters,
        )
        return [HistoryRow(*row) for row in rows]

    def get(self, exchange_id: int) -> Exchange | None:
        row = self._db.execute(
            f"SELECT {_EXCHANGE_COLUMNS} FROM exchanges WHERE id = ?", (exchange_id,)
        ).fetchone()
        if row is None:
            return None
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
        )

    def close(self) -> None:
        self._db.close()
