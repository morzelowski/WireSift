"""Read and redact a bounded window of authorized HTTP history."""

from contextlib import contextmanager
from pathlib import Path
from time import monotonic

from .model import HTTP_METHODS
from .project import (
    ProjectBusyError, ProjectChangedError, ProjectFormatError, _configure_project_encryption,
    _project_backend, _project_version, closed_project_signature,
)

MAX_RESULTS = 25
_WINDOW_SIZE = 10_000
_SQLITE_INT_MAX = 2**63 - 1
_READ_TIMEOUT = 0.5
_FIELDS = ("id", "method", "status", "duration_ns", "request_bytes", "response_bytes")
_FIELD_TYPES = {name: "TEXT" if name == "method" else "INTEGER" for name in _FIELDS}
_SELECT = f"SELECT {', '.join(_FIELDS)} FROM main.exchanges"
_METHOD_PARAMETERS = ", ".join("?" for _ in HTTP_METHODS)


@contextmanager
def _read_budget(db):
    deadline = monotonic() + _READ_TIMEOUT
    db.set_progress_handler(lambda: monotonic() >= deadline, 1_000)
    try:
        yield
    finally:
        db.set_progress_handler(None, 0)


def _validate_history_table(db) -> None:
    table = db.execute("PRAGMA main.table_list('exchanges')").fetchone()
    columns = db.execute("PRAGMA main.table_xinfo('exchanges')").fetchall()
    stored = {column[1]: column[2] for column in columns if column[6] == 0}
    keys = [column[1] for column in columns if column[5]]
    separate_key = any(index[3] == "pk" for index in db.execute("PRAGMA main.index_list('exchanges')"))
    if (table is None or table[2] != "table" or table[4] != 0 or keys != ["id"] or separate_key
            or any(stored.get(name) != expected for name, expected in _FIELD_TYPES.items())):
        raise ProjectFormatError("The project does not have a supported HTTP history table")


class ProjectHistoryReader:
    """Thread-owned reader of the HTTP ID window committed when it opens."""

    def __init__(self, path: Path, *, password: str | None = None, prefer_closed_snapshot: bool = False):
        self._path = Path(path).absolute()
        self._snapshot_signature = None
        if prefer_closed_snapshot:
            try:
                self._snapshot_signature = closed_project_signature(self._path)
            except ProjectBusyError:
                # The ordinary WAL reader includes commits that are not in the primary file yet.
                pass
        backend, phrase = _project_backend(self._path, password)
        options = "mode=ro&immutable=1" if self._snapshot_signature is not None else "mode=ro"
        self._db = backend.connect(f"{self._path.as_uri()}?{options}", uri=True, timeout=_READ_TIMEOUT)
        try:
            self._verify_closed_snapshot()
            self._db.execute("PRAGMA trusted_schema = OFF")
            self._db.execute("PRAGMA query_only = ON")
            with _read_budget(self._db):
                if phrase is not None:
                    _configure_project_encryption(self._db, backend, phrase, created=False)
                _project_version(self._db)
                _validate_history_table(self._db)
                (latest_id,) = self._db.execute("SELECT MAX(id) FROM main.exchanges WHERE id > 0").fetchone()
                if latest_id is not None and type(latest_id) is not int:
                    raise ProjectFormatError("The project HTTP history has an invalid row ID")
                self._highest_id = latest_id or 0
            self._verify_closed_snapshot()
            self._lowest_id = max(1, self._highest_id - _WINDOW_SIZE + 1)
        except BaseException:
            self._db.close()
            raise

    def _verify_closed_snapshot(self) -> None:
        if self._snapshot_signature is None:
            return
        try:
            current = closed_project_signature(self._path)
        except OSError:
            raise ProjectChangedError("The approved project snapshot changed") from None
        if current != self._snapshot_signature:
            raise ProjectChangedError("The approved project snapshot changed")

    def search(
        self, *, method: str | None = None, status: int | None = None,
        before_id: int | None = None, limit: int = MAX_RESULTS,
    ) -> dict:
        if method is not None and (type(method) is not str or method not in HTTP_METHODS):
            raise ValueError("Invalid HTTP method")
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ValueError("Invalid HTTP status")
        if before_id is not None and (type(before_id) is not int or not 1 <= before_id <= _SQLITE_INT_MAX):
            raise ValueError("Invalid history cursor")
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            raise ValueError("Invalid history limit")

        self._verify_closed_snapshot()
        upper = self._highest_id if before_id is None else min(self._highest_id, before_id - 1)
        # SQLite's INTEGER affinity permits text. Require integer storage for each numeric output.
        conditions = [
            "id BETWEEN ? AND ?",
            "typeof(status) = 'integer' AND status BETWEEN 100 AND 599",
            "typeof(duration_ns) = 'integer' AND duration_ns >= 0",
            "typeof(request_bytes) = 'integer' AND request_bytes >= 0",
            "typeof(response_bytes) = 'integer' AND response_bytes >= 0",
        ]
        parameters: list[int | str] = [self._lowest_id, upper]
        if method is None:
            conditions.append(f"method COLLATE BINARY IN ({_METHOD_PARAMETERS})")
            parameters.extend(HTTP_METHODS)
        else:
            conditions.append("method COLLATE BINARY = ?")
            parameters.append(method)
        if status is not None:
            conditions.append("status = ?")
            parameters.append(status)
        parameters.append(limit + 1)
        with _read_budget(self._db):
            self._db.execute("BEGIN")
            try:
                _validate_history_table(self._db)
                rows = self._db.execute(
                    f"{_SELECT} WHERE {' AND '.join(conditions)} ORDER BY id DESC LIMIT ?", parameters,
                ).fetchall()
            finally:
                self._db.rollback()
        self._verify_closed_snapshot()
        return {
            "rows": [dict(zip(_FIELDS, row, strict=True)) for row in rows[:limit]],
            "next_before_id": rows[limit - 1][0] if len(rows) > limit else None,
        }

    def close(self) -> None:
        self._db.close()
