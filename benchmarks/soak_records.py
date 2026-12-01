"""Reconcile completed synthetic loopback requests with the desktop's saved HTTP rows."""

import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from .run import TARGETS


_MAX_PLANNED = TARGETS["soak_hours"] * 3600 * TARGETS["soak_requests_per_second"]


def reconcile(
    path: Path, *, planned: int, was_successful: Callable[[int], bool], completed: int, origin_port: int,
) -> dict[str, int]:
    """Count missing and unexpected requests using one bit per planned request ID."""
    if type(planned) is not int or not 0 <= planned <= _MAX_PLANNED:
        raise ValueError("Planned requests must fit within the registered soak")
    if type(completed) is not int or not 0 <= completed <= planned:
        raise ValueError("Completed requests must be between zero and the planned total")
    if type(origin_port) is not int or not 1 <= origin_port <= 65535:
        raise ValueError("Fixture origin must have a valid port")

    prefix = f"http://127.0.0.1:{origin_port}/bench/soak/".encode("ascii")
    digit_limit = len(str(max(0, planned - 1)))
    seen = bytearray((planned + 7) // 8)
    persisted = duplicates = matched_success = without_success = unrecognized = 0
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as database:
        database.execute("PRAGMA query_only = ON")
        database.execute("PRAGMA trusted_schema = OFF")
        encoding = database.execute("PRAGMA encoding").fetchone()[0]
        database.text_factory = bytes
        encoded_width = 1 if encoding == "UTF-8" else 2
        rows = database.execute(
            """
            SELECT CASE WHEN method COLLATE BINARY = 'POST' AND typeof(status) = 'integer' AND status = 200
                             AND typeof(url) = 'text' AND length(CAST(url AS BLOB)) <= ?
                        THEN url END
            FROM exchanges
            """,
            ((len(prefix) + digit_limit) * encoded_width,),
        )
        for (url,) in rows:
            request_id = _request_id(url, prefix, digit_limit, planned)
            if request_id is None:
                unrecognized += 1
                continue
            persisted += 1
            byte_index, bit = divmod(request_id, 8)
            mask = 1 << bit
            if seen[byte_index] & mask:
                duplicates += 1
                continue
            seen[byte_index] |= mask
            if was_successful(request_id):
                matched_success += 1
            else:
                without_success += 1

    missing = completed - matched_success
    if not 0 <= missing <= planned - matched_success - without_success:
        raise ValueError("Completion count conflicts with the observed outcomes")
    return {
        "persisted_measured_rows": persisted,
        "persisted_duplicates": duplicates,
        "successful_unpersisted": missing,
        "persisted_without_success": without_success,
        "unrecognized_rows": unrecognized,
    }


def _request_id(url: bytes | None, prefix: bytes, digit_limit: int, planned: int) -> int | None:
    if url is None or not url.startswith(prefix):
        return None
    suffix = url[len(prefix):]
    if len(suffix) > digit_limit or not suffix.isdigit() or (len(suffix) > 1 and suffix.startswith(b"0")):
        return None
    number = int(suffix)
    return number if number < planned else None
