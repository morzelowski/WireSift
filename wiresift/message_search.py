"""Bounded literal search of stored HTTP message previews and notes."""

from collections.abc import Callable
from dataclasses import dataclass
from sqlite3 import DataError
from typing import TYPE_CHECKING

from .message_preview import visible_text
from .project import ProjectFormatError, SQLITE_INT_MAX

if TYPE_CHECKING:
    from .model import HttpMessagePreview
    from .project import Project


SEARCH_FIELDS = ("requestHeaders", "requestBody", "responseHeaders", "responseBody", "notes")
SEARCH_REQUEST_FIELDS = {"action", "query", "location", "caseSensitive", "scopeOnly"}
SEARCH_SCAN_LIMIT = 200
SEARCH_RESULT_LIMIT = 50
_QUERY_BYTES = 256


def _identifier(value: object) -> int:
    if (not isinstance(value, str) or not 1 <= len(value) <= 19 or not value.isascii()
            or not value.isdecimal() or value[0] == "0" or int(value) > SQLITE_INT_MAX):
        raise ValueError("Invalid message search cursor")
    return int(value)


@dataclass(frozen=True)
class MessageSearch:
    query: str
    location: str
    case_sensitive: bool
    scope_only: bool
    before: int | None

    @property
    def fields(self) -> tuple[str, ...]:
        return SEARCH_FIELDS if self.location == "all" else (self.location,)


def parse_search_request(command: dict, *, allow_private: bool = False) -> MessageSearch:
    optional = {"before", "_passphrase"} if allow_private else {"before"}
    if command.keys() - optional != SEARCH_REQUEST_FIELDS or command["action"] != "searchMessages":
        raise ValueError("Invalid message search request")
    query, location, case_sensitive, scope_only = (command[key] for key in ("query", "location", "caseSensitive", "scopeOnly"))
    if (not isinstance(query, str) or not 1 <= len(query) <= _QUERY_BYTES or "\0" in query or not query.strip()
            or len(query.encode("utf-8")) > _QUERY_BYTES or location not in ("all", *SEARCH_FIELDS)
            or type(case_sensitive) is not bool or type(scope_only) is not bool):
        raise ValueError("Invalid message search options")
    before = _identifier(command["before"]) if "before" in command else None
    return MessageSearch(query, location, case_sensitive, scope_only, before)


def _search_part(message: "HttpMessagePreview", kind: str, contains: Callable[[str], bool]) -> tuple[bool, bool]:
    if kind.endswith("Headers"):
        if message.headers is None:
            return False, True
        return any(contains(f"{name}: {value}") for name, value in message.headers), False
    if type(message.body_bytes) is not int or message.body_bytes < 0 or not isinstance(message.body, bytes):
        return False, True
    text = message.body.decode("utf-8", errors="surrogateescape")
    return contains(text), message.body_bytes != len(message.body)


def search_messages(project: "Project", search: MessageSearch) -> dict:
    candidates = project.message_search_candidates(search.before, SEARCH_SCAN_LIMIT + 1, scope_only=search.scope_only)
    fields = search.fields
    include_headers = any(field.endswith("Headers") for field in fields)
    include_bodies = any(field.endswith("Body") for field in fields)
    needle = search.query if search.case_sensitive else search.query.casefold()

    def contains(text: str) -> bool:
        return needle in (text if search.case_sensitive else text.casefold())

    rows = []
    incomplete = scanned = 0
    for exchange_id, in_scope in candidates[:SEARCH_SCAN_LIMIT]:
        scanned += 1
        if not in_scope:
            continue
        try:
            exchange = project.get_exchange_preview(exchange_id, include_headers=include_headers, include_bodies=include_bodies)
        except (DataError, ValueError, TypeError, RecursionError):
            exchange = None
        if (exchange is None or not isinstance(exchange.method, str) or not isinstance(exchange.url, str)
                or type(exchange.status) is not int or not 100 <= exchange.status <= 599):
            incomplete += 1
            continue
        provenance_unknown = False
        try:
            provenance = project.har_provenance(exchange_id) if search.location != "notes" else None
        except ProjectFormatError:
            provenance, provenance_unknown = None, True
        matched_fields = []
        unavailable = not exchange.method or not exchange.url
        for field in fields:
            if field == "notes":
                try:
                    annotation = project.annotation_preview(exchange_id)
                except DataError:
                    annotation = None
                matched, partial = (False, True) if annotation is None else (contains(annotation.note), False)
            else:
                request = field.startswith("request")
                matched, partial = _search_part(exchange.request if request else exchange.response, field, contains)
                if provenance is not None:
                    partial |= provenance.request_incomplete if request else provenance.response_incomplete
                partial |= provenance_unknown
            if matched:
                matched_fields.append(field)
            unavailable |= partial
        incomplete += unavailable
        if matched_fields:
            rows.append({
                "id": str(exchange_id), "method": visible_text(exchange.method, multiline=False)[:80],
                "url": visible_text(exchange.url, multiline=False)[:1024], "status": exchange.status,
                "fields": matched_fields,
            })
            if len(rows) == SEARCH_RESULT_LIMIT:
                break
    next_before = str(candidates[scanned - 1][0]) if 0 < scanned < len(candidates) else None
    return {"ok": True, "rows": rows, "nextBefore": next_before, "scanned": scanned, "incomplete": incomplete}


def valid_search_reply(reply: dict, search: MessageSearch) -> bool:
    if reply.keys() != {"ok", "rows", "nextBefore", "scanned", "incomplete"} or reply["ok"] is not True:
        return False
    rows, cursor, scanned, incomplete = (reply[key] for key in ("rows", "nextBefore", "scanned", "incomplete"))
    if (type(scanned) is not int or not 0 <= scanned <= SEARCH_SCAN_LIMIT or type(incomplete) is not int
            or not 0 <= incomplete <= scanned or not isinstance(rows, list) or len(rows) > min(scanned, SEARCH_RESULT_LIMIT)):
        return False
    allowed_fields = search.fields
    previous = search.before
    try:
        for row in rows:
            if not isinstance(row, dict) or row.keys() != {"id", "method", "url", "status", "fields"}:
                return False
            exchange_id = _identifier(row["id"])
            fields = row["fields"]
            if ((previous is not None and exchange_id >= previous)
                    or not isinstance(row["method"], str) or len(row["method"]) > 80
                    or not isinstance(row["url"], str) or len(row["url"]) > 1024
                    or type(row["status"]) is not int or not 100 <= row["status"] <= 599
                    or not isinstance(fields, list) or not 1 <= len(fields) <= len(allowed_fields)
                    or any(field not in allowed_fields or field in fields[:index] for index, field in enumerate(fields))):
                return False
            row["method"].encode("utf-8")
            row["url"].encode("utf-8")
            previous = exchange_id
        if cursor is not None:
            before = _identifier(cursor)
            return (scanned == SEARCH_SCAN_LIMIT or len(rows) == SEARCH_RESULT_LIMIT) and (
                (search.before is None or before < search.before) and (previous is None or before <= previous)
            )
    except ValueError:
        return False
    return True
