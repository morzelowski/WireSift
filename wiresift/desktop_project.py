"""Operate on a project explicitly chosen in a native desktop dialog."""

from base64 import b64decode, b64encode
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from email.message import Message
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Timer
from time import monotonic
from urllib.parse import unquote_plus, urlsplit

from .ca_store import ca_status, ensure_ca
from .har_import import HAR_ENTRY_LIMIT, HAR_SOURCE_PATH_BYTES, HarInvalid, HarLimit, HarSourceChanged, read_har
from .http_evidence import evidence_document, har_evidence_document
from .listener_settings import (
    DnsOverride, InvalidListenerSettings, NetworkSettings, NEW_PROJECT_LISTENER_SETTINGS,
    _upstream_host, listener_network_settings, selected_upstream,
)
from .message_preview import inline_http_message_text, visible_text
from .message_search import parse_search_request, search_messages
from .model import Annotation, HttpExchangePreview, HttpMessagePreview, SavedHistoryFilter
from .openapi_inventory import (
    OPENAPI_SOURCE_PATH_BYTES, OPENAPI_SUFFIXES, ApiInvalid, ApiLimit, ApiOriginInvalid, ApiSourceChanged,
    compare_openapi,
)
from .passive_review import REVIEW_RULES, review_report_document, review_responses
from .project import (
    ENCRYPTED_PROJECT_SUFFIX, HISTORY_FILTER_NAME_LIMIT, HISTORY_FILTER_QUERY_LIMIT, HISTORY_SOURCES,
    ORGANIZER_DOCUMENT_LIMIT, ORGANIZER_PREVIEW_FIELDS, PROJECT_ERRORS,
    AnnotationSaveUnconfirmed, HarImportUnconfirmed, HistoryFilterConflict, HistoryFilterLimit,
    HistoryFilterSaveUnconfirmed, InvalidOrganizer, ListenerSettingsSaveUnconfirmed,
    InvalidWorkbenchSnapshot, OrganizerSaveUnconfirmed, Project, ProjectBusyError, ProjectChangedError,
    ProjectEncryptionUnavailable, ProjectFormatError, ProjectUnlockError, ScopeSaveUnconfirmed, WorkbenchSaveUnconfirmed,
    closed_project_signature, decode_organizer_document, delete_closed_history_filter,
    save_closed_annotation, save_closed_har_import, save_closed_history_filter, save_closed_listener_settings, save_closed_organizer,
    save_closed_scope, save_closed_workbench, valid_annotation_note,
)
from .project_copy import ProjectCopyCancelled, create_encrypted_copy
from .project_file import ProjectPublishDurabilityError, publish_project, require_unused_project_path
from .report_file import ReportPublicationUnconfirmed, write_report
from .resource_map import InvalidProjectScope, history_address
from .resource_report import parse_resource_report_request, resource_report_preview
from .resource_summary import parse_resource_summary_request, summarize_resources

_PAGE_SIZE = 50
_COMMAND_BYTES = 8192
_EXTENDED_COMMAND_BYTES = 32768
_REPLAY_LIVE_COMMAND_BYTES = 48 * 1024
_PASSPHRASE_BYTES = 1024
_REPLY_BYTES = 512 * 1024
_PROJECT_DIAGNOSTIC_REPLY_LIMIT = 512
_LARGE_DOCUMENT_FRAME_BYTES = 9 * 1024 * 1024
_WORKBENCH_SAVE_MODE = "--desktop-project-workbench-save"
_SCOPE_FRAME_BYTES = 256 * 1024
_HISTORY_FILTER_FRAME_BYTES = 1024 * 1024
_SCOPE_SAVE_MODE = "--desktop-project-scope-save"
_LISTENER_SETTINGS_SAVE_MODE = "--desktop-project-listener-settings-save"
_ORGANIZER_SAVE_MODE = "--desktop-project-organizer-save"
_EVIDENCE_SAVE_MODE = "--desktop-project-evidence-save"
_ENCRYPTED_COPY_MODE = "--desktop-project-encrypted-copy"
_HAR_IMPORT_MODE = "--desktop-project-har-import"
_HISTORY_FILTER_MODE = "--desktop-project-history-filter"
_CA_ENSURE_MODE = "--desktop-project-ca-ensure"
_CA_EXPORT_MODE = "--desktop-project-ca-export"
_SHA256_DIGEST = re.compile(r"[0-9a-f]{64}")
_EXPORT_PATH_BYTES = 8192
_REVIEW_REPORT_FIELDS = {"action", "scopeOnly", "rule", "exchangeId"}
_SQLITE_ID_MAX = 2**63 - 1
_JS_INTEGER_MAX = 2**53 - 1
_HEADER_COUNT = 20
_HEADER_VALUE_LENGTH = 512
_BODY_BYTES = 4096
_BODY_FRAME_BYTES = 32 * 1024
_RENDERED_TEXT = 16000
_DETAIL_ROWS = 32
_DETAIL_TEXT_CHARS = 256
_DETAIL_HEADER_SCAN = 64
_DETAIL_COOKIE_CHARS = 4096
_DETAIL_COOKIE_ATTRIBUTES = 12
_DETAIL_URL_CHARS = 8192
_DETAIL_FRAME_BYTES = 64 * 1024
_DETAIL_GROUPS = ("query", "form", "requestCookies", "responseCookies")
_BAD_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_DETAIL_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HTTP_TOKEN = re.compile(r"[a-zA-Z0-9!#$%&'*+\-.^_`|~]+")
_FORM_MEDIA_TYPE = "application/x-www-form-urlencoded"
_REPLAY_TIMEOUT = 15.0
_REPLAY_PATH = re.compile(r"/[!-~]{0,2047}")
_REPLAY_TYPE = re.compile(r"[ -~]{0,256}")
_REPLAY_HEADER_LIMIT = 64
_REPLAY_HEADER_BYTES = 16 * 1024


def _clip(text: object, limit: int) -> str:
    if not isinstance(text, str):
        return ""
    return text if len(text) <= limit else text[:limit] + "…"


def _id(value: object) -> int:
    if not isinstance(value, str) or not 1 <= len(value) <= 19 or not value.isascii() or not value.isdecimal():
        raise ValueError("Invalid exchange ID")
    parsed = int(value)
    if not 1 <= parsed <= _SQLITE_ID_MAX or str(parsed) != value:
        raise ValueError("Invalid exchange ID")
    return parsed


def _history_request(command: dict) -> tuple[str, int | None, int | None, int | None]:
    query = command.get("query", "")
    cursor = command.get("before")
    after = command.get("after")
    through = command.get("through")
    if not isinstance(query, str) or len(query) > HISTORY_FILTER_QUERY_LIMIT or "\0" in query:
        raise ValueError("Invalid history search")
    if cursor is not None and after is not None:
        raise ValueError("History cursors cannot be combined")
    query.encode("utf-8")
    return (query, None if cursor is None else _id(cursor),
            None if after is None else _id(after), None if through is None else _id(through))


def _scope_only(command: dict) -> bool:
    scope_only = command.get("scopeOnly", False)
    if type(scope_only) is not bool:
        raise ValueError("Invalid project scope filter")
    return scope_only


def _history_selectors(command: dict) -> tuple[int | None, bool, str | None]:
    status_class = command.get("statusClass")
    bookmarked = command.get("bookmarkedOnly", False)
    source = command.get("source")
    if status_class is not None and (type(status_class) is not int or not 1 <= status_class <= 5):
        raise ValueError("Invalid history status class")
    if type(bookmarked) is not bool:
        raise ValueError("Invalid history bookmark filter")
    if "source" in command and source not in HISTORY_SOURCES:
        raise ValueError("Invalid history source filter")
    return status_class, bookmarked, source


def _count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= _JS_INTEGER_MAX else None


def _passphrase(value: object) -> str:
    if isinstance(value, str) and 1 <= len(value) <= _PASSPHRASE_BYTES and "\0" not in value:
        try:
            if len(value.encode("utf-8")) <= _PASSPHRASE_BYTES:
                return value
        except UnicodeEncodeError:
            pass
    raise ProjectUnlockError("A valid preview passphrase is required")


def _history(
    project: Project, path: Path, query: str, before: int | None, *, after: int | None = None,
    through: int | None = None, scope_only: bool = False,
    status_class: int | None = None, bookmarked_only: bool = False, source: str | None = None,
) -> dict:
    rows = project.history(
        query, before_id=before, after_id=after, through_id=through, limit=_PAGE_SIZE + 1, scope_only=scope_only,
        status_class=status_class, bookmarked_only=bookmarked_only, source=source,
    )
    visible = []
    page = rows[:_PAGE_SIZE]
    if after is not None:
        page = list(reversed(page))
    imported = project.har_imported_history_flags([row.id for row in page])
    for row in page:
        if type(row.status) is not int or not 100 <= row.status <= 599:
            continue
        host, target, _ = history_address(row.url, limit=1024)
        duration_known, size_known = imported.get(row.id, (True, True))
        duration = _count(row.duration_ns) if duration_known else None
        started = ""
        if type(row.started_ns) is int and 0 <= row.started_ns <= _SQLITE_ID_MAX:
            started = datetime.fromtimestamp(row.started_ns / 1e9, timezone.utc).isoformat(timespec="milliseconds")
        record = {
            "id": str(row.id), "method": visible_text(_clip(row.method, 80), multiline=False),
            "host": host, "path": target, "status": row.status,
            "bodyBytes": _count(row.response_bytes) if size_known else None,
            "durationMs": None if duration is None else duration / 1e6,
            "startedAt": started, "bookmarked": row.bookmarked,
            "source": "har" if row.id in imported else "recorded",
        }
        visible.append(record)
    next_before = str(rows[_PAGE_SIZE - 1].id) if after is None and len(rows) > _PAGE_SIZE else None
    return {"ok": True, "project": visible_text(path.name, multiline=False), "rows": visible, "nextBefore": next_before}


def _resources(project: Project, path: Path, before: int | None, *, scope_only: bool = False) -> dict:
    page = project.http_resource_page(before_id=before, scope_only=scope_only)
    imported = project.har_imported_duration_flags([observation.exchange_id for observation in page.observations])
    rows = []
    reply = {
        "ok": True, "project": visible_text(path.name, multiline=False), "rows": rows,
        "nextBefore": None if page.next_before_id is None else str(page.next_before_id),
        "omittedCount": page.omitted_count + len(page.observations),
    }
    # Reserve room for the original cursor, the maximum omitted count and the terminating newline.
    remaining = _REPLY_BYTES - len(_encode_reply(reply)) - 1
    for observation in page.observations:
        # A display escape or truncation would change the resource grouping key.
        if not observation.path.isprintable():
            continue
        row = {
            "id": str(observation.exchange_id), "method": observation.method, "origin": observation.origin.label,
            "host": observation.origin.host, "path": observation.path, "status": observation.status,
            "bodyBytes": None, "durationMs": None, "startedAt": "", "bookmarked": False,
        }
        if observation.exchange_id in imported:
            row["source"] = "har"
        size = len(_encode_reply(row)) + (1 if rows else 0)  # Delimiter between adjacent rows.
        if size <= remaining:
            rows.append(row)
            remaining -= size
            reply["omittedCount"] -= 1
    return reply


def _bounded_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple(
        (_clip(name, 128), _clip(value, _HEADER_VALUE_LENGTH)) for name, value in headers[:_HEADER_COUNT]
    )


def _visible_headers(headers: tuple[tuple[str, str], ...]) -> list[dict[str, str]]:
    return [
        {"name": visible_text(name, multiline=False), "value": visible_text(value, multiline=False)}
        for name, value in headers
    ]


def _message(first_line: str, preview: HttpMessagePreview) -> dict:
    headers = _bounded_headers(preview.headers or ())
    body = preview.body[:_BODY_BYTES]
    display = HttpMessagePreview(headers, body, preview.body_bytes)
    result = {}
    clipped = False
    for mode in ("pretty", "raw", "hex"):
        text = visible_text(inline_http_message_text(first_line, display, mode, lambda _key: ""))
        clipped |= len(text) > _RENDERED_TEXT
        result[mode] = _clip(text, _RENDERED_TEXT)
    headers_truncated = headers != (preview.headers or ()) or any(
        visible_text(name, multiline=False) != name or visible_text(value, multiline=False) != value
        for name, value in headers
    )
    return {
        **result,
        "headers": _visible_headers(headers),
        "headersOmitted": preview.headers is None,
        "headersTruncated": headers_truncated,
        "previewTruncated": clipped or preview.body_bytes > len(body) or headers_truncated,
        "bodyBytes": _count(preview.body_bytes),
        "bodyPreviewBytes": len(body),
        "bodyBase64": b64encode(body).decode("ascii"),
    }


def _detail_group(state: str = "parsed", *, rows: list[dict] | None = None, truncated: bool = False) -> dict:
    return {"state": state, "rows": [] if rows is None else rows, "truncated": truncated}


def _detail_row(raw_name: str, raw_value: str | None, name: str, value: str | None, decode: str) -> tuple[dict, bool]:
    row: dict = {"decode": decode}
    truncated = False
    for key, text in (("rawName", raw_name), ("rawValue", raw_value), ("name", name), ("value", value)):
        if text is None:
            row[key] = None
            continue
        display = visible_text(text, multiline=False)
        row[key] = _clip(display, _DETAIL_TEXT_CHARS)
        truncated |= len(display) > _DETAIL_TEXT_CHARS
    return row, truncated


def _decode_parameter(raw: str, encoding: str) -> tuple[str, bool]:
    if _BAD_PERCENT_ESCAPE.search(raw):
        return raw, False
    try:
        return unquote_plus(raw, encoding=encoding, errors="strict"), True
    except UnicodeError:
        return raw, False


def _parameters(text: str, encoding: str = "utf-8") -> dict:
    rows = []
    truncated = False
    for segment in filter(None, text.split("&")):
        if len(rows) == _DETAIL_ROWS:
            truncated = True
            break
        raw_name, separator, raw_value = segment.partition("=")
        name, valid_name = _decode_parameter(raw_name, encoding)
        value, valid_value = _decode_parameter(raw_value, encoding)
        decode = "invalid" if not valid_name or not valid_value else "raw"
        if decode == "raw" and (name != raw_name or value != raw_value):
            decode = "decoded"
        row, clipped = _detail_row(raw_name, raw_value if separator else None, name, value if separator else None, decode)
        rows.append(row)
        truncated |= clipped
    return _detail_group(rows=rows, truncated=truncated)


def _recorded_request_target(exchange: HttpExchangePreview, method: str) -> tuple[dict, dict]:
    target = exchange.url
    incomplete = exchange.url_truncated or isinstance(target, str) and len(target) > _DETAIL_URL_CHARS
    attributes = {"method": method, "scheme": None, "path": None, "httpVersion": None,
                  "truncated": incomplete or exchange.summary_truncated or len(exchange.method) > 80}
    if incomplete:
        return attributes, _detail_group("incomplete", truncated=True)
    if not isinstance(target, str) or not target or " " in target or _DETAIL_CONTROLS.search(target):
        return attributes, _detail_group("unavailable")
    try:
        parts = urlsplit(target)
        absolute = parts.scheme in ("http", "https") and bool(parts.hostname) and parts.port != 0
        origin_form = not (parts.scheme or parts.netloc) and target.startswith("/") and not target.startswith("//")
        if not (absolute or origin_form or target == "*"):
            return attributes, _detail_group("unavailable")
    except ValueError:
        return attributes, _detail_group("unavailable")
    path = visible_text(parts.path or "/", multiline=False)
    attributes.update(scheme=parts.scheme if absolute else None, path=_clip(path, 1024))
    attributes["truncated"] |= len(path) > 1024
    return attributes, _parameters(parts.query)


def _header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    return [value for key, value in headers if key.casefold() == name]


def _form_parameters(request: HttpMessagePreview) -> dict:
    headers = request.headers
    if headers is None:
        return _detail_group("unavailable")
    if len(headers) > _DETAIL_HEADER_SCAN:
        return _detail_group("unavailable", truncated=True)
    media_types = _header_values(headers, "content-type")
    media_names = {value.partition(";")[0].strip(" \t").casefold() for value in media_types}
    if _FORM_MEDIA_TYPE not in media_names:
        return _detail_group("unsupported" if "multipart/form-data" in media_names else "not_form")
    if (len(media_types) != 1 or len(media_types[0]) > _DETAIL_COOKIE_CHARS
            or _DETAIL_CONTROLS.search(media_types[0].replace("\t", ""))):
        return _detail_group("unsupported")
    encodings = _header_values(headers, "content-encoding") + _header_values(headers, "transfer-encoding")
    if any(value.strip(" \t").casefold() != "identity" for value in encodings):
        return _detail_group("unsupported")
    body = request.body
    lengths = _header_values(headers, "content-length")
    if (len(body) != request.body_bytes or len(body) > _BODY_BYTES
            or any(len(number) > 20 or not number.isascii() or not number.isdecimal() or int(number) != len(body)
                   for number in (length.strip(" \t") for length in lengths))):
        return _detail_group("incomplete", truncated=True)
    mime = Message()
    mime["Content-Type"] = media_types[0]
    charset = [value for key, value in mime.get_params(failobj=[])[1:] if key.casefold() == "charset"]
    encoding = charset[0].casefold() if len(charset) == 1 and isinstance(charset[0], str) else "utf-8"
    if (charset and (len(charset) != 1 or not isinstance(charset[0], str))
            or encoding not in ("utf-8", "utf8", "us-ascii", "ascii")):
        return _detail_group("unsupported")
    try:
        return _parameters(body.decode(encoding), encoding)
    except UnicodeDecodeError:
        return _detail_group("unsupported")


def _request_parameter_groups(exchange: HttpExchangePreview) -> tuple[dict, dict]:
    _, query = _recorded_request_target(exchange, exchange.method)
    return query, _form_parameters(exchange.request)


def _cookie_segments(value: str) -> tuple[list[str], bool]:
    fields = []
    start = 0
    quoted = escaped = False
    for index, character in enumerate(value[:_DETAIL_COOKIE_CHARS]):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == ";" and not quoted:
            fields.append(value[start:index])
            start = index + 1
    truncated = len(value) > _DETAIL_COOKIE_CHARS
    if not truncated:
        fields.append(value[start:])
    return [field for field in fields if field.strip(" \t")], truncated


def _cookie_pair(segment: str, *, flag_allowed: bool = False) -> tuple[dict, bool]:
    raw_name, separator, raw_value = segment.partition("=")
    name = raw_name.strip(" \t")
    value = raw_value.strip(" \t") if separator else None
    decode = "raw"
    if _HTTP_TOKEN.fullmatch(name) is None or not (separator or flag_allowed):
        decode = "invalid"
    if value is not None and _DETAIL_CONTROLS.search(value):
        decode = "invalid"
    if decode == "raw" and value is not None and '"' in value:
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
            decode = "quoted"
        else:
            decode = "invalid"
    return _detail_row(raw_name, raw_value if separator else None, name, value, decode)


def _cookies(preview: HttpMessagePreview, *, response: bool = False) -> dict:
    headers = preview.headers
    if headers is None:
        return _detail_group("unavailable")
    rows = []
    truncated = len(headers) > _DETAIL_HEADER_SCAN
    for value in _header_values(headers[:_DETAIL_HEADER_SCAN], "set-cookie" if response else "cookie"):
        segments, clipped = _cookie_segments(value)
        truncated |= clipped
        if response and segments:
            row, clipped = _cookie_pair(segments[0])
            truncated |= clipped or len(segments) > _DETAIL_COOKIE_ATTRIBUTES + 1
            row["attributes"] = []
            for segment in segments[1:_DETAIL_COOKIE_ATTRIBUTES + 1]:
                attribute, clipped = _cookie_pair(segment, flag_allowed=True)
                row["attributes"].append(attribute)
                truncated |= clipped
            if len(rows) == _DETAIL_ROWS:
                truncated = True
                break
            rows.append(row)
        elif not response:
            available = _DETAIL_ROWS - len(rows)
            truncated |= len(segments) > available
            for segment in segments[:available]:
                row, clipped = _cookie_pair(segment)
                rows.append(row)
                truncated |= clipped
    return _detail_group(rows=rows, truncated=truncated)


def _attach_http_details(reply: dict, exchange: HttpExchangePreview, method: str, provenance: dict | None) -> None:
    # Keep the existing selected-message fields in the frame even when its previews use most of the allowance.
    budget = min(_DETAIL_FRAME_BYTES, _REPLY_BYTES - len(_encode_reply(reply)) - len(b',"details":') - 1)
    if budget <= 0:
        return
    attributes, query = _recorded_request_target(exchange, method)
    required = {"attributes": attributes}
    form = _form_parameters(exchange.request)
    if provenance is not None:
        required["provenance"] = provenance
        if provenance["requestIncomplete"] and form["state"] == "parsed":
            form = _detail_group("incomplete", truncated=True)
    details = {
        **required,
        "query": query,
        "form": form,
        "requestCookies": _cookies(exchange.request),
        "responseCookies": _cookies(exchange.response, response=True),
    }
    if len(_encode_reply(details)) <= budget:
        reply["details"] = details
        return
    fitted = dict(required)
    for name in _DETAIL_GROUPS:
        group = details[name]
        fitted[name] = _detail_group(group["state"], truncated=group["truncated"] or bool(group["rows"]))
    available = budget - len(_encode_reply(fitted))
    if available < 0:
        return
    # Reserve one byte per group in case a truncation flag changes from true to false.
    available = max(0, available - len(_DETAIL_GROUPS))
    for index, name in enumerate(_DETAIL_GROUPS):
        group = details[name]
        rows = fitted[name]["rows"]
        allowance = available // (len(_DETAIL_GROUPS) - index)
        for row in group["rows"]:
            size = len(_encode_reply(row)) + bool(rows)
            if size > allowance:
                break
            rows.append(row)
            available -= size
            allowance -= size
        fitted[name]["truncated"] = group["truncated"] or len(rows) < len(group["rows"])
    reply["details"] = fitted


def _selected_exchange(project: Project, exchange_id: int, *, include_details: bool = True) -> dict:
    exchange = project.get_exchange_preview(exchange_id)
    if exchange is None:
        return {"ok": False, "error": "not_found"}
    method = _clip(exchange.method, 80)
    url = _clip(exchange.url, 1024)
    line_truncated = exchange.summary_truncated or method != exchange.method or url != exchange.url
    method = visible_text(method, multiline=False)
    url = visible_text(url, multiline=False)
    if type(exchange.status) is not int or not 100 <= exchange.status <= 599:
        return {"ok": False, "error": "project_read_failed"}
    annotation = project.annotation_preview(exchange_id)
    request = _message(f"{method} {url}", exchange.request)
    request_state = project.get_exchange_body_chunk(exchange_id, "request", 0, 1)
    response_state = project.get_exchange_body_chunk(exchange_id, "response", 0, 1)
    assert request_state is not None and response_state is not None
    request["bodyAvailableBytes"] = _count(request_state.available_bytes)
    request["bodyComplete"] = request_state.complete
    request["previewTruncated"] |= line_truncated
    response = _message(f"HTTP {exchange.status}", exchange.response)
    response["bodyAvailableBytes"] = _count(response_state.available_bytes)
    response["bodyComplete"] = response_state.complete
    provenance = project.har_provenance(exchange_id)
    source = None
    if provenance is not None:
        request["previewTruncated"] |= provenance.request_incomplete
        response["previewTruncated"] |= provenance.response_incomplete
        request["archive"] = "partial" if provenance.request_incomplete else "available"
        response["archive"] = "partial" if provenance.response_incomplete else "available"
        source = {
            "source": "har", "name": provenance.source_name, "digest": provenance.source_digest,
            "index": provenance.source_index, "requestIncomplete": provenance.request_incomplete,
            "responseIncomplete": provenance.response_incomplete, "durationKnown": provenance.duration_known,
        }
    reply = {
        "ok": True, "id": str(exchange_id), "method": method, "url": url, "status": exchange.status,
        "request": request,
        "response": response,
        "annotation": None if annotation is None else {"note": annotation.note, "bookmarked": annotation.bookmarked},
    }
    if include_details:
        _attach_http_details(reply, exchange, method, source)
    return reply


def _message_chunk(project: Project, exchange_id: int, side: str, offset: int, limit: int) -> dict:
    try:
        chunk = project.get_exchange_body_chunk(exchange_id, side, offset, limit)
    except ValueError:
        return {"ok": False, "error": "invalid_request"}
    if chunk is None:
        return {"ok": False, "error": "not_found"}
    return {
        "ok": True, "id": str(exchange_id), "side": side, "offset": offset,
        "nextOffset": chunk.next_offset,
        "availableBytes": _count(chunk.available_bytes), "totalBytes": _count(chunk.total_bytes),
        "complete": chunk.complete,
        "bodyBase64": b64encode(chunk.data).decode("ascii"),
    }


def _message_head(project: Project, exchange_id: int, side: str) -> dict:
    head = project.get_exchange_message_head(exchange_id, side)
    if head is None:
        return {"ok": False, "error": "not_found"}
    first_line, headers, complete = head
    reply = {
        "ok": True, "id": str(exchange_id), "side": side,
        "firstLine": visible_text(first_line, multiline=False),
        "headers": [] if headers is None else _visible_headers(headers),
        "headComplete": complete,
    }
    if len(_encode_reply(reply)) + 1 > _REPLY_BYTES:
        # A pathological legacy head cannot be represented in the bounded desktop frame.
        reply.update(firstLine="", headers=[], headComplete=False)
    return reply


def _evidence_preview(project: Project, exchange_id: int, export_format: str) -> dict:
    metrics = project.get_exchange_metrics(exchange_id)
    if metrics is None:
        return {"ok": False, "error": "not_found"}
    document = har_evidence_document(metrics) if export_format == "har" else evidence_document(metrics)
    return {"ok": True, "id": str(exchange_id), "format": export_format, "document": document,
            "digest": sha256(document.encode("utf-8")).hexdigest()}


def _review_report_selection(command: dict) -> tuple[str | None, str | None]:
    rule, exchange_id = command["rule"], command["exchangeId"]
    if rule is not None and (not isinstance(rule, str) or rule not in REVIEW_RULES):
        raise ValueError("Invalid review report rule")
    if exchange_id is None:
        return rule, None
    if rule is None:
        raise ValueError("Selecting a finding requires a rule")
    return rule, str(_id(exchange_id))


def _review_report_preview(project: Project, *, scope_only: bool, rule: str | None,
                           exchange_id: str | None) -> dict:
    report = review_report_document(project, scope_only=scope_only, rule=rule, exchange_id=exchange_id)
    if report is None:
        return {"ok": False, "error": "evidence_changed"}
    document, count = report
    return {"ok": True, "document": document, "digest": sha256(document.encode("utf-8")).hexdigest(), "count": count}


def _har_source(value: object) -> Path:
    if not isinstance(value, str) or "\0" in value or len(value.encode("utf-8")) > HAR_SOURCE_PATH_BYTES:
        raise ValueError("Invalid archive path")
    path = Path(value)
    if not path.is_absolute() or path.suffix.casefold() != ".har":
        raise ValueError("Invalid archive path")
    return path


def _har_preview(path: Path) -> dict:
    archive = read_har(path)
    return {
        "ok": True, "digest": archive.digest, "name": archive.name, "omittedCount": archive.omitted_count,
        "rows": [
            {"index": entry.source_index, "method": entry.exchange.method,
             "url": _clip(visible_text(entry.exchange.url, multiline=False), 512), "status": entry.exchange.status,
             "requestIncomplete": entry.request_incomplete, "responseIncomplete": entry.response_incomplete}
            for entry in archive.entries
        ],
    }


def _api_inputs(command: dict) -> tuple[Path, str, str, str | None]:
    source, origin, prefix, digest = (
        command.get("_source"), command.get("origin"), command.get("prefix"), command.get("_digest"),
    )
    if (not isinstance(source, str) or "\0" in source or len(source.encode("utf-8")) > OPENAPI_SOURCE_PATH_BYTES
            or not isinstance(origin, str) or not isinstance(prefix, str)
            or "_digest" in command and (not isinstance(digest, str) or _SHA256_DIGEST.fullmatch(digest) is None)):
        raise ValueError("Invalid API comparison inputs")
    path = Path(source)
    if not path.is_absolute() or path.suffix.casefold() not in OPENAPI_SUFFIXES:
        raise ValueError("Invalid API definition path")
    return path, origin, prefix, digest


def _saved_filter_row(preset: SavedHistoryFilter) -> dict:
    return {"id": str(preset.id), "name": preset.name, "query": preset.query,
            "statusClass": preset.status_class, "bookmarkedOnly": preset.bookmarked_only}


def _ca_status_reply() -> dict:
    try:
        status = ca_status()
    except (ImportError, AttributeError):
        return {"ok": False, "error": "ca_unavailable"}
    except OSError:
        return {"ok": False, "error": "ca_invalid"}
    return {"ok": True, "present": False} if status is None else {"ok": True, "present": True, "sha256": status[1]}


def project_diagnostics(project: Project) -> dict:
    """Return only the selected project's bounded operational events."""
    events = []
    for record in project.recent_diagnostics(limit=_PROJECT_DIAGNOSTIC_REPLY_LIMIT):
        row = {"timeUtc": record.time_utc, "event": record.event.value, "module": record.module,
               "severity": record.severity, "session": record.session, "count": str(record.count)}
        if record.detail is not None:
            row["detail"] = {"code": record.detail.code, "stage": record.detail.stage,
                             "host": record.detail.host, "reason": record.detail.reason}
        events.append(row)
    return {"ok": True, "events": events}


def read_project(path: Path, command: object, *, expected_stamp: str | None = None) -> dict:
    if not isinstance(command, dict):
        return {"ok": False, "error": "invalid_request"}
    action = command.get("action")
    if action not in ("open", "history", "resources", "message", "messageHead", "messageChunk", "workbenchLoad", "scopeLoad", "listenerSettingsLoad", "organizerLoad",
                      "evidencePreview", "harPreview", "apiCompare", "historyFilters", "passiveReview",
                      "reviewReportPreview", "searchMessages", "resourceSummary", "resourceReportPreview", "caStatus", "diagnostics"):
        return {"ok": False, "error": "invalid_request"}
    if action == "history" and not command.keys() <= {
        "action", "query", "before", "after", "through", "scopeOnly", "statusClass", "bookmarkedOnly", "source", "_passphrase",
    }:
        return {"ok": False, "error": "invalid_request"}
    if action != "history" and command.keys() & {"statusClass", "bookmarkedOnly", "source"}:
        return {"ok": False, "error": "invalid_request"}
    if action != "history" and command.keys() & {"after", "through"}:
        return {"ok": False, "error": "invalid_request"}
    if action == "resources" and not command.keys() <= {"action", "before", "scopeOnly", "_passphrase"}:
        return {"ok": False, "error": "invalid_request"}
    if action == "messageHead" and command.keys() - {"_passphrase"} != {"action", "id", "side"}:
        return {"ok": False, "error": "invalid_request"}
    if action == "messageChunk" and command.keys() - {"_passphrase"} != {"action", "id", "side", "offset", "limit"}:
        return {"ok": False, "error": "invalid_request"}
    if action in ("workbenchLoad", "scopeLoad", "listenerSettingsLoad", "organizerLoad", "historyFilters", "caStatus", "diagnostics") and (
        expected_stamp is None or not command.keys() <= {"action", "_passphrase"}
    ):
        return {"ok": False, "error": "invalid_request"}
    if action == "evidencePreview" and (
        expected_stamp is None or command.get("format") not in ("har", "json")
        or not command.keys() <= {"action", "id", "format", "_passphrase"}
    ):
        return {"ok": False, "error": "invalid_request"}
    if action == "harPreview" and (expected_stamp is None or not command.keys() <= {"action", "_source", "_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    if action == "apiCompare" and (
        expected_stamp is None
        or not command.keys() <= {"action", "_source", "_digest", "_passphrase", "origin", "prefix"}
    ):
        return {"ok": False, "error": "invalid_request"}
    if action == "passiveReview" and (
        expected_stamp is None or command.keys() - {"_passphrase"} != {"action", "scopeOnly"}
    ):
        return {"ok": False, "error": "invalid_request"}
    if action == "reviewReportPreview" and (
        expected_stamp is None or command.keys() - {"_passphrase"} != _REVIEW_REPORT_FIELDS
    ):
        return {"ok": False, "error": "invalid_request"}
    if action in ("searchMessages", "resourceSummary", "resourceReportPreview") and expected_stamp is None:
        return {"ok": False, "error": "invalid_request"}
    if "scopeOnly" in command and action not in (
        "history", "resources", "passiveReview", "reviewReportPreview", "searchMessages", "resourceSummary", "resourceReportPreview",
    ):
        return {"ok": False, "error": "invalid_request"}
    try:
        search = parse_search_request(command, allow_private=True) if action == "searchMessages" else None
        resource_summary = parse_resource_summary_request(command, allow_private=True) if action == "resourceSummary" else None
        resource_report = parse_resource_report_request(command, allow_private=True) if action == "resourceReportPreview" else None
        query, before, after, through = _history_request(command) if search is None else ("", None, None, None)
        exchange_id = _id(command.get("id")) if action in ("message", "messageHead", "messageChunk", "evidencePreview") else None
        side = command.get("side") if action in ("messageHead", "messageChunk") else None
        if action in ("messageHead", "messageChunk") and side not in ("request", "response"):
            raise ValueError("Invalid message side")
        offset, limit = command.get("offset"), command.get("limit")
        if action == "messageChunk" and (type(offset) is not int or not 0 <= offset <= _JS_INTEGER_MAX
                                          or type(limit) is not int or not 1 <= limit <= _BODY_FRAME_BYTES):
            raise ValueError("Invalid message chunk")
        scope_only = _scope_only(command)
        status_class, bookmarked_only, source = _history_selectors(command)
        report_selection = _review_report_selection(command) if action == "reviewReportPreview" else None
        har_path = _har_source(command.get("_source")) if action == "harPreview" else None
        api = _api_inputs(command) if action == "apiCompare" else None
    except ValueError:
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        path = path.resolve(strict=True)
        before_read = closed_project_signature(path)
        stamp = ":".join(map(str, before_read))
        if expected_stamp is not None and expected_stamp != stamp:
            return {"ok": False, "error": "project_changed"}
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        try:
            snapshot = Project(path, create=False, read_only=True, password=password)
        except ProjectFormatError:
            if action != "open" or closed_project_signature(path) != before_read:
                raise
            # Opening an older project is the approved migration point. Subsequent
            # reads, including diagnostics, remain immutable and stamp-bound.
            try:
                with closing(Project(path, create=False, password=password)):
                    pass
            except PROJECT_ERRORS as error:
                raise ProjectFormatError("The project cannot be migrated") from error
            before_read = closed_project_signature(path)
            stamp = ":".join(map(str, before_read))
            snapshot = Project(path, create=False, read_only=True, password=password)
        with closing(snapshot) as project:
            if action == "workbenchLoad":
                result = {"ok": True, "snapshot": project.workbench_snapshot()}
            elif action == "scopeLoad":
                result = {"ok": True, "scope": project.scope_document()}
            elif action == "listenerSettingsLoad":
                result = {"ok": True, "settings": project.listener_settings()}
            elif action == "caStatus":
                result = _ca_status_reply()
            elif action == "diagnostics":
                result = project_diagnostics(project)
            elif action == "organizerLoad":
                document, _ = project.organizer_snapshot()
                result = {"ok": True, "organizer": document}
            elif action == "historyFilters":
                try:
                    result = {"ok": True, "filters": [_saved_filter_row(preset) for preset in project.history_filters()]}
                except ProjectFormatError:
                    result = {"ok": False, "error": "history_filters_failed"}
            elif action == "resources":
                result = _resources(project, path, before, scope_only=scope_only)
            elif action == "passiveReview":
                result = review_responses(project, scope_only=scope_only)
            elif search is not None:
                result = search_messages(project, search)
            elif resource_summary is not None:
                result = summarize_resources(project, resource_summary, _request_parameter_groups)
            elif resource_report is not None:
                report_branch, export_format = resource_report
                summary = summarize_resources(project, report_branch, _request_parameter_groups)
                result = resource_report_preview(report_branch, export_format, summary, stamp=stamp)
            elif report_selection is not None:
                rule, selected_exchange = report_selection
                result = _review_report_preview(project, scope_only=scope_only, rule=rule, exchange_id=selected_exchange)
            elif action == "evidencePreview":
                result = _evidence_preview(project, exchange_id, command["format"])
            elif action == "messageHead":
                result = _message_head(project, exchange_id, side)
            elif action == "messageChunk":
                result = _message_chunk(project, exchange_id, side, offset, limit)
            elif har_path is not None:
                result = _har_preview(har_path)
            elif api is not None:
                api_path, origin, prefix, api_digest = api
                result = compare_openapi(project, api_path, origin, prefix, expected_digest=api_digest)
            elif exchange_id is not None:
                result = _selected_exchange(project, exchange_id)
            else:
                result = _history(
                    project, path, query, before, after=after, through=through, scope_only=scope_only,
                    status_class=status_class, bookmarked_only=bookmarked_only, source=source,
                )
        if closed_project_signature(path) != before_read:
            return {"ok": False, "error": "project_changed"}
        if action == "open":
            result["_projectStamp"] = stamp
        return result
    except HarLimit:
        return {"ok": False, "error": "har_limit"}
    except HarInvalid:
        return {"ok": False, "error": "har_invalid"}
    except ApiInvalid:
        return {"ok": False, "error": "api_invalid"}
    except ApiLimit:
        return {"ok": False, "error": "api_limit"}
    except ApiSourceChanged:
        return {"ok": False, "error": "api_source_changed"}
    except ApiOriginInvalid:
        return {"ok": False, "error": "api_origin_invalid"}
    except FileNotFoundError:
        return {"ok": False, "error": "project_changed" if expected_stamp else "unsupported_project"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except ProjectFormatError:
        return {"ok": False, "error": "unsupported_project"}
    except InvalidProjectScope:
        return {"ok": False, "error": "scope_load_failed"}
    except (*PROJECT_ERRORS, ImportError, TypeError, RecursionError, OverflowError):
        error = {"workbenchLoad": "workbench_load_failed", "scopeLoad": "scope_load_failed",
                 "listenerSettingsLoad": "listener_settings_load_failed",
                 "organizerLoad": "organizer_load_failed", "evidencePreview": "evidence_preview_failed",
                 "harPreview": "har_import_failed", "apiCompare": "api_compare_failed",
                 "historyFilters": "history_filters_failed", "passiveReview": "passive_review_failed",
                 "diagnostics": "diagnostics_unavailable",
                 "reviewReportPreview": "review_report_failed", "resourceReportPreview": "resource_report_failed",
                 "searchMessages": "message_search_failed", "resourceSummary": "resource_summary_failed"}.get(action, "project_read_failed")
        return {"ok": False, "error": error}


def _export_destination(value: object, export_format: str) -> Path:
    if not isinstance(value, str) or "\0" in value or len(value.encode("utf-8")) > _EXPORT_PATH_BYTES:
        raise ValueError("Invalid export destination")
    destination = Path(value)
    if not destination.is_absolute() or destination.suffix.casefold() != f".{export_format}":
        raise ValueError("Invalid export destination")
    return destination


def _public_certificate_text(path: Path) -> str:
    """Read one bounded public PEM certificate, even if the CA file changed after validation."""
    if path.is_symlink():
        raise ValueError("Invalid public CA certificate")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as source:
        details = os.fstat(source.fileno())
        if not stat.S_ISREG(details.st_mode) or not 1 <= details.st_size <= 16 * 1024:
            raise ValueError("Invalid public CA certificate")
        contents = source.read(16 * 1024 + 1)
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    if (len(contents) > 16 * 1024 or not contents.startswith(begin) or not contents.rstrip().endswith(end)
            or contents.count(begin) != 1 or contents.count(end) != 1):
        raise ValueError("Invalid public CA certificate")
    return contents.decode("ascii")


def ca_action_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    """Manage only the public CA certificate for an approved, closed project."""
    if not isinstance(command, dict):
        return {"ok": False, "error": "invalid_request"}
    action = command.get("action")
    fields = {"action"} if action == "caEnsure" else {"action", "_destination"} if action == "caExport" else None
    if fields is None or not fields <= command.keys() <= fields | {"_passphrase"}:
        return {"ok": False, "error": "invalid_request"}
    if action == "caExport":
        try:
            destination = _export_destination(command["_destination"], "pem")
        except ValueError:
            return {"ok": False, "error": "invalid_request"}

    approval = {"action": "listenerSettingsLoad"}
    if "_passphrase" in command:
        approval["_passphrase"] = command["_passphrase"]
    checked = read_project(path, approval, expected_stamp=expected_stamp)
    if not checked["ok"]:
        return checked
    try:
        if action == "caEnsure":
            _, fingerprint = ensure_ca()
        else:
            status = ca_status()
            if status is None:
                return {"ok": False, "error": "ca_missing"}
            public_path, fingerprint = status
            certificate = _public_certificate_text(public_path)
    except (ImportError, AttributeError):
        return {"ok": False, "error": "ca_unavailable"}
    except (OSError, UnicodeError, ValueError):
        return {"ok": False, "error": "ca_invalid"}
    try:
        if ":".join(map(str, closed_project_signature(path.resolve(strict=True)))) != expected_stamp:
            return {"ok": False, "error": "project_changed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "project_changed"}
    if action == "caExport":
        try:
            write_report(destination, certificate)
        except FileExistsError:
            return {"ok": False, "error": "ca_exists"}
        except ReportPublicationUnconfirmed:
            return {"ok": False, "error": "ca_export_unconfirmed"}
        except (OSError, ValueError):
            return {"ok": False, "error": "ca_export_failed"}
    return {"ok": True, "present": True, "sha256": fingerprint} if action == "caEnsure" else {"ok": True, "sha256": fingerprint}


def _publish_preview(path: Path, destination: Path, preview: dict, *, digest: str, expected_stamp: str) -> str | None:
    if not preview["ok"]:
        error = preview["error"]
        return "evidence_save_failed" if error in ("evidence_preview_failed", "review_report_failed", "resource_report_failed") else error
    if preview["digest"] != digest:
        return "evidence_changed"

    try:
        stamp = ":".join(map(str, closed_project_signature(path.resolve(strict=True))))
        if stamp != expected_stamp:
            return "project_changed"
    except (FileNotFoundError, ProjectChangedError):
        return "project_changed"
    except ProjectBusyError:
        return "project_busy"
    except PROJECT_ERRORS:
        return "evidence_save_failed"

    try:
        write_report(destination, preview["document"])
    except FileExistsError:
        return "evidence_exists"
    except ReportPublicationUnconfirmed:
        return "evidence_save_unconfirmed"
    except (OSError, ValueError):
        return "evidence_save_failed"
    return None


def save_evidence_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "id", "format", "digest", "_destination"}
    if (not isinstance(command, dict) or command.get("action") != "evidenceSave"
            or not fields <= command.keys() <= fields | {"_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    digest, export_format = command["digest"], command["format"]
    if not isinstance(digest, str) or not _SHA256_DIGEST.fullmatch(digest) or export_format not in ("har", "json"):
        return {"ok": False, "error": "invalid_request"}
    try:
        destination = _export_destination(command["_destination"], export_format)
    except ValueError:
        return {"ok": False, "error": "evidence_save_failed"}

    preview_command = {"action": "evidencePreview", "id": command["id"], "format": export_format}
    if "_passphrase" in command:
        preview_command["_passphrase"] = command["_passphrase"]
    preview = read_project(path, preview_command, expected_stamp=expected_stamp)
    error = _publish_preview(path, destination, preview, digest=digest, expected_stamp=expected_stamp)
    if error is not None:
        return {"ok": False, "error": error}
    return {"ok": True, "id": preview["id"], "format": export_format, "digest": digest}


def _save_report_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    if not isinstance(command, dict) or command.get("action") not in ("reviewReportSave", "resourceReportSave"):
        return save_evidence_project(path, command, expected_stamp=expected_stamp)
    resource_report = command["action"] == "resourceReportSave"
    if resource_report:
        try:
            _, export_format = parse_resource_report_request(command, allow_private=True)
        except ValueError:
            return {"ok": False, "error": "invalid_request"}
    else:
        fields = _REVIEW_REPORT_FIELDS | {"digest", "_destination"}
        if not fields <= command.keys() <= fields | {"_passphrase"}:
            return {"ok": False, "error": "invalid_request"}
        export_format = "json"
    digest = command["digest"]
    if not resource_report and (not isinstance(digest, str) or not _SHA256_DIGEST.fullmatch(digest)):
        return {"ok": False, "error": "invalid_request"}
    try:
        destination = _export_destination(command["_destination"], export_format)
    except ValueError:
        return {"ok": False, "error": "evidence_save_failed"}

    preview_command = {key: value for key, value in command.items() if key not in ("digest", "receipt", "_destination")}
    preview_command["action"] = "resourceReportPreview" if resource_report else "reviewReportPreview"
    preview = read_project(path, preview_command, expected_stamp=expected_stamp)
    if resource_report and preview["ok"] and command["receipt"] != preview["receipt"]:
        return {"ok": False, "error": "evidence_changed"}
    error = _publish_preview(path, destination, preview, digest=digest, expected_stamp=expected_stamp)
    if error is not None:
        return {"ok": False, "error": error}
    reply = {"ok": True, "digest": digest}
    if resource_report:
        reply["format"] = export_format
    return reply


def import_har_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "_source", "digest", "entries"}
    if (not isinstance(command, dict) or command.get("action") != "harImport"
            or not fields <= command.keys() <= fields | {"_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    digest, picked = command["digest"], command["entries"]
    if (not isinstance(digest, str) or not _SHA256_DIGEST.fullmatch(digest)
            or not isinstance(picked, list) or not 1 <= len(picked) <= HAR_ENTRY_LIMIT
            or any(type(index) is not int or not 1 <= index <= HAR_ENTRY_LIMIT for index in picked)
            or len(set(picked)) != len(picked)):
        return {"ok": False, "error": "invalid_request"}
    try:
        source = _har_source(command["_source"])
    except ValueError:
        return {"ok": False, "error": "invalid_request"}

    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        path = path.resolve(strict=True)
        stamp = ":".join(map(str, closed_project_signature(path)))
        if stamp != expected_stamp:
            return {"ok": False, "error": "project_changed"}
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        archive = read_har(source, expected_digest=digest)
        selected = set(picked)
        entries = tuple(entry for entry in archive.entries if entry.source_index in selected)
        if len(entries) != len(selected):
            return {"ok": False, "error": "invalid_request"}
        signature, imported, duplicates = save_closed_har_import(
            path, archive.digest, archive.name, entries, expected_stamp=expected_stamp, password=password,
        )
    except HarSourceChanged:
        return {"ok": False, "error": "har_source_changed"}
    except HarLimit:
        return {"ok": False, "error": "har_limit"}
    except HarInvalid:
        return {"ok": False, "error": "har_invalid"}
    except HarImportUnconfirmed:
        return {"ok": False, "error": "har_import_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except ProjectFormatError:
        return {"ok": False, "error": "unsupported_project"}
    except (*PROJECT_ERRORS, TypeError, RecursionError, OverflowError):
        return {"ok": False, "error": "har_import_failed"}
    return {"ok": True, "imported": imported, "duplicates": duplicates, "_projectStamp": ":".join(map(str, signature))}


def change_history_filter(path: Path, command: object, *, expected_stamp: str) -> dict:
    if not isinstance(command, dict):
        return {"ok": False, "error": "invalid_request"}
    action = command.get("action")
    if action == "historyFilterSave":
        required = {"action", "name", "query", "statusClass", "bookmarkedOnly"}
    elif action == "historyFilterDelete":
        required = {"action", "id"}
    else:
        return {"ok": False, "error": "invalid_request"}
    if not required <= command.keys() <= required | {"_passphrase"}:
        return {"ok": False, "error": "invalid_request"}

    try:
        if action == "historyFilterSave":
            name = command["name"]
            if not isinstance(name, str) or not name.strip() or len(name) > HISTORY_FILTER_NAME_LIMIT or "\0" in name:
                raise ValueError("Invalid history filter name")
            name.encode("utf-8")
            query, _, _, _ = _history_request(command)
            status_class, bookmarked_only, _ = _history_selectors(command)
        else:
            filter_id = _id(command["id"])
    except ValueError:
        return {"ok": False, "error": "invalid_request"}

    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        if action == "historyFilterSave":
            signature, preset = save_closed_history_filter(
                path, name, query, expected_stamp=expected_stamp,
                status_class=status_class, bookmarked_only=bookmarked_only, password=password,
            )
            result = {"filter": _saved_filter_row(preset)}
        else:
            signature = delete_closed_history_filter(path, filter_id, expected_stamp=expected_stamp, password=password)
            result = {"id": str(filter_id)}
    except HistoryFilterConflict:
        return {"ok": False, "error": "history_filter_name_conflict"}
    except HistoryFilterLimit:
        return {"ok": False, "error": "history_filter_limit"}
    except HistoryFilterSaveUnconfirmed:
        return {"ok": False, "error": "history_filter_save_unconfirmed"}
    except LookupError:
        return {"ok": False, "error": "not_found"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except ProjectFormatError:
        return {"ok": False, "error": "unsupported_project"}
    except (*PROJECT_ERRORS, TypeError, RecursionError, OverflowError):
        return {"ok": False, "error": "history_filter_save_failed"}
    return {"ok": True, **result, "_projectStamp": ":".join(map(str, signature))}


def create_project(path: Path) -> dict:
    if not path.is_absolute() or path.suffix.casefold() != ".wiresift":
        return {"ok": False, "error": "unsupported_project"}
    published = False
    try:
        path = path.parent.resolve(strict=True) / path.name
        require_unused_project_path(path)
        with TemporaryDirectory(prefix=".wiresift-create-", dir=path.parent) as scratch:
            staged = Path(scratch) / "project.wiresift"
            with closing(Project(staged)):
                pass
            save_closed_listener_settings(
                staged, NEW_PROJECT_LISTENER_SETTINGS,
                expected_stamp=":".join(map(str, closed_project_signature(staged))),
            )
            with closing(Project(staged, create=False, read_only=True)):
                identity = closed_project_signature(staged)[:4]
            with staged.open("r+b") as file:
                os.fsync(file.fileno())
            require_unused_project_path(path)
            publish_project(staged, path)
            published = True

        # Removing the staging link can change ctime. Approve only the sealed file we published.
        if not stat.S_ISREG(path.lstat().st_mode):
            return {"ok": False, "error": "project_created_unavailable"}
        signature = closed_project_signature(path)
        if signature[:4] != identity:
            return {"ok": False, "error": "project_created_unavailable"}
        # The staged file was just initialized and verified by the ordinary reader.
        return {
            "ok": True, "project": visible_text(path.name, multiline=False), "rows": [], "nextBefore": None,
            "_projectStamp": ":".join(map(str, signature)),
        }
    except ProjectPublishDurabilityError:
        return {"ok": False, "error": "project_created_unavailable"}
    except FileExistsError:
        return {"ok": False, "error": "project_created_unavailable" if published else "project_exists"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "project_created_unavailable" if published else "project_create_failed"}


def _copy_encrypted_project(
    path: Path, command: object, *, expected_stamp: str, cancelled: Callable[[], bool] | None = None,
) -> dict:
    source_suffix = path.suffix.casefold()
    if not path.is_absolute() or source_suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "invalid_request"}
    fields = {"action", "_destination", "_copyPassphrase"}
    encrypted_source = source_suffix == ENCRYPTED_PROJECT_SUFFIX
    if encrypted_source:
        fields.add("_passphrase")
    if not isinstance(command, dict) or command.keys() != fields or command["action"] != "projectEncryptedCopy":
        return {"ok": False, "error": "invalid_request"}
    try:
        copy_password = _passphrase(command["_copyPassphrase"])
        destination = _export_destination(command["_destination"], ENCRYPTED_PROJECT_SUFFIX.removeprefix("."))
    except ValueError:
        return {"ok": False, "error": "invalid_request"}

    try:
        source = path.resolve(strict=True)
        if source.suffix.casefold() != source_suffix:
            return {"ok": False, "error": "project_changed"}
        signature = closed_project_signature(source)
    except FileNotFoundError:
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "project_copy_failed"}
    if ":".join(map(str, signature)) != expected_stamp:
        return {"ok": False, "error": "project_changed"}

    try:
        source_password = _passphrase(command["_passphrase"]) if encrypted_source else None
        destination = destination.parent.resolve(strict=True) / destination.name
        create_encrypted_copy(
            source, destination, source_password=source_password, destination_password=copy_password,
            cancelled=cancelled, expected_source_signature=signature,
        )
    except ProjectChangedError:
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except FileExistsError:
        return {"ok": False, "error": "project_exists"}
    except ProjectPublishDurabilityError:
        return {"ok": False, "error": "project_copy_durability"}
    except (*PROJECT_ERRORS, ProjectCopyCancelled):
        return {"ok": False, "error": "project_copy_failed"}
    return {"ok": True}


def _run_encrypted_copy(path: Path, command: object, *, expected_stamp: str) -> dict:
    if os.name != "posix":
        return _copy_encrypted_project(path, command, expected_stamp=expected_stamp)
    cancelled = False

    def cancel_copy(_signal, _frame):
        nonlocal cancelled
        cancelled = True

    previous = signal.signal(signal.SIGTERM, cancel_copy)
    try:
        return _copy_encrypted_project(path, command, expected_stamp=expected_stamp, cancelled=lambda: cancelled)
    finally:
        signal.signal(signal.SIGTERM, previous)


def annotate_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "id", "note", "bookmarked"}
    if (not isinstance(command, dict) or command.get("action") != "annotate"
            or not fields <= command.keys() <= fields | {"_passphrase"}
            or not valid_annotation_note(command["note"]) or type(command["bookmarked"]) is not bool):
        return {"ok": False, "error": "invalid_request"}
    try:
        exchange_id = _id(command["id"])
    except ValueError:
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        path = path.resolve(strict=True)
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        annotation = Annotation(command["note"], command["bookmarked"])
        signature = save_closed_annotation(path, exchange_id, annotation, expected_stamp=expected_stamp, password=password)
    except AnnotationSaveUnconfirmed:
        return {"ok": False, "error": "annotation_save_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except LookupError:
        return {"ok": False, "error": "not_found"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "annotation_save_failed"}
    return {
        "ok": True, "id": str(exchange_id), "annotation": {"note": annotation.note, "bookmarked": annotation.bookmarked},
        "_projectStamp": ":".join(map(str, signature)),
    }


def save_workbench_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "snapshot"}
    if (not isinstance(command, dict) or command.get("action") != "workbenchSave"
            or not fields <= command.keys() <= fields | {"_passphrase"} or not isinstance(command["snapshot"], str)):
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        signature = save_closed_workbench(path, command["snapshot"], expected_stamp=expected_stamp, password=password)
    except InvalidWorkbenchSnapshot:
        return {"ok": False, "error": "invalid_request"}
    except WorkbenchSaveUnconfirmed:
        return {"ok": False, "error": "workbench_save_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "workbench_save_failed"}
    return {"ok": True, "_projectStamp": ":".join(map(str, signature))}


def save_scope_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "scope"}
    if (not isinstance(command, dict) or command.get("action") != "scopeSave"
            or not fields <= command.keys() <= fields | {"_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    document = command["scope"]
    try:
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        signature = save_closed_scope(path, document, expected_stamp=expected_stamp, password=password)
    except InvalidProjectScope:
        return {"ok": False, "error": "invalid_scope"}
    except ScopeSaveUnconfirmed:
        return {"ok": False, "error": "scope_save_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "scope_save_failed"}
    return {"ok": True, "scope": document, "_projectStamp": ":".join(map(str, signature))}


def save_listener_settings_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "settings"}
    if (not isinstance(command, dict) or command.get("action") != "listenerSettingsSave"
            or not fields <= command.keys() <= fields | {"_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    document = command["settings"]
    try:
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        signature = save_closed_listener_settings(path, document, expected_stamp=expected_stamp, password=password)
    except InvalidListenerSettings:
        return {"ok": False, "error": "invalid_listener_settings"}
    except ListenerSettingsSaveUnconfirmed:
        return {"ok": False, "error": "listener_settings_save_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except PROJECT_ERRORS:
        return {"ok": False, "error": "listener_settings_save_failed"}
    return {"ok": True, "settings": document, "_projectStamp": ":".join(map(str, signature))}


def _organizer_exchange(project: Project, exchange_id: str) -> dict:
    selected = _selected_exchange(project, int(exchange_id), include_details=False)
    if not selected["ok"]:
        if selected["error"] == "not_found":
            raise LookupError("The referenced exchange is unavailable")
        raise ValueError("The referenced exchange could not be copied")
    evidence = {key: selected[key] for key in ("id", "method", "url", "status")}
    for side in ("request", "response"):
        evidence[side] = {key: selected[side][key] for key in ORGANIZER_PREVIEW_FIELDS}
        if "archive" in selected[side]:
            evidence[side]["archive"] = selected[side]["archive"]
    return evidence


def save_organizer_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    fields = {"action", "organizer"}
    if (not isinstance(command, dict) or command.get("action") != "organizerSave"
            or not fields <= command.keys() <= fields | {"_passphrase"}):
        return {"ok": False, "error": "invalid_request"}
    suffix = path.suffix.casefold()
    if not path.is_absolute() or suffix not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        return {"ok": False, "error": "unsupported_project"}
    encrypted = suffix == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        return {"ok": False, "error": "invalid_request"}
    try:
        metadata = decode_organizer_document(command["organizer"])
        path = path.resolve(strict=True)
        before_read = closed_project_signature(path)
        if ":".join(map(str, before_read)) != expected_stamp:
            raise ProjectChangedError("The selected project changed")
        password = _passphrase(command.get("_passphrase")) if encrypted else None
        exchange_ids = dict.fromkeys(item["exchangeId"] for item in metadata["items"])
        snapshots = {}
        remaining = ORGANIZER_DOCUMENT_LIMIT - len(_encode_reply(dict(metadata, snapshots={})))
        with closing(Project(path, create=False, read_only=True, password=password)) as project:
            _, previous = project.organizer_snapshot()
            retained = previous["snapshots"] if previous is not None else {}
            for exchange_id in exchange_ids:
                evidence = retained[exchange_id] if exchange_id in retained else _organizer_exchange(project, exchange_id)
                # The outer snapshot map already accounts for its braces. Additional entries need a comma.
                remaining -= len(_encode_reply({exchange_id: evidence})) - 2 + bool(snapshots)
                if remaining < 0:
                    raise InvalidOrganizer("Organizer snapshots exceed the project size limit")
                snapshots[exchange_id] = evidence
        if closed_project_signature(path) != before_read:
            raise ProjectChangedError("The selected project changed")
        signature, document = save_closed_organizer(
            path, dict(metadata, snapshots=snapshots), expected_stamp=expected_stamp, password=password,
        )
    except InvalidOrganizer:
        return {"ok": False, "error": "invalid_organizer"}
    except OrganizerSaveUnconfirmed:
        return {"ok": False, "error": "organizer_save_unconfirmed"}
    except (FileNotFoundError, ProjectChangedError):
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "project_busy"}
    except ProjectEncryptionUnavailable:
        return {"ok": False, "error": "encryption_unavailable"}
    except ProjectUnlockError:
        return {"ok": False, "error": "unlock_failed"}
    except LookupError:
        return {"ok": False, "error": "not_found"}
    except (*PROJECT_ERRORS, TypeError, RecursionError, OverflowError):
        return {"ok": False, "error": "organizer_save_failed"}
    return {"ok": True, "organizer": document, "_projectStamp": ":".join(map(str, signature))}


def _interrupt_http(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _replay_destination(origin: object) -> tuple[str, str, int] | None:
    if (not isinstance(origin, str) or not 1 <= len(origin) <= 1024 or not origin.isascii()
            or origin.strip() != origin or any(ord(char) < 33 or char == "\\" for char in origin)):
        return None
    try:
        parsed = urlsplit(origin)
        if (parsed.scheme not in ("http", "https") or not parsed.netloc
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or parsed.username is not None or parsed.password is not None
                or parsed.netloc.endswith(":") or origin.endswith(("?", "#")) or parsed.hostname is None):
            return None
        host = _upstream_host(parsed.hostname)
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        return (parsed.scheme, host, port) if 1 <= port <= 65535 else None
    except (ValueError, InvalidListenerSettings):
        return None


def _replay_authority(scheme: str, host: str, port: int) -> str:
    named_host = f"[{host}]" if ":" in host else host
    return named_host if port == (443 if scheme == "https" else 80) else f"{named_host}:{port}"


def _is_numeric_host(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _replay_headers(
    supplied: object, content_type: str, scheme: str, host: str, port: int, method: str, body: bytes,
) -> tuple[tuple[str, str], ...] | None:
    if not isinstance(supplied, list) or len(supplied) > _REPLAY_HEADER_LIMIT:
        return None
    headers = []
    total = 0
    names = set()
    content_length = None
    for pair in supplied:
        if not isinstance(pair, list) or len(pair) != 2:
            return None
        name, value = pair
        if (not isinstance(name, str) or not 1 <= len(name) <= 256 or not _HTTP_TOKEN.fullmatch(name)
                or not isinstance(value, str) or len(value) > 8192
                or any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in value)):
            return None
        try:
            value.encode("latin1")
        except UnicodeEncodeError:
            return None
        lower = name.lower()
        if lower in ("host", "content-length") and lower in names or lower == "transfer-encoding":
            return None
        if lower == "content-length":
            if not value.isascii() or not 1 <= len(value) <= 10 or not value.isdecimal() or int(value) != len(body):
                return None
            content_length = len(body)
        total += len(name) + len(value) + 4
        if total > _REPLAY_HEADER_BYTES:
            return None
        names.add(lower)
        headers.append((name, value))
    if "host" not in names:
        headers.insert(0, ("Host", _replay_authority(scheme, host, port)))
    if content_type and "content-type" not in names:
        headers.append(("Content-Type", content_type))
    if content_length is None and (body or method in ("POST", "PUT", "PATCH")):
        headers.append(("Content-Length", str(len(body))))
    if "connection" not in names:
        headers.append(("Connection", "close"))
    return tuple(headers)


def _replay_addresses(host: str, port: int, preference: str,
                      overrides: tuple[DnsOverride, ...] = ()) -> list[tuple[int, int, tuple, str]]:
    """Resolve once on this machine, preserving the selected family preference."""
    addresses = []
    seen = set()
    mapped = next((rule.address for rule in overrides if rule.enabled
                   and rule.hostname == host.lower().removesuffix(".")), None)
    lookup = (socket.getaddrinfo(mapped, port, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                 flags=socket.AI_NUMERICHOST) if mapped else
              socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM))
    for family, kind, protocol, _, sockaddr in lookup:
        if family not in (socket.AF_INET, socket.AF_INET6) or kind != socket.SOCK_STREAM:
            continue
        address = ip_address(sockaddr[0])
        if (address.is_unspecified or address.is_multicast
                or isinstance(address, IPv4Address) and not 1 <= address.packed[0] < 240
                or isinstance(address, IPv6Address) and (address.ipv4_mapped is not None or sockaddr[3] != 0)):
            raise OSError("Destination resolution returned an invalid address")
        key = (family, sockaddr)
        if key not in seen:
            addresses.append((family, protocol, sockaddr, str(address)))
            seen.add(key)
        if len(addresses) > 32:
            raise OSError("Destination resolution returned too many addresses")
    if not addresses:
        raise OSError("Destination resolution returned no usable addresses")
    preferred = addresses[0][0] if preference == "system" else (
        socket.AF_INET if preference == "ipv4" else socket.AF_INET6
    )
    first = next((index for index, result in enumerate(addresses) if result[0] == preferred), 0)
    addresses.insert(0, addresses.pop(first))
    alternate = next((index for index, result in enumerate(addresses) if result[0] != addresses[0][0]), None)
    if alternate is not None:
        addresses.insert(1, addresses.pop(alternate))
    return addresses


def _replay_create_connection(addresses: list[tuple[int, int, tuple, str]], deadline: float,
                              source_address: object) -> socket.socket:
    last_error = None
    for family, protocol, sockaddr, _ in addresses:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock = socket.socket(family, socket.SOCK_STREAM, protocol)
        try:
            sock.settimeout(remaining)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as error:
            last_error = error
            sock.close()
    if last_error is not None:
        raise last_error
    raise OSError("No address matched the configured DNS preference")


def _send_replay(
    scheme: str, host: str, port: int, method: str, path: str, headers: tuple[tuple[str, str], ...], body: bytes,
    network: NetworkSettings,
) -> dict:
    started = monotonic()
    deadline = started + _REPLAY_TIMEOUT
    use_gateway = False
    try:
        gateway_route = selected_upstream(network, host)
        use_gateway = gateway_route is not None
        pinned_override = any(rule.enabled and rule.hostname == host.lower().removesuffix(".")
                              for rule in network.dns_overrides)
        needs_local_destination = not use_gateway or scheme == "https" or pinned_override
        destinations = (_replay_addresses(host, port, network.dns_preference, network.dns_overrides)
                        if needs_local_destination else [])
        if use_gateway:
            gateways = _replay_addresses(*gateway_route, network.dns_preference, network.dns_overrides)
            if not destinations and (host == "localhost" or _is_numeric_host(host)):
                destinations = _replay_addresses(host, port, network.dns_preference, network.dns_overrides)
            if any(candidate[3] == gateway[3] and candidate[2][1] == gateway[2][1]
                   for candidate in destinations for gateway in gateways):
                return {"ok": False, "error": "replay_invalid_destination"}
        route_addresses = gateways if use_gateway else destinations
        connect_host, connect_port = route_addresses[0][3], gateway_route[1] if use_gateway else port
        attempts = destinations if use_gateway and scheme == "https" else (destinations[:1] or [None])
        for index, destination in enumerate(attempts):
            try:
                with closing(HTTPConnection(connect_host, connect_port, timeout=_REPLAY_TIMEOUT)) as connection:
                    if use_gateway and (scheme == "https" or pinned_override):
                        numeric = destination[3]
                        authority = f"[{numeric}]:{port}" if ":" in numeric else f"{numeric}:{port}"
                        connection.set_tunnel(numeric, port, headers={"Host": authority})
                    connection._create_connection = lambda address, timeout, source: _replay_create_connection(
                        route_addresses, deadline, source,
                    )
                    connection.connect()
                    if scheme == "https":
                        connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=host)
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    # A socket timeout applies per read. Keep the socket object even if
                    # http.client clears its own reference for a Connection: close reply.
                    watch = connection.sock
                    timer = Timer(remaining, _interrupt_http, (watch,))
                    timer.start()
                    try:
                        request_target = path
                        if use_gateway and scheme == "http" and not pinned_override:
                            request_target = f"http://{_replay_authority(scheme, host, port)}{path}"
                        connection.putrequest(method, request_target, skip_host=True, skip_accept_encoding=True)
                        for name, value in headers:
                            connection.putheader(name, value)
                        connection.endheaders(body if body else None)
                        with closing(connection.getresponse()) as response:
                            status = response.status
                            if use_gateway and status == 407:
                                return {"ok": False, "error": "replay_upstream_failed"}
                            if not 100 <= status <= 599:
                                raise HTTPException
                            response_reason = response.reason
                            response_headers = tuple(response.getheaders())
                            length = response.length
                            data = response.read(_BODY_BYTES + 1)
                            if length is not None and len(data) < min(length, _BODY_BYTES + 1):
                                raise HTTPException
                    finally:
                        timer.cancel()
                        timer.join()
                break
            except OSError as error:
                retryable = str(error).startswith(("Tunnel connection failed: 502 ", "Tunnel connection failed: 504 "))
                if not (use_gateway and retryable and index + 1 < len(attempts) and monotonic() < deadline):
                    raise
    except TimeoutError:
        return {"ok": False, "error": "replay_timeout"}
    except ssl.SSLCertVerificationError:
        return {"ok": False, "error": "replay_tls_untrusted"}
    except ssl.SSLError:
        return {"ok": False, "error": "replay_tls_failed"}
    except OSError as error:
        if use_gateway and str(error).startswith("Tunnel connection failed"):
            return {"ok": False, "error": "replay_upstream_failed"}
        return {"ok": False, "error": "replay_timeout" if monotonic() >= deadline else "replay_failed"}
    except (HTTPException, ValueError):
        return {"ok": False, "error": "replay_timeout" if monotonic() >= deadline else "replay_failed"}

    finished = monotonic()
    if finished >= deadline:
        return {"ok": False, "error": "replay_timeout"}
    preview = data[:_BODY_BYTES]
    body_truncated = len(data) > len(preview)
    bounded_headers = _bounded_headers(response_headers)
    reason = _clip(response_reason, 128)
    return {
        "ok": True, "status": status, "reason": visible_text(reason, multiline=False),
        "headers": _visible_headers(bounded_headers),
        "bodyBase64": b64encode(preview).decode("ascii"),
        "bodyPreviewBytes": len(preview),
        "bodyBytes": _count(length) if body_truncated else len(data),
        "previewTruncated": body_truncated or reason != response_reason or bounded_headers != response_headers,
        "durationMs": (finished - started) * 1000,
    }


def _replay_parameters(command: object, *, live: bool) -> tuple | dict:
    fields = {"action", "id", "origin", "method", "path", "contentType", "bodyBase64"}
    optional = {"headers", "_liveSettings"} if live else {"headers", "_passphrase"}
    if (not isinstance(command, dict) or command.get("action") != "replay"
            or not fields <= command.keys() <= fields | optional):
        return {"ok": False, "error": "invalid_request"}
    destination = _replay_destination(command["origin"])
    if destination is None:
        return {"ok": False, "error": "replay_invalid_destination"}
    method, target, content_type, encoded = (command[key] for key in ("method", "path", "contentType", "bodyBase64"))
    if (not isinstance(method, str) or not 1 <= len(method) <= 64 or not _HTTP_TOKEN.fullmatch(method)
            or not isinstance(target, str) or not _REPLAY_PATH.fullmatch(target)
            or target.startswith("//") or "\\" in target or "#" in target
            or not isinstance(content_type, str) or not _REPLAY_TYPE.fullmatch(content_type)
            or not isinstance(encoded, str) or len(encoded) > ((_BODY_BYTES + 2) // 3) * 4):
        return {"ok": False, "error": "invalid_request"}
    try:
        body = b64decode(encoded, validate=True)
    except ValueError:
        return {"ok": False, "error": "invalid_request"}
    if len(body) > _BODY_BYTES:
        return {"ok": False, "error": "invalid_request"}
    headers = _replay_headers(command.get("headers", []), content_type, *destination, method, body)
    if headers is None:
        return {"ok": False, "error": "invalid_request"}
    return (*destination, method, target, headers, body)


def replay_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    prepared = _replay_parameters(command, live=False)
    if isinstance(prepared, dict):
        return prepared

    # Use the same read-only verification as the selected message inspector. No
    # captured endpoint, headers or body are taken from its result.
    source_request = {"action": "message", "id": command["id"]}
    if "_passphrase" in command:
        source_request["_passphrase"] = command["_passphrase"]
    source = read_project(path, source_request, expected_stamp=expected_stamp)
    if not source["ok"]:
        return {"ok": False, "error": "replay_failed" if source["error"] == "project_read_failed" else source["error"]}
    settings_request = dict(source_request, action="listenerSettingsLoad")
    settings_request.pop("id")
    settings = read_project(path, settings_request, expected_stamp=expected_stamp)
    if not settings["ok"]:
        return {"ok": False, "error": settings["error"]}
    try:
        network = listener_network_settings(settings["settings"])
    except InvalidListenerSettings:
        return {"ok": False, "error": "listener_settings_load_failed"}
    return _send_replay(*prepared, network)


def replay_live_project(path: Path, command: object, *, expected_stamp: str) -> dict:
    """Send after the native host verified the source in its active capture writer."""
    if (not path.is_absolute() or path.suffix.casefold() not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX)
            or not 1 <= len(expected_stamp) <= 160):
        return {"ok": False, "error": "invalid_request"}
    prepared = _replay_parameters(command, live=True)
    if isinstance(prepared, dict):
        return prepared
    try:
        _id(command["id"])
        network = listener_network_settings(command["_liveSettings"])
    except (KeyError, ValueError, InvalidListenerSettings):
        return {"ok": False, "error": "invalid_request"}
    return _send_replay(*prepared, network)


def _encode_reply(reply: dict) -> bytes:
    return json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _reply_frame(reply: dict) -> bytes:
    data = _encode_reply(reply)
    if "snapshot" in reply:
        if len(data) + 1 > _LARGE_DOCUMENT_FRAME_BYTES:
            data = b'{"ok":false,"error":"workbench_load_failed"}'
    elif "organizer" in reply:
        if len(data) + 1 > _LARGE_DOCUMENT_FRAME_BYTES:
            error = "organizer_save_unconfirmed" if "_projectStamp" in reply else "organizer_load_failed"
            data = _encode_reply({"ok": False, "error": error})
    elif "scope" in reply:
        if len(data) + 1 > _SCOPE_FRAME_BYTES:
            error = "scope_save_unconfirmed" if "_projectStamp" in reply else "scope_load_failed"
            data = _encode_reply({"ok": False, "error": error})
    elif "filters" in reply:
        if len(data) + 1 > _HISTORY_FILTER_FRAME_BYTES:
            data = b'{"ok":false,"error":"history_filters_failed"}'
    elif len(data) + 1 > _REPLY_BYTES:
        data = b'{"ok":false,"error":"project_read_failed"}'
    return data + b"\n"


def _unique_json_object(fields: list[tuple[str, object]]) -> dict:
    result = dict(fields)
    if len(result) != len(fields):
        raise ValueError("Duplicate command field")
    return result


def main() -> None:
    if len(sys.argv) == 6 and sys.argv[1] == "--desktop-browser-ca-trust":
        from .browser_ca_profile import provision_profile_ca

        profile, ca_path, fingerprint, chromium_version = sys.argv[2:]
        if provision_profile_ca(Path(profile), Path(ca_path), fingerprint, chromium_version):
            sys.stdout.write(fingerprint)
            return
        raise SystemExit(1)
    reply = {"ok": False, "error": "invalid_request"}
    extended = {"--desktop-project-annotate": annotate_project, "--desktop-project-replay": replay_project,
                "--desktop-project-replay-live": replay_live_project,
                _WORKBENCH_SAVE_MODE: save_workbench_project, _SCOPE_SAVE_MODE: save_scope_project,
                _LISTENER_SETTINGS_SAVE_MODE: save_listener_settings_project,
                _ORGANIZER_SAVE_MODE: save_organizer_project, _EVIDENCE_SAVE_MODE: _save_report_project,
                _HAR_IMPORT_MODE: import_har_project, _HISTORY_FILTER_MODE: change_history_filter,
                _ENCRYPTED_COPY_MODE: _run_encrypted_copy,
                _CA_ENSURE_MODE: ca_action_project, _CA_EXPORT_MODE: ca_action_project}
    modes = ("--desktop-project-read", "--desktop-project-create", *extended)
    if len(sys.argv) in (3, 4) and sys.argv[1] in modes:
        mode = sys.argv[1]
        if mode in (_WORKBENCH_SAVE_MODE, _ORGANIZER_SAVE_MODE):
            limit = _LARGE_DOCUMENT_FRAME_BYTES
        elif mode == _SCOPE_SAVE_MODE:
            limit = _SCOPE_FRAME_BYTES
        elif mode == "--desktop-project-replay-live":
            limit = _REPLAY_LIVE_COMMAND_BYTES
        else:
            limit = _EXTENDED_COMMAND_BYTES if mode in extended or mode == "--desktop-project-read" else _COMMAND_BYTES
        input_bytes = sys.stdin.buffer.read(limit + 1)
        if len(input_bytes) <= limit:
            try:
                unique_fields = _unique_json_object if mode in (
                    "--desktop-project-read", _ENCRYPTED_COPY_MODE, _LISTENER_SETTINGS_SAVE_MODE, _EVIDENCE_SAVE_MODE,
                    _CA_ENSURE_MODE, _CA_EXPORT_MODE, "--desktop-project-replay-live",
                ) else None
                command = json.loads(input_bytes, object_pairs_hook=unique_fields)
            except (ValueError, RecursionError):
                pass
            else:
                if mode == "--desktop-project-create":
                    if len(sys.argv) == 3 and command == {"action": "create"}:
                        reply = create_project(Path(sys.argv[2]))
                elif mode in extended:
                    if len(sys.argv) == 4:
                        if mode not in (_CA_ENSURE_MODE, _CA_EXPORT_MODE) or (
                            isinstance(command, dict) and command.get("action") == (
                                "caEnsure" if mode == _CA_ENSURE_MODE else "caExport"
                            )
                        ):
                            reply = extended[mode](Path(sys.argv[2]), command, expected_stamp=sys.argv[3])
                else:
                    action = command.get("action") if isinstance(command, dict) else None
                    if (action == "open") == (len(sys.argv) == 3) and (
                        len(input_bytes) <= _COMMAND_BYTES
                        or action in ("harPreview", "apiCompare", "history", "resourceSummary", "resourceReportPreview")
                    ):
                        stamp = sys.argv[3] if len(sys.argv) == 4 else None
                        reply = read_project(Path(sys.argv[2]), command, expected_stamp=stamp)
    sys.stdout.buffer.write(_reply_frame(reply))


if __name__ == "__main__":
    main()
