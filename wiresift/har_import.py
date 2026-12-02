"""Read a local HAR as bounded observations without opening its URLs."""

from base64 import b64decode
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from .message_preview import visible_text
from .model import Exchange, ImportedHarExchange
from .resource_map import resource_observation

HAR_ENTRY_LIMIT = 200
HAR_FILE_LIMIT = 16 * 1024 * 1024
HAR_SOURCE_PATH_BYTES = 8192
HAR_BODY_LIMIT = 16 * 1024
_HEADER_COUNT = 128
_HEADER_VALUE_BYTES = 2048
_HEADER_NAME = re.compile(r"[a-zA-Z0-9!#$%&'*+\-.^_`|~]{1,128}")
_HEADER_CONTROLS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_URL_BYTES = 8192
_SOURCE_NAME_CHARS = 180
_SQLITE_INT_MAX = 2**63 - 1
_MAX_OBSERVED_SIZE = 2**53 - 1
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class HarInvalid(ValueError):
    """The selected file is not a supported HAR archive."""


class HarLimit(ValueError):
    """The selected archive exceeds the file size limit."""


class HarSourceChanged(ValueError):
    """The selected archive could not be matched to the reviewed bytes."""


@dataclass(frozen=True, slots=True)
class HarArchive:
    digest: str
    name: str
    entries: tuple[ImportedHarExchange, ...]
    omitted_count: int


def _read_file(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise HarInvalid("The HAR archive must be a regular file")
        if info.st_size > HAR_FILE_LIMIT:
            raise HarLimit("The HAR archive exceeds the file size limit")
        data = stream.read(HAR_FILE_LIMIT + 1)
        if len(data) > HAR_FILE_LIMIT:
            raise HarLimit("The HAR archive exceeds the file size limit")
    return data


def _invalid_constant(_value: str) -> None:
    raise ValueError("Nonfinite JSON number")


def read_har(path: Path, *, expected_digest: str | None = None) -> HarArchive:
    """Return the reviewed archive digest and its first bounded page of entries."""
    try:
        raw = _read_file(path)
    except (OSError, HarInvalid, HarLimit) as error:
        if expected_digest is not None:
            raise HarSourceChanged("The selected archive changed before import") from None
        if isinstance(error, OSError):
            raise HarInvalid("The HAR archive could not be read") from None
        raise

    digest = sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise HarSourceChanged("The selected archive changed before import")
    try:
        document = json.loads(raw.decode("utf-8-sig"), parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise HarInvalid("The archive is not valid UTF-8 JSON") from None
    log = document.get("log") if isinstance(document, dict) else None
    source = log.get("entries") if isinstance(log, dict) and log.get("version") == "1.2" else None
    if not isinstance(source, list):
        raise HarInvalid("The file is missing a HAR 1.2 entries list")
    entries = []
    for index, value in enumerate(source[:HAR_ENTRY_LIMIT], 1):
        entry = _entry(index, value)
        if entry is not None:
            entries.append(entry)
    name = visible_text(path.name, multiline=False).replace("\\", "_")
    if len(name) > _SOURCE_NAME_CHARS:
        name = name[:_SOURCE_NAME_CHARS - 1] + "…"
    return HarArchive(digest, name, tuple(entries), len(source) - len(entries))


def _started_ns(value: object) -> int | None:
    if not isinstance(value, str) or not 19 <= len(value) <= 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            return None
        elapsed = parsed - _EPOCH
    except (ValueError, OverflowError):
        return None
    result = ((elapsed.days * 86400 + elapsed.seconds) * 1_000_000 + elapsed.microseconds) * 1000
    return result if 0 <= result <= _SQLITE_INT_MAX else None


def _duration_ns(value: object) -> int | None:
    if type(value) not in (int, float) or not 0 <= value <= _SQLITE_INT_MAX / 1_000_000:
        return None
    # Keep a duration only if the resulting value fits the storage integer.
    result = round(value * 1_000_000)
    return result if result <= _SQLITE_INT_MAX else None


def _valid_url(value: object, method: str, status: int) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= _URL_BYTES or "#" in value or "\\" in value:
        return False
    try:
        return len(value.encode("utf-8")) <= _URL_BYTES and resource_observation(0, value, method, status) is not None
    except (ValueError, UnicodeError):
        return False


def _headers(value: object) -> tuple[tuple[tuple[str, str], ...], bool]:
    if not isinstance(value, list):
        return (), True
    headers = []
    for field in value[:_HEADER_COUNT]:
        if not isinstance(field, dict):
            continue
        name, text = field.get("name"), field.get("value")
        if (not isinstance(name, str) or not _HEADER_NAME.fullmatch(name)
                or not isinstance(text, str) or len(text) > _HEADER_VALUE_BYTES
                or _HEADER_CONTROLS.search(text)):
            continue
        try:
            if len(text.encode("utf-8")) <= _HEADER_VALUE_BYTES:
                headers.append((name, text))
        except UnicodeEncodeError:
            pass
    return tuple(headers), len(headers) != len(value)


def _known_size(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= _MAX_OBSERVED_SIZE else None


def _body(content: object, size: int | None) -> tuple[bytes, int, bool]:
    if not isinstance(content, dict) or "text" not in content:
        has_parameter_representation = isinstance(content, dict) and bool(content.get("params"))
        return b"", size or 0, size != 0 or has_parameter_representation
    text = content.get("text")
    encoding = content.get("encoding")
    if not isinstance(text, str) or encoding not in (None, "", "base64"):
        return b"", size or 0, True
    try:
        data = b64decode(text, validate=True) if encoding == "base64" else text.encode("utf-8")
    except ValueError:
        return b"", size or 0, True
    total = max(len(data), size or 0)
    incomplete = size is None or size != len(data) or len(data) > HAR_BODY_LIMIT
    return data[:HAR_BODY_LIMIT], total, incomplete


def _entry(index: int, value: object) -> ImportedHarExchange | None:
    if not isinstance(value, dict):
        return None
    request, response = value.get("request"), value.get("response")
    if not isinstance(request, dict) or not isinstance(response, dict):
        return None
    method, url, status = request.get("method"), request.get("url"), response.get("status")
    if (not isinstance(method, str) or not 1 <= len(method) <= 80
            or type(status) is not int or not 100 <= status <= 599 or not _valid_url(url, method, status)):
        return None
    started = _started_ns(value.get("startedDateTime"))
    if started is None:
        return None
    duration = _duration_ns(value.get("time"))
    request_headers, request_headers_incomplete = _headers(request.get("headers"))
    response_headers, response_headers_incomplete = _headers(response.get("headers"))
    request_body, request_size, request_body_incomplete = _body(
        request.get("postData"), _known_size(request.get("bodySize")),
    )
    content = response.get("content")
    response_size_hint = _known_size(content.get("size")) if isinstance(content, dict) else None
    if response_size_hint is None or (
        isinstance(extension := value.get("_wiresift"), dict) and extension.get("responseContentOmitted") is True
    ):
        response_size_hint = _known_size(response.get("bodySize"))
    response_body, response_size, response_body_incomplete = _body(content, response_size_hint)
    exchange = Exchange(
        started, duration or 0, method, url, status, request_headers, response_headers,
        request_body, response_body, request_size, response_size,
    )
    return ImportedHarExchange(
        exchange, index, request_headers_incomplete or request_body_incomplete,
        response_headers_incomplete or response_body_incomplete, duration is not None,
    )
