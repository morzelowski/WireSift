"""Create or read a project explicitly chosen in a native desktop dialog."""

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory

from .message_preview import inline_http_message_text, visible_text
from .model import Annotation, HttpMessagePreview
from .project import (
    ENCRYPTED_PROJECT_SUFFIX, PROJECT_ERRORS, AnnotationSaveUnconfirmed, Project, ProjectBusyError,
    ProjectChangedError, ProjectEncryptionUnavailable, ProjectFormatError, ProjectUnlockError,
    closed_project_signature, save_closed_annotation, valid_annotation_note,
)
from .project_file import ProjectPublishDurabilityError, publish_project, require_unused_project_path
from .resource_map import history_address

_PAGE_SIZE = 50
_QUERY_LIMIT = 256
_COMMAND_BYTES = 8192
_ANNOTATION_COMMAND_BYTES = 32768
_PASSPHRASE_BYTES = 1024
_REPLY_BYTES = 512 * 1024
_SQLITE_ID_MAX = 2**63 - 1
_JS_INTEGER_MAX = 2**53 - 1
_HEADER_COUNT = 20
_HEADER_VALUE_LENGTH = 512
_BODY_BYTES = 4096
_RENDERED_TEXT = 16000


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


def _history_request(command: dict) -> tuple[str, int | None]:
    query = command.get("query", "")
    cursor = command.get("before")
    if not isinstance(query, str) or len(query) > _QUERY_LIMIT or "\0" in query:
        raise ValueError("Invalid history search")
    query.encode("utf-8")
    return query, None if cursor is None else _id(cursor)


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


def _history(project: Project, path: Path, query: str, before: int | None) -> dict:
    rows = project.history(query, before_id=before, limit=_PAGE_SIZE + 1)
    visible = []
    for row in rows[:_PAGE_SIZE]:
        if type(row.status) is not int or not 100 <= row.status <= 599:
            continue
        host, target, _ = history_address(row.url, limit=1024)
        duration = _count(row.duration_ns)
        started = ""
        if type(row.started_ns) is int and 0 <= row.started_ns <= _SQLITE_ID_MAX:
            started = datetime.fromtimestamp(row.started_ns / 1e9, timezone.utc).isoformat(timespec="milliseconds")
        visible.append({
            "id": str(row.id), "method": visible_text(_clip(row.method, 80), multiline=False),
            "host": host, "path": target, "status": row.status,
            "bodyBytes": _count(row.response_bytes), "durationMs": None if duration is None else duration / 1e6,
            "startedAt": started, "bookmarked": row.bookmarked,
        })
    next_before = str(rows[_PAGE_SIZE - 1].id) if len(rows) > _PAGE_SIZE else None
    return {"ok": True, "project": visible_text(path.name, multiline=False), "rows": visible, "nextBefore": next_before}


def _resources(project: Project, path: Path, before: int | None) -> dict:
    page = project.http_resource_page(before_id=before)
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
        size = len(_encode_reply(row)) + (1 if rows else 0)  # Delimiter between adjacent rows.
        if size <= remaining:
            rows.append(row)
            remaining -= size
            reply["omittedCount"] -= 1
    return reply


def _message(first_line: str, preview: HttpMessagePreview) -> dict:
    headers = tuple(
        (_clip(name, 128), _clip(value, _HEADER_VALUE_LENGTH)) for name, value in (preview.headers or ())[:_HEADER_COUNT]
    )
    body = preview.body[:_BODY_BYTES]
    display = HttpMessagePreview(headers, body, preview.body_bytes)
    result = {}
    clipped = False
    for mode in ("pretty", "raw", "hex"):
        text = visible_text(inline_http_message_text(first_line, display, mode, lambda _key: ""))
        clipped |= len(text) > _RENDERED_TEXT
        result[mode] = _clip(text, _RENDERED_TEXT)
    return {
        **result,
        "headers": [{"name": visible_text(name, multiline=False), "value": visible_text(value, multiline=False)}
                    for name, value in headers],
        "headersOmitted": preview.headers is None,
        "previewTruncated": clipped or preview.body_bytes > len(body) or headers != (preview.headers or ()),
        "bodyBytes": _count(preview.body_bytes),
        "bodyPreviewBytes": len(body),
    }


def _selected_exchange(project: Project, exchange_id: int) -> dict:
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
    request["previewTruncated"] |= line_truncated
    return {
        "ok": True, "id": str(exchange_id), "method": method, "url": url, "status": exchange.status,
        "request": request,
        "response": _message(f"HTTP {exchange.status}", exchange.response),
        "annotation": None if annotation is None else {"note": annotation.note, "bookmarked": annotation.bookmarked},
    }


def read_project(path: Path, command: object, *, expected_stamp: str | None = None) -> dict:
    if not isinstance(command, dict):
        return {"ok": False, "error": "invalid_request"}
    action = command.get("action")
    if action not in ("open", "history", "resources", "message"):
        return {"ok": False, "error": "invalid_request"}
    if action == "resources" and not command.keys() <= {"action", "before", "_passphrase"}:
        return {"ok": False, "error": "invalid_request"}
    try:
        query, before = _history_request(command)
        exchange_id = _id(command.get("id")) if action == "message" else None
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
        with closing(Project(path, create=False, read_only=True, password=password)) as project:
            if action == "resources":
                result = _resources(project, path, before)
            elif exchange_id is not None:
                result = _selected_exchange(project, exchange_id)
            else:
                result = _history(project, path, query, before)
        if closed_project_signature(path) != before_read:
            return {"ok": False, "error": "project_changed"}
        if action == "open":
            result["_projectStamp"] = stamp
        return result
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
    except (*PROJECT_ERRORS, TypeError, RecursionError, OverflowError):
        return {"ok": False, "error": "project_read_failed"}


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


def _encode_reply(reply: dict) -> bytes:
    return json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _reply_frame(reply: dict) -> bytes:
    data = _encode_reply(reply)
    if len(data) + 1 > _REPLY_BYTES:
        data = b'{"ok":false,"error":"project_read_failed"}'
    return data + b"\n"


def main() -> None:
    reply = {"ok": False, "error": "invalid_request"}
    modes = ("--desktop-project-read", "--desktop-project-create", "--desktop-project-annotate")
    if len(sys.argv) in (3, 4) and sys.argv[1] in modes:
        mode = sys.argv[1]
        limit = _ANNOTATION_COMMAND_BYTES if mode == "--desktop-project-annotate" else _COMMAND_BYTES
        input_bytes = sys.stdin.buffer.read(limit + 1)
        if len(input_bytes) <= limit:
            try:
                command = json.loads(input_bytes)
            except (ValueError, RecursionError):
                pass
            else:
                if mode == "--desktop-project-create":
                    if len(sys.argv) == 3 and command == {"action": "create"}:
                        reply = create_project(Path(sys.argv[2]))
                elif mode == "--desktop-project-annotate":
                    if len(sys.argv) == 4:
                        reply = annotate_project(Path(sys.argv[2]), command, expected_stamp=sys.argv[3])
                else:
                    is_open = isinstance(command, dict) and command.get("action") == "open"
                    if is_open == (len(sys.argv) == 3):
                        stamp = sys.argv[3] if len(sys.argv) == 4 else None
                        reply = read_project(Path(sys.argv[2]), command, expected_stamp=stamp)
    sys.stdout.buffer.write(_reply_frame(reply))


if __name__ == "__main__":
    main()
