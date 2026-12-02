"""Serve the bounded, local WireSift history tool over MCP stdio."""

from __future__ import annotations

import json
import os
import queue
import re
import secrets
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from time import monotonic

from . import __version__
from .mcp_history import HTTP_METHODS, MAX_RESULTS, ProjectHistoryReader
from .project import PROJECT_ERRORS


PROTOCOL_VERSION = "2026-07-28"
_META = "io.modelcontextprotocol/"
_SERVER = {"name": "wiresift", "title": "WireSift", "version": __version__}
_VERSION_FORMAT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_SCOPE_SIZE = 24
_MAX_FRAME = 16_384
_MAX_QUEUED = 16
_MAX_ID = (1 << 63) - 1
_MAX_CALLS_PER_SECOND = 8
_TOOL_NAME = "search_http_history"
_UNCACHED = {"ttlMs": 0, "cacheScope": "private"}
_INPUT = {
    "scope": {"type": "string", "minLength": _SCOPE_SIZE, "maxLength": _SCOPE_SIZE},
    "method": {"type": "string", "enum": list(HTTP_METHODS)},
    "status": {"type": "integer", "minimum": 100, "maximum": 599},
    "before_id": {"type": "integer", "minimum": 1, "maximum": _MAX_ID},
    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS},
}
_ROW = {
    "id": {"type": "integer"},
    "method": _INPUT["method"],
    "status": _INPUT["status"],
    "duration_ns": {"type": "integer", "minimum": 0},
    "request_bytes": {"type": "integer", "minimum": 0},
    "response_bytes": {"type": "integer", "minimum": 0},
}
_TOOL = {
    "name": _TOOL_NAME,
    "description": (
        "Read a page of redacted HTTP history from a locally approved WireSift project. "
        "The first successful call returns a scope. Include it on subsequent calls. "
        "Use next_before_id as before_id to load the next page."
    ),
    "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    "inputSchema": {"type": "object", "properties": _INPUT, "additionalProperties": False},
    "outputSchema": {
        "type": "object", "required": ["rows", "next_before_id", "scope"], "additionalProperties": False,
        "properties": {
            "scope": _INPUT["scope"],
            "next_before_id": {"type": ["integer", "null"]},
            "rows": {"type": "array", "maxItems": MAX_RESULTS, "items": {
                "type": "object", "properties": _ROW, "required": list(_ROW), "additionalProperties": False,
            }},
        },
    },
}


def _error(request_id: int | str | None, code: int, message: str, *, data: dict | None = None) -> dict:
    result = {"jsonrpc": "2.0", "error": {"code": code, "message": message}}
    if request_id is not None:
        result["id"] = request_id
    if data is not None:
        result["error"]["data"] = data
    return result


def _result(request_id: int | str, fields: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": {
        "resultType": "complete", "_meta": {_META + "serverInfo": _SERVER}, **fields,
    }}


def _tool_error(message: str) -> dict:
    return {"isError": True, "content": [{"type": "text", "text": message}]}


def _valid_arguments(arguments: object) -> bool:
    if not isinstance(arguments, dict) or arguments.keys() - _INPUT.keys():
        return False
    for key, value in arguments.items():
        if key == "scope":
            if not isinstance(value, str) or len(value) != _SCOPE_SIZE:
                return False
        elif key == "method":
            if not isinstance(value, str) or value not in HTTP_METHODS:
                return False
        elif type(value) is not int or not _INPUT[key]["minimum"] <= value <= _INPUT[key]["maximum"]:
            return False
    return True


class HistoryServer:
    def __init__(self, approve: Callable[[str | None, Callable[[], bool]], ProjectHistoryReader | None],
                 dismiss_approval: Callable[[], None]):
        self._approve = approve
        self._dismiss_approval = dismiss_approval
        self._reader = None
        self._scope = None
        self._decided = False
        self._initial_request = None
        self._calls: deque[float] = deque()

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None
        self._scope = None
        self._decided = True
        self._initial_request = None

    def _discard_approval(self) -> None:
        self.close()
        self._decided = False
        self._dismiss_approval()

    def reconcile_approval(self) -> None:
        request = self._initial_request
        if request is not None:
            if request.delivered.is_set():
                self._initial_request = None
            elif request.cancelled.is_set():
                self._discard_approval()

    def respond(self, request: Request, interrupted: Callable[[], bool]) -> dict | None:
        self.reconcile_approval()
        if interrupted():
            return None
        if request.parse_error:
            return _error(None, -32700, "Parse error")
        message, request_id = request.message, request.id
        if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                or not isinstance(message.get("method"), str) or request_id is None):
            return _error(request_id, -32600, "Invalid request")
        method, params = message["method"], message.get("params", {})
        if method == "initialize":
            return _error(request_id, -32601, f"WireSift supports MCP {PROTOCOL_VERSION} via server/discover")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return _error(request_id, -32602, "Missing MCP request metadata")
        version = meta.get(_META + "protocolVersion")
        capabilities = meta.get(_META + "clientCapabilities")
        client = meta.get(_META + "clientInfo")
        if not isinstance(version, str) or not _VERSION_FORMAT.fullmatch(version) or not isinstance(capabilities, dict):
            return _error(request_id, -32602, "Invalid MCP request metadata")
        client_name = None
        if _META + "clientInfo" in meta:
            if not isinstance(client, dict) or not all(isinstance(client.get(key), str) for key in ("name", "version")):
                return _error(request_id, -32602, "Invalid MCP client information")
            client_name = client["name"]
        if version != PROTOCOL_VERSION:
            return _error(request_id, -32022, "Unsupported protocol version",
                          data={"supported": [PROTOCOL_VERSION], "requested": version})
        if method == "server/discover":
            return _result(request_id, {
                **_UNCACHED, "supportedVersions": [PROTOCOL_VERSION], "capabilities": {"tools": {}},
            })
        if method == "tools/list":
            if "cursor" in params:
                return _error(request_id, -32602, "Unknown tool list cursor")
            return _result(request_id, {**_UNCACHED, "tools": [_TOOL]})
        if method != "tools/call":
            return _error(request_id, -32601, "Method not found")
        if params.get("name") != _TOOL_NAME or not isinstance(params.get("arguments", {}), dict):
            return _error(request_id, -32602, "Invalid tool call")
        fields = self._search(params.get("arguments", {}), client_name, request, interrupted)
        return None if interrupted() else _result(request_id, fields)

    def _search(self, arguments: dict, client: str | None, request: Request,
                interrupted: Callable[[], bool]) -> dict:
        now = monotonic()
        while self._calls and now - self._calls[0] >= 1:
            self._calls.popleft()
        if len(self._calls) >= _MAX_CALLS_PER_SECOND:
            return _tool_error("Too many history requests. Try again shortly.")
        self._calls.append(now)
        if not _valid_arguments(arguments):
            return _tool_error("Use the history tool's supported filters and page size.")
        arguments = arguments.copy()
        scope = arguments.pop("scope", None)
        if not self._decided and scope is None:
            reader = self._approve(client, interrupted)
            if interrupted():
                if reader is not None:
                    reader.close()
                    self._dismiss_approval()
                return _tool_error("The history request was cancelled.")
            self._decided = True
            self._reader = reader
            if self._reader is not None:
                self._scope = secrets.token_urlsafe(18)
                self._initial_request = request
                scope = self._scope
        if interrupted() or self._reader is None or self._scope is None or scope != self._scope:
            return _tool_error("A matching, locally approved WireSift project scope is required.")
        try:
            content = {**self._reader.search(**arguments), "scope": self._scope}
        except PROJECT_ERRORS:
            if self._initial_request is request:
                self._discard_approval()
            return _tool_error("WireSift could not read the approved project history.")
        return {"structuredContent": content, "content": [{"type": "text", "text": json.dumps(content)}]}


def _request_id(value: object) -> int | str | None:
    if type(value) is int or isinstance(value, str):
        return value
    return None


@dataclass
class Request:
    message: object = None
    id: int | str | None = None
    parse_error: bool = False
    cancelled: threading.Event = field(default_factory=threading.Event)
    delivered: threading.Event = field(default_factory=threading.Event)


def _reject_json_constant(_: str) -> None:
    raise ValueError("Invalid JSON constant")


class Stdio:
    """Move bounded frames off the desktop thread and detect disconnects during approval."""

    def __init__(self, stdin: int, stdout: int):
        self.closed = threading.Event()
        self.requests: queue.Queue[Request] = queue.Queue(_MAX_QUEUED)
        self._replies: queue.Queue[tuple[Request, bytes]] = queue.Queue(_MAX_QUEUED)
        self._pending: dict[int | str, Request] = {}
        self._lock = threading.Lock()
        if os.name == "nt":
            import msvcrt

            msvcrt.setmode(stdin, os.O_BINARY)
            msvcrt.setmode(stdout, os.O_BINARY)
        threading.Thread(target=self._read, args=(stdin,), daemon=True, name="WireSift MCP input").start()
        threading.Thread(target=self._write, args=(stdout,), daemon=True, name="WireSift MCP output").start()

    def send(self, request: Request, response: dict | None) -> None:
        if response is None or self.closed.is_set() or request.cancelled.is_set():
            self._forget(request)
            return
        encoded = json.dumps(response, separators=(",", ":")).encode("ascii") + b"\n"
        try:
            self._replies.put_nowait((request, encoded))
        except queue.Full:
            self.closed.set()

    def _forget(self, request: Request) -> None:
        if request.id is not None:
            with self._lock:
                self._pending.pop(request.id, None)

    def _accept(self, line: bytes) -> None:
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            self.requests.put_nowait(Request(parse_error=True))
            return
        request_id = _request_id(message.get("id")) if isinstance(message, dict) else None
        if isinstance(message, dict) and "id" not in message and message.get("jsonrpc") == "2.0":
            if message.get("method") == "notifications/cancelled" and isinstance(message.get("params"), dict):
                cancelled_id = _request_id(message["params"].get("requestId"))
                with self._lock:
                    pending = self._pending.get(cancelled_id)
                    if pending is not None:
                        pending.cancelled.set()
                return
            if isinstance(message.get("method"), str):
                return
        request = Request(message, request_id)
        if request_id is not None:
            with self._lock:
                if request_id in self._pending:
                    self.closed.set()
                    return
                self._pending[request_id] = request
        self.requests.put_nowait(request)

    def _read(self, stdin: int) -> None:
        pending = b""
        try:
            while not self.closed.is_set() and (chunk := os.read(stdin, 4096)):
                lines = (pending + chunk).split(b"\n")
                pending = lines.pop()
                if len(pending) > _MAX_FRAME:
                    return
                for line in lines:
                    if self.closed.is_set() or len(line) > _MAX_FRAME:
                        return
                    self._accept(line)
        except (OSError, queue.Full):
            pass
        finally:
            self.closed.set()

    def _write(self, stdout: int) -> None:
        try:
            while not self.closed.is_set():
                try:
                    request, encoded = self._replies.get(timeout=0.1)
                except queue.Empty:
                    continue
                try:
                    if request.cancelled.is_set():
                        continue
                    remaining = memoryview(encoded)
                    while remaining and not self.closed.is_set():
                        remaining = remaining[os.write(stdout, remaining):]
                    if not remaining:
                        request.delivered.set()
                finally:
                    self._forget(request)
        except OSError:
            self.closed.set()
