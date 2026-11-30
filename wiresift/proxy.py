"""Bounded HTTP/1.1 recording proxy for one explicitly configured local origin."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException, HTTPMessage, HTTPResponse
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit

from .model import Exchange


PREVIEW_LIMIT = 16 * 1024
HEADER_LIMIT = 64 * 1024
CHUNK_SIZE = 64 * 1024
WORKER_LIMIT = 16
IDLE_TIMEOUT = 5.0
CONNECTION_LIFETIME = 30.0
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_LENGTH = re.compile(r"[0-9]{1,19}")
_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-connection", "proxy-authorization",
    "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
}
_BODYLESS_STATUS = {204, 205, 304}

Headers = tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _Origin:
    host: str
    port: int

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == 80 else f"{host}:{self.port}"

    @property
    def dial_host(self) -> str:
        # A numeric address keeps proxy routing independent of the host resolver.
        return "127.0.0.1" if self.host == "localhost" else self.host


class _Problem(Exception):
    def __init__(self, status: HTTPStatus):
        self.status = status


def _origin_from_url(url: str) -> _Origin:
    parts = urlsplit(url)
    if (parts.scheme != "http" or not parts.hostname or parts.username is not None
            or parts.netloc.endswith(":") or "%" in parts.hostname or parts.port == 0):
        raise ValueError("Enter an HTTP URL for a loopback origin.")
    if parts.hostname == "localhost":
        return _Origin("localhost", parts.port or 80)
    address = ipaddress.ip_address(parts.hostname)
    if not address.is_loopback:
        raise ValueError("Enter an HTTP URL for a loopback origin.")
    return _Origin(address.compressed, parts.port or 80)


def _parse_origin(url: str) -> _Origin:
    try:
        parts = urlsplit(url)
        if (not url.isascii() or any(char.isspace() or ord(char) < 32 for char in url)
                or parts.path not in ("", "/") or "?" in url or "#" in url):
            raise ValueError
        return _origin_from_url(url)
    except ValueError:
        raise ValueError("Enter an HTTP URL for a loopback origin.") from None


def _header_values(headers: Headers, name: str) -> list[str]:
    return [value for key, value in headers if key.lower() == name]


def _checked_headers(message: HTTPMessage, error: HTTPStatus) -> Headers:
    headers = tuple(message.raw_items())
    if message.defects or any(
        not _TOKEN.fullmatch(name) or any(
            (ord(char) < 32 and char != "\t") or ord(char) == 127 or ord(char) > 255
            for char in value
        )
        for name, value in headers
    ):
        raise _Problem(error)
    return headers


def _content_length(headers: Headers, error: HTTPStatus) -> int | None:
    values = _header_values(headers, "content-length")
    if not values:
        return None
    if len(values) != 1 or not _LENGTH.fullmatch(values[0].strip(" \t")):
        raise _Problem(error)
    return int(values[0])


def _end_to_end(headers: Headers) -> Headers:
    nominated = {
        token.strip().lower()
        for value in _header_values(headers, "connection") + _header_values(headers, "proxy-connection")
        for token in value.split(",")
    }
    excluded = _HOP_HEADERS | nominated | {"content-length"}
    return tuple((name, value) for name, value in headers if name.lower() not in excluded)


def _abort_socket(connection: socket.socket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _HeaderBudget:
    def __init__(self, stream, size_error: HTTPStatus, eof_error: HTTPStatus):
        self._stream = stream
        self._size_error = size_error
        self._eof_error = eof_error
        self._remaining = HEADER_LIMIT

    def readline(self, limit: int) -> bytes:
        line = self._stream.readline(min(limit, self._remaining + 1))
        if not line:
            raise _Problem(self._eof_error)
        self._remaining -= len(line)
        if self._remaining < 0:
            raise _Problem(self._size_error)
        return line

    def close(self) -> None:
        self._stream.close()


class _Response(HTTPResponse):
    def begin(self) -> None:
        stream = self.fp
        self.fp = _HeaderBudget(stream, HTTPStatus.BAD_GATEWAY, HTTPStatus.BAD_GATEWAY)
        try:
            super().begin()
        finally:
            if self.fp is not None:
                self.fp = stream


class _Upstream(HTTPConnection):
    response_class = _Response


@dataclass
class _ActiveConnection:
    deadline: float
    upstream: socket.socket | None = None
    failed: bool = False


class _Server(ThreadingMixIn, HTTPServer):
    request_queue_size = WORKER_LIMIT
    allow_reuse_address = False
    allow_reuse_port = False
    # http.server otherwise resolves the listening address for a display name.
    server_name = "localhost"

    def __init__(self, port: int, origin: _Origin, on_exchange: Callable[[Exchange], None]):
        self.origin = origin
        self.on_exchange = on_exchange
        self._slots = threading.BoundedSemaphore(WORKER_LIMIT)
        self._lock = threading.Lock()
        self._active: dict[socket.socket, _ActiveConnection] = {}
        self._dropped = 0
        self._failed = 0
        super().__init__(("127.0.0.1", port), _Handler)

    def server_bind(self) -> None:
        # TCPServer binds the socket without the HTTPServer reverse lookup.
        super(HTTPServer, self).server_bind()
        self.server_port = self.server_address[1]

    @property
    def dropped_connections(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def failed_connections(self) -> int:
        with self._lock:
            return self._failed

    def report_failure(self, request: socket.socket) -> None:
        with self._lock:
            active = self._active.get(request)
            if active is not None and not active.failed:
                active.failed = True
                self._failed += 1

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._slots.acquire(blocking=False):
            with self._lock:
                self._dropped += 1
            self.shutdown_request(request)
            return
        try:
            request.settimeout(IDLE_TIMEOUT)
            with self._lock:
                self._active[request] = _ActiveConnection(time.monotonic() + CONNECTION_LIFETIME)
            super().process_request(request, client_address)
        except Exception:
            self._release(request)
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)

    def _release(self, request: socket.socket) -> None:
        with self._lock:
            self._active.pop(request, None)
        self._slots.release()

    def handle_error(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        self.report_failure(request)

    def track_upstream(self, request: socket.socket, upstream: socket.socket) -> None:
        with self._lock:
            active = self._active[request]
            active.upstream = upstream
            expired = active.deadline <= time.monotonic()
        if expired:
            _abort_socket(upstream)

    def service_actions(self) -> None:
        self.abort_expired(time.monotonic())

    def abort_expired(self, now: float) -> None:
        with self._lock:
            expired = [
                (request, active.upstream)
                for request, active in self._active.items()
                if active.deadline <= now
            ]
            for request, upstream in expired:
                self._active[request].deadline = 0
                _abort_socket(request)
                if upstream is not None:
                    _abort_socket(upstream)


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def log_error(self, format: str, *args: object) -> None:
        self.server.report_failure(self.connection)

    def parse_request(self) -> bool:
        stream = self.rfile
        self.rfile = _HeaderBudget(stream, HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, HTTPStatus.BAD_REQUEST)
        try:
            return super().parse_request()
        except _Problem as error:
            self.send_error(error.status)
            return False
        finally:
            self.rfile = stream

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.server.report_failure(self.connection)
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def handle_expect_100(self) -> bool:
        self.send_error(HTTPStatus.EXPECTATION_FAILED)
        return False

    def do_CONNECT(self) -> None:
        self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)

    def _target(self, headers: Headers) -> str:
        target = self.path
        if (not target.isascii() or "#" in target
                or any(ord(char) <= 32 or ord(char) == 127 for char in target)):
            raise _Problem(HTTPStatus.BAD_REQUEST)
        hosts = _header_values(headers, "host")
        if len(hosts) != 1:
            raise _Problem(HTTPStatus.BAD_REQUEST)
        try:
            host_header = hosts[0].strip(" \t")
            host = _parse_origin(f"http://{host_header}")
            if target.startswith("/"):
                origin = host
            else:
                origin = _origin_from_url(target)
                parts = urlsplit(target)
                target = parts.path or "/"
                if "?" in self.path:
                    target += f"?{parts.query}"
        except ValueError:
            raise _Problem(HTTPStatus.BAD_REQUEST) from None
        if origin != self.server.origin or host != origin:
            raise _Problem(HTTPStatus.FORBIDDEN)
        return target

    def _relay(self) -> None:
        self.close_connection = True
        response_started = False
        started_ns, start = time.time_ns(), time.perf_counter_ns()
        upstream = _Upstream(self.server.origin.dial_host, self.server.origin.port, timeout=IDLE_TIMEOUT)
        try:
            if self.request_version != "HTTP/1.1":
                raise _Problem(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED)
            request_headers = _checked_headers(self.headers, HTTPStatus.BAD_REQUEST)
            target = self._target(request_headers)
            if _header_values(request_headers, "upgrade") or _header_values(request_headers, "transfer-encoding"):
                raise _Problem(HTTPStatus.NOT_IMPLEMENTED)
            if _header_values(request_headers, "expect"):
                raise _Problem(HTTPStatus.EXPECTATION_FAILED)
            length = _content_length(request_headers, HTTPStatus.BAD_REQUEST)
            request_headers = tuple((key, value) for key, value in _end_to_end(request_headers) if key.lower() != "host")
            request_headers += (("Host", self.server.origin.authority),)
            if length is not None:
                request_headers += (("Content-Length", str(length)),)

            upstream.connect()
            self.server.track_upstream(self.connection, upstream.sock)
            upstream.putrequest(self.command, target, skip_host=True, skip_accept_encoding=True)
            for name, value in request_headers:
                upstream.putheader(name, value)
            upstream.putheader("Connection", "close")
            upstream.endheaders()
            request_preview = self._send_request_body(upstream, length or 0)

            with upstream.getresponse() as response:
                response_headers = self._response_headers(response)
                has_body = self.command != "HEAD" and response.status not in _BODYLESS_STATUS
                use_chunked = has_body and (response.chunked or response.length is None)
                response_started = True
                self.send_response_only(response.status)
                for name, value in response_headers:
                    self.send_header(name, value)
                if use_chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                response_preview, response_size = self._send_response_body(response, use_chunked) if has_body else (b"", 0)
                self.server.on_exchange(Exchange(
                    started_ns=started_ns,
                    duration_ns=time.perf_counter_ns() - start,
                    method=self.command,
                    url=f"http://{self.server.origin.authority}{target}",
                    status=response.status,
                    request_headers=request_headers,
                    response_headers=response_headers,
                    request_preview=request_preview,
                    response_preview=response_preview,
                    request_bytes=length or 0,
                    response_bytes=response_size,
                ))
        except _Problem as error:
            self._report_problem(error.status, response_started)
        except TimeoutError:
            self._report_problem(HTTPStatus.GATEWAY_TIMEOUT, response_started)
        except (OSError, HTTPException):
            self._report_problem(HTTPStatus.BAD_GATEWAY, response_started)
        finally:
            upstream.close()

    def _report_problem(self, status: HTTPStatus, response_started: bool) -> None:
        if response_started:
            self.server.report_failure(self.connection)
            return
        try:
            self.send_error(status)
        except OSError:
            pass

    def _send_request_body(self, upstream: HTTPConnection, length: int) -> bytes:
        preview = bytearray()
        remaining = length
        while remaining:
            try:
                chunk = self.rfile.read1(min(remaining, CHUNK_SIZE))
            except TimeoutError:
                raise _Problem(HTTPStatus.REQUEST_TIMEOUT) from None
            if not chunk:
                raise _Problem(HTTPStatus.BAD_REQUEST)
            upstream.send(chunk)
            preview.extend(chunk[:PREVIEW_LIMIT - len(preview)])
            remaining -= len(chunk)
        return bytes(preview)

    def _response_headers(self, response: HTTPResponse) -> Headers:
        error = HTTPStatus.BAD_GATEWAY
        headers = _checked_headers(response.msg, error)
        length = _content_length(headers, error)
        transfers = _header_values(headers, "transfer-encoding")
        if (not 200 <= response.status <= 599
                or transfers and (length is not None or len(transfers) != 1
                                  or transfers[0].strip().lower() != "chunked" or not response.chunked)):
            raise _Problem(error)
        headers = _end_to_end(headers)
        if response.status == 204:
            return headers
        if response.status == 205:
            return headers + (("Content-Length", "0"),)
        if length is not None:
            headers += (("Content-Length", str(length)),)
        return headers

    def _send_response_body(self, response: HTTPResponse, use_chunked: bool) -> tuple[bytes, int]:
        preview = bytearray()
        size = 0
        expected = None if use_chunked else response.length
        while chunk := response.read1(CHUNK_SIZE):
            if use_chunked:
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            else:
                self.wfile.write(chunk)
            preview.extend(chunk[:PREVIEW_LIMIT - len(preview)])
            size += len(chunk)
        if expected is not None and size != expected:
            raise _Problem(HTTPStatus.BAD_GATEWAY)
        if use_chunked:
            self.wfile.write(b"0\r\n\r\n")
        return bytes(preview), size

    do_GET = _relay
    do_HEAD = _relay
    do_POST = _relay
    do_PUT = _relay
    do_PATCH = _relay
    do_DELETE = _relay
    do_OPTIONS = _relay


class Proxy:
    """Record completed HTTP exchanges from clients on IPv4 loopback.

    The callback runs on a proxy worker and should return promptly. The listener
    handles one exchange per connection and never follows upstream redirects.
    """

    def __init__(self, origin: str, on_exchange: Callable[[Exchange], None], *, port: int = 0):
        self._origin = _parse_origin(origin)
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("Enter a port between 0 and 65535.")
        self._port = port
        self._record = on_exchange
        self._lifecycle = threading.Lock()
        self._final_counts = (0, 0)
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def dropped_connections(self) -> int:
        server = self._server
        return server.dropped_connections if server else self._final_counts[0]

    @property
    def failed_connections(self) -> int:
        server = self._server
        return server.failed_connections if server else self._final_counts[1]

    def start(self) -> int:
        with self._lifecycle:
            if self._server is None:
                server = _Server(self._port, self._origin, self._record)
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, name="WireSift HTTP listener")
                try:
                    thread.start()
                except Exception:
                    server.server_close()
                    raise
                self._server, self._thread = server, thread
            return self._server.server_port

    def stop(self) -> None:
        with self._lifecycle:
            if self._server is not None:
                self._server.shutdown()
                self._server.abort_expired(float("inf"))
                self._server.server_close()
                assert self._thread is not None
                self._thread.join()
                self._final_counts = self._server.dropped_connections, self._server.failed_connections
                self._server, self._thread = None, None
