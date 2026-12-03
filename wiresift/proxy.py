"""Bounded HTTP/1.1 recording proxy for one explicitly configured local origin."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
from uuid import uuid4
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException, HTTPMessage, HTTPResponse
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer
from urllib.parse import urlsplit

from .model import BodyChunk, Exchange, HttpClientSocket, TlsMetadata


PREVIEW_LIMIT = 16 * 1024
HEADER_LIMIT = 64 * 1024
CHUNK_SIZE = 64 * 1024
WORKER_LIMIT = 16
PENDING_LIMIT = 16
QUEUE_TIMEOUT = 2.0
IDLE_TIMEOUT = 5.0
CONNECTION_LIFETIME = 30.0
RECORDING_STOP_GRACE = 3.0
DEFAULT_HTTP_BIND_HOST = "127.0.0.1"
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_LENGTH = re.compile(r"[0-9]{1,19}")
_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-connection", "proxy-authorization",
    "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
}
_BODYLESS_STATUS = {204, 205, 304}
_DEFAULT_PORTS = {"http": 80, "https": 443}

Headers = tuple[tuple[str, str], ...]
_SocketAddress = tuple[str, int] | tuple[str, int, int, int]


@dataclass(frozen=True)
class _Origin:
    scheme: str
    host: str
    port: int

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == _DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    @property
    def dial_host(self) -> str:
        # A numeric address keeps proxy routing independent of the host resolver.
        return "127.0.0.1" if self.host == "localhost" else self.host


class _Problem(Exception):
    def __init__(self, status: HTTPStatus):
        self.status = status


class TrustAnchorError(ValueError):
    """The selected PEM trust anchor could not be configured."""


def normalize_bind_host(host: str, *, allow_ipv4_wildcard: bool = False) -> str:
    """Return a numeric bind address. The socket bind checks local availability."""
    message = "Enter a numeric unicast IPv4 or IPv6 listener address."
    if not isinstance(host, str) or not 1 <= len(host) <= 45 or "%" in host:
        raise ValueError(message)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(message) from None
    if allow_ipv4_wildcard and isinstance(address, ipaddress.IPv4Address) and address.is_unspecified:
        return str(address)
    if (address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255")
            or isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None):
        raise ValueError(message)
    return str(address)


def _recorded_endpoint(address: _SocketAddress) -> str | None:
    host, port = address[:2]
    if len(address) == 4:
        if address[3] or "%" in host:
            return None
        return f"[{ipaddress.IPv6Address(host)}]:{port}"
    return f"{host}:{port}"


def _origin_from_url(url: str) -> _Origin:
    parts = urlsplit(url)
    if (parts.scheme not in _DEFAULT_PORTS or not parts.hostname or parts.username is not None
            or parts.netloc.endswith(":") or "%" in parts.hostname or parts.port == 0):
        raise ValueError
    if parts.netloc.startswith("["):
        suffix = parts.netloc.partition("]")[2]
        if suffix and not (suffix.startswith(":") and suffix[1:].isascii() and suffix[1:].isdecimal()):
            raise ValueError
    host = parts.hostname
    if host != "localhost":
        address = ipaddress.ip_address(host)
        if not address.is_loopback:
            raise ValueError
        host = address.compressed
    return _Origin(parts.scheme, host, parts.port or _DEFAULT_PORTS[parts.scheme])


def _parse_origin(url: str) -> _Origin:
    try:
        parts = urlsplit(url)
        if (not url.isascii() or any(char.isspace() or ord(char) < 32 for char in url)
                or parts.path not in ("", "/") or "?" in url or "#" in url):
            raise ValueError
        return _origin_from_url(url)
    except ValueError:
        raise ValueError("Enter an HTTP or HTTPS URL for a loopback origin.") from None


def _parse_listener_origin(origin: str | None, bind_host: str) -> _Origin | None:
    if origin is not None:
        return _parse_origin(origin)
    if not ipaddress.ip_address(bind_host).is_loopback:
        raise ValueError("Request-selected routing requires a loopback listener.")
    return None


def _client_context(ca_file: str | os.PathLike[str] | None) -> ssl.SSLContext:
    # PROTOCOL_TLS_CLIENT enables certificate and hostname verification by default.
    # Build directly so SSLKEYLOGFILE cannot enable logging of TLS session keys.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    context.set_alpn_protocols(["http/1.1"])
    if ca_file is not None:
        try:
            context.load_verify_locations(cafile=ca_file)
        except (OSError, ValueError):
            raise TrustAnchorError("Unable to load the PEM trust anchor.") from None
    return context


def _certificate_expiry_ns(not_after: object) -> int | None:
    if not isinstance(not_after, str):
        return None
    try:
        epoch_ns = ssl.cert_time_to_seconds(not_after) * 1_000_000_000
    except (ValueError, OverflowError):
        return None
    # SQLite INTEGER stores signed 64-bit values.
    return epoch_ns if -(1 << 63) <= epoch_ns < (1 << 63) else None


def _verified_tls_metadata(connection: ssl.SSLSocket) -> TlsMetadata:
    protocol = connection.version()
    cipher = connection.cipher()
    peer = connection.getpeercert(binary_form=True)
    details = connection.getpeercert()
    if not (protocol and cipher and peer and details):
        raise ssl.SSLError("Verified origin TLS metadata is unavailable.")
    return TlsMetadata(
        protocol=protocol,
        cipher=cipher[0],
        peer_sha256=hashlib.sha256(peer).hexdigest(),
        not_after_ns=_certificate_expiry_ns(details.get("notAfter")),
    )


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
        socket.socket.shutdown(connection, socket.SHUT_RDWR)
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

    def __init__(self, origin: _Origin, context: ssl.SSLContext | None, track: Callable[[socket.socket], None]):
        super().__init__(origin.dial_host, origin.port, timeout=IDLE_TIMEOUT)
        self._origin = origin
        self._context = context
        self._track = track
        self.tls: TlsMetadata | None = None

    def connect(self) -> None:
        super().connect()
        assert self.sock is not None
        self._track(self.sock)
        if self._context is not None:
            secure = self._context.wrap_socket(
                self.sock, server_hostname=self._origin.host, do_handshake_on_connect=False,
            )
            self.sock = secure
            self._track(secure)
            secure.do_handshake()
            self.tls = _verified_tls_metadata(secure)


@dataclass
class _ActiveConnection:
    deadline: float
    accepted_ns: int
    upstream: socket.socket | None = None
    failed: bool = False
    tls_failed: bool = False
    recording: bool = False


@dataclass(frozen=True)
class _QueuedConnection:
    request: socket.socket
    address: _SocketAddress
    accepted_ns: int
    deadline: float
    queue_deadline: float


class _Server(HTTPServer):
    allow_reuse_address = False
    allow_reuse_port = False
    # http.server otherwise resolves the listening address for a display name.
    server_name = "localhost"

    def __init__(
        self, bind_host: str, port: int, origin: _Origin | None, tls_context: ssl.SSLContext | None,
        on_exchange: Callable[[Exchange | BodyChunk], None], record_bodies: bool = False,
    ):
        self.address_family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
        self.origin = origin
        self.tls_context = tls_context
        self.on_exchange = on_exchange
        self.record_bodies = record_bodies
        self._lock = threading.Lock()
        self._wake_workers = threading.Condition(self._lock)
        self._workers: list[threading.Thread] = []
        self._closing = False
        self._pending: deque[_QueuedConnection] = deque()
        self._active: dict[socket.socket, _ActiveConnection] = {}
        # A queued socket reserves an idle worker slot before using waiting capacity.
        self._admission_limit = self.request_queue_size = WORKER_LIMIT + PENDING_LIMIT
        self._queue_timeout = QUEUE_TIMEOUT
        self._dropped = 0
        self._failed = 0
        self._tls_failed = 0
        super().__init__((bind_host, port), _Handler)
        try:
            for index in range(WORKER_LIMIT):
                worker = threading.Thread(target=self._work, name=f"WireSift HTTP worker {index + 1}")
                worker.start()
                self._workers.append(worker)
        except RuntimeError as error:
            self.server_close()
            raise OSError("Unable to start HTTP capture workers.") from error

    def server_bind(self) -> None:
        # TCPServer binds the socket without the HTTPServer reverse lookup.
        TCPServer.server_bind(self)
        self.server_port = self.server_address[1]

    @property
    def dropped_connections(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def failed_connections(self) -> int:
        with self._lock:
            return self._failed

    @property
    def tls_failed_connections(self) -> int:
        with self._lock:
            return self._tls_failed

    def report_failure(self, request: socket.socket, *, tls: bool = False) -> None:
        with self._lock:
            active = self._active.get(request)
            if active is None:
                return
            if not active.failed:
                active.failed = True
                self._failed += 1
            if tls and not active.tls_failed:
                active.tls_failed = True
                self._tls_failed += 1

    def process_request(self, request: socket.socket, client_address: _SocketAddress) -> None:
        accepted_ns = time.time_ns()
        with self._wake_workers:
            now = time.monotonic()
            self._discard_pending_locked(now)
            if len(self._active) + len(self._pending) < self._admission_limit:
                deadline = now + CONNECTION_LIFETIME
                self._pending.append(_QueuedConnection(
                    request, client_address, accepted_ns, deadline, min(deadline, now + self._queue_timeout),
                ))
                self._wake_workers.notify()
                return
            self._dropped += 1
        self.shutdown_request(request)

    def _work(self) -> None:
        while True:
            with self._wake_workers:
                self._wake_workers.wait_for(lambda: self._pending or self._closing)
                if self._closing:
                    return
                self._discard_pending_locked(time.monotonic())
                if not self._pending:
                    continue
                job = self._pending.popleft()
                request = job.request
                self._active[request] = _ActiveConnection(job.deadline, job.accepted_ns)
            try:
                request.settimeout(IDLE_TIMEOUT)
                self.finish_request(request, job.address)
            except Exception:
                self.handle_error(request, job.address)
            finally:
                try:
                    self.shutdown_request(request)
                except OSError:
                    self.handle_error(request, job.address)
                finally:
                    with self._wake_workers:
                        self._active.pop(request)
                        self._wake_workers.notify_all()

    def _discard_pending_locked(self, now: float) -> None:
        while self._pending and self._pending[0].queue_deadline <= now:
            job = self._pending.popleft()
            self._dropped += 1
            self.shutdown_request(job.request)

    def handle_error(self, request: socket.socket, client_address: _SocketAddress) -> None:
        self.report_failure(request)

    def client_socket(self, request: socket.socket, address: _SocketAddress) -> HttpClientSocket | None:
        with self._lock:
            accepted_ns = self._active[request].accepted_ns
        if not 0 < accepted_ns < 1 << 63:
            return None
        client_endpoint, listener_endpoint = _recorded_endpoint(address), _recorded_endpoint(self.server_address)
        if client_endpoint is None or listener_endpoint is None:
            return None
        return HttpClientSocket(client_endpoint, listener_endpoint, accepted_ns)

    def track_upstream(self, request: socket.socket, upstream: socket.socket) -> None:
        with self._lock:
            active = self._active[request]
            active.upstream = upstream
            expired = active.deadline <= time.monotonic()
        if expired:
            _abort_socket(upstream)

    def track_recording(self, request: socket.socket) -> None:
        with self._lock:
            self._active[request].recording = True

    def service_actions(self) -> None:
        with self._lock:
            now = time.monotonic()
            self._discard_pending_locked(now)
            self._abort_active_locked(now)

    def _abort_active_locked(self, now: float) -> None:
        for request, active in self._active.items():
            if 0 < active.deadline <= now:
                active.deadline = 0
                _abort_socket(request)
                if active.upstream is not None:
                    _abort_socket(active.upstream)

    def server_close(self) -> None:
        super().server_close()
        with self._wake_workers:
            self._closing = True
            self._discard_pending_locked(float("inf"))
            # A client can finish reading before its response fragments and
            # exchange have reached the project writer. Let those handlers finish.
            deadline = time.monotonic() + RECORDING_STOP_GRACE
            while any(active.recording for active in self._active.values()):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._wake_workers.wait(remaining)
            self._abort_active_locked(float("inf"))
            self._wake_workers.notify_all()
        for worker in self._workers:
            worker.join()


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

    def _route(self, headers: Headers) -> tuple[_Origin, str]:
        target = self.path
        if (not target.isascii() or "#" in target
                or any(ord(char) <= 32 or ord(char) == 127 for char in target)):
            raise _Problem(HTTPStatus.BAD_REQUEST)
        hosts = _header_values(headers, "host")
        if len(hosts) != 1:
            raise _Problem(HTTPStatus.BAD_REQUEST)
        try:
            host_header = hosts[0].strip(" \t")
            if any(delimiter in host_header for delimiter in "/?#"):
                raise ValueError
            if target.startswith("/"):
                origin = self.server.origin
                if origin is None:
                    raise ValueError
            else:
                origin = _origin_from_url(target)
                parts = urlsplit(target)
                if self.server.origin is None:
                    if origin.scheme != "http":
                        raise _Problem(HTTPStatus.METHOD_NOT_ALLOWED)
                    if (origin.dial_host, origin.port) == self.server.server_address[:2]:
                        raise _Problem(HTTPStatus.FORBIDDEN)
                target = parts.path or "/"
                if "?" in self.path:
                    target += f"?{parts.query}"
            host = _parse_origin(f"{origin.scheme}://{host_header}")
        except ValueError:
            raise _Problem(HTTPStatus.BAD_REQUEST) from None
        if host != origin or (self.server.origin is not None and origin != self.server.origin):
            raise _Problem(HTTPStatus.FORBIDDEN)
        return origin, target

    def _relay(self) -> None:
        self.close_connection = True
        response_started = False
        started_ns, start = time.time_ns(), time.perf_counter_ns()
        capture_token = uuid4().hex if self.server.record_bodies else None
        upstream = None
        try:
            if self.request_version != "HTTP/1.1":
                raise _Problem(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED)
            request_headers = _checked_headers(self.headers, HTTPStatus.BAD_REQUEST)
            origin, target = self._route(request_headers)
            if _header_values(request_headers, "upgrade") or _header_values(request_headers, "transfer-encoding"):
                raise _Problem(HTTPStatus.NOT_IMPLEMENTED)
            if _header_values(request_headers, "expect"):
                raise _Problem(HTTPStatus.EXPECTATION_FAILED)
            length = _content_length(request_headers, HTTPStatus.BAD_REQUEST)
            request_headers = tuple((key, value) for key, value in _end_to_end(request_headers) if key.lower() != "host")
            request_headers += (("Host", origin.authority),)
            if length is not None:
                request_headers += (("Content-Length", str(length)),)

            upstream = _Upstream(
                origin, self.server.tls_context, lambda sock: self.server.track_upstream(self.connection, sock),
            )
            upstream.connect()
            upstream.putrequest(self.command, target, skip_host=True, skip_accept_encoding=True)
            for name, value in request_headers:
                upstream.putheader(name, value)
            upstream.putheader("Connection", "close")
            upstream.endheaders()
            request_preview = self._send_request_body(upstream, length or 0, capture_token)

            with upstream.getresponse() as response:
                response_headers = self._response_headers(response)
                has_body = self.command != "HEAD" and response.status not in _BODYLESS_STATUS
                use_chunked = has_body and (response.chunked or response.length is None)
                response_started = True
                self.server.track_recording(self.connection)
                self.send_response_only(response.status)
                for name, value in response_headers:
                    self.send_header(name, value)
                if use_chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                response_preview, response_size = self._send_response_body(response, use_chunked, capture_token) if has_body else (b"", 0)
                recorded_response_headers = response_headers
                if use_chunked:
                    recorded_response_headers += (("Transfer-Encoding", "chunked"),)
                recorded_response_headers += (("Connection", "close"),)
                self.server.on_exchange(Exchange(
                    started_ns=started_ns,
                    duration_ns=time.perf_counter_ns() - start,
                    method=self.command,
                    url=f"{origin.scheme}://{origin.authority}{target}",
                    status=response.status,
                    request_headers=request_headers + (("Connection", "close"),),
                    response_headers=recorded_response_headers,
                    request_preview=request_preview,
                    response_preview=response_preview,
                    request_bytes=length or 0,
                    response_bytes=response_size,
                    tls=upstream.tls,
                    client_socket=self.server.client_socket(self.connection, self.client_address),
                    capture_token=capture_token,
                    request_first_line=f"{self.command} {target} {self.request_version}",
                    response_first_line=f"{self.protocol_version} {response.status} "
                                        f"{self.responses.get(response.status, ('', ''))[0]}",
                ))
        except _Problem as error:
            self._report_problem(error.status, response_started)
        except ssl.SSLError:
            self.server.report_failure(self.connection, tls=True)
            self._report_problem(HTTPStatus.BAD_GATEWAY, response_started)
        except TimeoutError:
            self._report_problem(HTTPStatus.GATEWAY_TIMEOUT, response_started)
        except (OSError, HTTPException):
            self._report_problem(HTTPStatus.BAD_GATEWAY, response_started)
        finally:
            if upstream is not None:
                upstream.close()

    def _report_problem(self, status: HTTPStatus, response_started: bool) -> None:
        if response_started:
            self.server.report_failure(self.connection)
            return
        try:
            self.send_error(status)
        except OSError:
            pass

    def _send_request_body(self, upstream: HTTPConnection, length: int, token: str | None) -> bytes:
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
            if token is not None:
                self.server.on_exchange(BodyChunk(token, "request", length - remaining, chunk))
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

    def _send_response_body(self, response: HTTPResponse, use_chunked: bool, token: str | None) -> tuple[bytes, int]:
        preview = bytearray()
        size = 0
        expected = None if use_chunked else response.length
        while chunk := response.read1(CHUNK_SIZE):
            if use_chunked:
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            else:
                self.wfile.write(chunk)
            if token is not None:
                self.server.on_exchange(BodyChunk(token, "response", size, chunk))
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
    """Record completed HTTP exchanges on a numeric listener address.

    The callback runs on a proxy worker and should return promptly. The listener
    handles one exchange per plaintext connection and never follows upstream
    redirects. HTTPS origins are authenticated using default roots and the optional
    additional PEM file.
    """

    def __init__(
        self, origin: str | None, on_exchange: Callable[[Exchange | BodyChunk], None], *, port: int = 0,
        ca_file: str | os.PathLike[str] | None = None, bind_host: str = DEFAULT_HTTP_BIND_HOST,
        record_bodies: bool = False,
    ):
        self._bind_host = normalize_bind_host(bind_host)
        self._origin = _parse_listener_origin(origin, self._bind_host)
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("Enter a port between 0 and 65535.")
        tls = self._origin is not None and self._origin.scheme == "https"
        if ca_file is not None and not tls:
            raise TrustAnchorError("A PEM trust anchor requires an HTTPS origin.")
        self._tls_context = _client_context(ca_file) if tls else None
        self._port = port
        self._record = on_exchange
        self._record_bodies = record_bodies
        self._lifecycle = threading.Lock()
        self._final_counts = (0, 0, 0)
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

    @property
    def tls_failed_connections(self) -> int:
        server = self._server
        return server.tls_failed_connections if server else self._final_counts[2]

    def start(self) -> int:
        with self._lifecycle:
            if self._server is None:
                server = _Server(self._bind_host, self._port, self._origin, self._tls_context,
                                 self._record, self._record_bodies)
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
                self._server.server_close()
                assert self._thread is not None
                self._thread.join()
                self._final_counts = (
                    self._server.dropped_connections, self._server.failed_connections, self._server.tls_failed_connections,
                )
                self._server, self._thread = None, None
