"""Explicit, bounded TCP relay between a local client and a loopback service."""

from __future__ import annotations

import errno
import ipaddress
import queue
import selectors
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from .model import RelayConnection


PREVIEW_LIMIT = 16 * 1024
CHUNK_SIZE = 64 * 1024
WORKER_LIMIT = 16
CONNECT_TIMEOUT = 5.0
IDLE_TIMEOUT = 30.0
CONNECTION_LIFETIME = 15 * 60.0
POLL_INTERVAL = 0.1
_CONNECT_PENDING = {
    errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR,
    getattr(errno, "WSAEWOULDBLOCK", 10035), getattr(errno, "WSAEINPROGRESS", 10036),
}


def _format_endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@dataclass(frozen=True)
class _Destination:
    host: str
    port: int
    family: socket.AddressFamily

    @classmethod
    def parse(cls, value: str) -> _Destination:
        invalid = "Enter a loopback IP and port, for example 127.0.0.1:8000 or [::1]:8000."
        host, separator, port = value.rpartition(":")
        if (not separator or not port.isascii() or not port.isdecimal() or len(port) > 5
                or not 1 <= int(port) <= 65535):
            raise ValueError(invalid)
        bracketed = host.startswith("[") and host.endswith("]")
        if bracketed:
            host = host[1:-1]
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError(invalid) from None
        if not address.is_loopback or "%" in host or bracketed != (address.version == 6):
            raise ValueError(invalid)
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        return cls(address.compressed, int(port), family)


@dataclass(frozen=True)
class _Accepted:
    client: socket.socket
    endpoint: str
    started_ns: int
    tick: int


class _Direction:
    """One fixed-size pending read between a source and its destination."""

    def __init__(self, source: socket.socket, destination: socket.socket):
        self.source = source
        self.destination = destination
        self.preview = bytearray()
        self.count = 0
        self.eof = False
        self.half_closed = False
        self.pending = b""
        self._offset = 0

    def read(self) -> bool:
        try:
            self.pending = self.source.recv(CHUNK_SIZE)
        except BlockingIOError:
            return False
        self.eof = not self.pending
        return True

    def write(self) -> bool:
        remaining = memoryview(self.pending)[self._offset:]
        try:
            sent = self.destination.send(remaining)
        except BlockingIOError:
            return False
        if not sent:
            raise OSError("Relay socket stopped accepting data.")
        self.preview.extend(remaining[:min(sent, PREVIEW_LIMIT - len(self.preview))])
        self._offset += sent
        self.count += sent
        if self._offset == len(self.pending):
            self.pending = b""
            self._offset = 0
        return True

    def propagate_eof(self) -> None:
        if self.eof and not self.pending and not self.half_closed:
            self.destination.shutdown(socket.SHUT_WR)
            self.half_closed = True


def _watch(selector: selectors.BaseSelector, outbound: _Direction, inbound: _Direction) -> None:
    interest = 0
    if not outbound.eof and not outbound.pending:
        interest |= selectors.EVENT_READ
    if inbound.pending:
        interest |= selectors.EVENT_WRITE
    source = outbound.source
    key = selector.get_map().get(source.fileno())
    if key is None:
        if interest:
            selector.register(source, interest, (outbound, inbound))
    elif not interest:
        selector.unregister(source)
    elif key.events != interest:
        selector.modify(source, interest, (outbound, inbound))


class Relay:
    """Forward both byte directions and record each accepted connection.

    Destinations are numeric loopback addresses. The listener binds IPv4
    loopback by default and IPv6 loopback when requested. A worker invokes the
    callback after forwarding ends, and the callback should return promptly.
    Recorded byte counts are successful socket writes, not peer acknowledgments.
    """

    def __init__(
        self, destination: str, on_connection: Callable[[RelayConnection], None],
        *, port: int = 0, listen_ipv6: bool = False,
    ):
        self._destination = _Destination.parse(destination)
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("Enter a port between 0 and 65535.")
        self._port = port
        self._record = on_connection
        self._listen_ipv6 = listen_ipv6
        self._lifecycle = threading.Lock()
        self._metrics = threading.Lock()
        self._stopping = threading.Event()
        self._listener: socket.socket | None = None
        self._jobs: queue.Queue[_Accepted | None] | None = None
        self._workers: list[threading.Thread] = []
        self._thread: threading.Thread | None = None
        self._dropped = 0
        self._failed = 0

    @property
    def dropped_connections(self) -> int:
        with self._metrics:
            return self._dropped

    @property
    def failed_connections(self) -> int:
        with self._metrics:
            return self._failed

    def start(self) -> int:
        with self._lifecycle:
            if self._listener is None:
                self._start()
            return self._listener.getsockname()[1]

    def _start(self) -> None:
        family = socket.AF_INET6 if self._listen_ipv6 else socket.AF_INET
        host = "::1" if self._listen_ipv6 else "127.0.0.1"
        listener = socket.socket(family, socket.SOCK_STREAM)
        jobs: queue.Queue[_Accepted | None] = queue.Queue(maxsize=WORKER_LIMIT)
        slots = threading.BoundedSemaphore(WORKER_LIMIT)
        workers = []
        try:
            listener.bind((host, self._port))
            listener.listen(WORKER_LIMIT)
            listener.settimeout(POLL_INTERVAL)
            self._stopping.clear()
            with self._metrics:
                self._dropped = self._failed = 0
            for index in range(WORKER_LIMIT):
                worker = threading.Thread(target=self._work, args=(jobs, slots), name=f"WireSift TCP worker {index + 1}")
                worker.start()
                workers.append(worker)
            thread = threading.Thread(target=self._serve, args=(listener, jobs, slots), name="WireSift TCP listener")
            thread.start()
        except Exception as error:
            listener.close()
            self._join_workers(jobs, workers)
            if isinstance(error, RuntimeError):
                raise OSError("Unable to start TCP capture workers.") from error
            raise
        self._listener, self._jobs, self._workers, self._thread = listener, jobs, workers, thread

    def stop(self) -> None:
        with self._lifecycle:
            if self._listener is None:
                return
            assert self._thread is not None and self._jobs is not None
            self._stopping.set()
            self._thread.join()
            self._listener.close()
            self._join_workers(self._jobs, self._workers)
            self._listener, self._jobs, self._workers, self._thread = None, None, [], None

    @staticmethod
    def _join_workers(jobs: queue.Queue[_Accepted | None], workers: list[threading.Thread]) -> None:
        for _ in workers:
            jobs.put(None)
        for worker in workers:
            worker.join()

    def _serve(
        self, listener: socket.socket, jobs: queue.Queue[_Accepted | None], slots: threading.BoundedSemaphore,
    ) -> None:
        while not self._stopping.is_set():
            try:
                client, address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stopping.wait(POLL_INTERVAL):
                    return
                self._report_failure()
                continue
            if not slots.acquire(blocking=False):
                with self._metrics:
                    self._dropped += 1
                client.close()
                continue
            # Slots limit the sum of queued connections and active workers.
            jobs.put_nowait(_Accepted(client, _format_endpoint(*address[:2]), time.time_ns(), time.perf_counter_ns()))

    def _work(self, jobs: queue.Queue[_Accepted | None], slots: threading.BoundedSemaphore) -> None:
        while (job := jobs.get()) is not None:
            try:
                self._handle(job)
            except Exception:
                self._report_failure()
            finally:
                slots.release()

    def _report_failure(self) -> None:
        with self._metrics:
            self._failed += 1

    def _handle(self, job: _Accepted) -> None:
        destination = self._destination
        to_upstream = to_client = None
        outcome = "connect_error"
        try:
            with job.client as client:
                client.setblocking(False)
                with socket.socket(destination.family, socket.SOCK_STREAM) as upstream:
                    upstream.setblocking(False)
                    to_upstream = _Direction(client, upstream)
                    to_client = _Direction(upstream, client)
                    started = job.tick / 1e9
                    deadline = started + CONNECTION_LIFETIME
                    outcome = self._connect(upstream, min(deadline, started + CONNECT_TIMEOUT))
                    if outcome == "connected":
                        try:
                            outcome = self._pump(to_upstream, to_client, deadline)
                        except OSError:
                            outcome = "io_error"
        except OSError:
            pass
        finally:
            if outcome not in ("complete", "cancelled"):
                self._report_failure()
            try:
                self._record(RelayConnection(
                    started_ns=job.started_ns,
                    duration_ns=time.perf_counter_ns() - job.tick,
                    client_endpoint=job.endpoint,
                    upstream_endpoint=_format_endpoint(destination.host, destination.port),
                    client_preview=bytes(to_upstream.preview) if to_upstream is not None else b"",
                    upstream_preview=bytes(to_client.preview) if to_client is not None else b"",
                    client_bytes=to_upstream.count if to_upstream is not None else 0,
                    upstream_bytes=to_client.count if to_client is not None else 0,
                    client_eof=to_upstream.eof if to_upstream is not None else False,
                    upstream_eof=to_client.eof if to_client is not None else False,
                    outcome=outcome,
                ))
            except Exception:
                if outcome in ("complete", "cancelled"):
                    self._report_failure()

    def _connect(self, upstream: socket.socket, deadline: float) -> str:
        if self._stopping.is_set():
            return "cancelled"
        address = (self._destination.host, self._destination.port)
        result = upstream.connect_ex(address)
        if result == 0:
            return "connected"
        if result not in _CONNECT_PENDING:
            return "connect_error"
        with selectors.DefaultSelector() as selector:
            selector.register(upstream, selectors.EVENT_WRITE)
            while not self._stopping.is_set():
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    return "timeout"
                if selector.select(min(remaining, POLL_INTERVAL)):
                    return "connect_error" if upstream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) else "connected"
        return "cancelled"

    def _pump(self, to_upstream: _Direction, to_client: _Direction, deadline: float) -> str:
        idle_deadline = time.perf_counter() + IDLE_TIMEOUT
        with selectors.DefaultSelector() as selector:
            while not self._stopping.is_set():
                to_upstream.propagate_eof()
                to_client.propagate_eof()
                if to_upstream.half_closed and to_client.half_closed:
                    return "complete"
                remaining = min(deadline, idle_deadline) - time.perf_counter()
                if remaining <= 0:
                    return "timeout"
                _watch(selector, to_upstream, to_client)
                _watch(selector, to_client, to_upstream)
                ready = selector.select(min(remaining, POLL_INTERVAL))
                if self._stopping.is_set():
                    return "cancelled"
                for key, events in ready:
                    outbound, inbound = key.data
                    if events & selectors.EVENT_READ and outbound.read():
                        idle_deadline = time.perf_counter() + IDLE_TIMEOUT
                    if events & selectors.EVENT_WRITE and inbound.write():
                        idle_deadline = time.perf_counter() + IDLE_TIMEOUT
        return "cancelled"
