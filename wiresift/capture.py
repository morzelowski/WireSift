"""Shared project writer and lifecycle for a capture session."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .diagnostics import DiagnosticRecord
from .listener_settings import HTTP_LISTENER_LIMIT, NetworkSettings
from .model import BodyChunk, Exchange, RelayConnection
from .native_proxy import NativeProxy
from .project import PROJECT_ERRORS, Project, ProjectBusyError, closed_project_signature
from .proxy import DEFAULT_HTTP_BIND_HOST, Proxy, _parse_listener_origin, normalize_bind_host
from .relay import Relay

HTTP_BATCH_LIMIT = 32
HTTP_BATCH_WAIT = 0.003
HTTP_LISTENER_ORIGIN_LIMIT = 128
_PROJECT_READ_WAIT = 0.25
_PROJECT_QUERY_BUDGET = 0.05


def _validate_port(port: int) -> None:
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("Enter a port between 0 and 65535.")


@dataclass(frozen=True, slots=True)
class HttpListenerConfig:
    origin: str | None = None
    port: int = 0
    bind_host: str = DEFAULT_HTTP_BIND_HOST
    same_device_bind: bool = False

    def __post_init__(self) -> None:
        _validate_port(self.port)
        if self.origin is not None and (not isinstance(self.origin, str) or len(self.origin) > HTTP_LISTENER_ORIGIN_LIMIT):
            raise ValueError("Enter an HTTP or HTTPS URL for a loopback origin.")
        use_interfaces = self.same_device_bind and self.origin is None
        host = normalize_bind_host(self.bind_host, allow_ipv4_wildcard=use_interfaces)
        if not use_interfaces:
            _parse_listener_origin(self.origin, host)
        object.__setattr__(self, "bind_host", host)


@dataclass(frozen=True)
class CaptureStatus:
    saved: int = 0
    skipped: int = 0
    failed: int = 0
    writer_failed: bool = False
    listener_drops: int = 0
    queue_drops: int = 0
    tls_failed: int = 0
    write_failures: int = 0
    diagnostic_drops: int = 0


@dataclass(frozen=True)
class _ProjectRead:
    operation: Callable[[Project], dict]
    deadline: float
    result: Future[dict]


class CaptureSession:
    def __init__(
        self, path: Path, target: str | None, *, relay: bool = False,
        ca_file: Path | None = None, password: str | None = None, http_engine: str = "python",
        port: int = 0, bind_host: str = DEFAULT_HTTP_BIND_HOST,
        same_device_bind: bool = False,
        additional_http_listeners: Sequence[HttpListenerConfig] = (),
        project_signature: tuple[int, int, int, int, int] | None = None,
        desktop_proxy: bool = False,
        network: NetworkSettings = NetworkSettings(),
        ca_directory: Path | None = None,
    ):
        if desktop_proxy and (relay or target is not None or http_engine != "rust"):
            raise ValueError("The desktop proxy requires native request-selected HTTP routing.")
        if network.configured and not desktop_proxy:
            raise ValueError("Network settings require native desktop proxy routing.")
        self._path = path
        self._password = password
        self._project_signature = project_signature
        self._project_reads: queue.Queue[_ProjectRead] | None = (
            queue.Queue(maxsize=1) if project_signature is not None else None
        )
        self._writer_ready = threading.Event()
        self._writer_start_error: Exception | None = None
        self._settled_signature: tuple[int, int, int, int, int] | None = None
        self._pending: queue.Queue[BodyChunk | Exchange | RelayConnection | DiagnosticRecord] = queue.Queue(maxsize=128)
        self._deferred: BodyChunk | Exchange | RelayConnection | DiagnosticRecord | None = None
        self._failed_body_tokens: set[str] = set()
        if relay:
            if target is None:
                raise ValueError("TCP relay requires a destination.")
            if additional_http_listeners:
                raise ValueError("TCP relay supports one listener.")
            if bind_host != DEFAULT_HTTP_BIND_HOST:
                raise ValueError("TCP relay uses the default listener address.")
            _validate_port(port)
            self._listeners = (Relay(target, self._record, port=port),)
            self._bind_order = (0,)
        else:
            if len(additional_http_listeners) >= HTTP_LISTENER_LIMIT:
                raise ValueError(f"HTTP capture supports up to {HTTP_LISTENER_LIMIT} listeners.")
            configs = (HttpListenerConfig(target, port, bind_host, same_device_bind), *additional_http_listeners)
            fixed_ports = [config.port for config in configs if config.port]
            if len(fixed_ports) != len(set(fixed_ports)):
                raise ValueError("HTTP capture listeners need distinct fixed ports.")
            proxy = NativeProxy if http_engine == "rust" else partial(Proxy, record_bodies=True)
            if desktop_proxy:
                proxy = partial(NativeProxy, desktop_proxy=True, network=network, ca_directory=ca_directory)
            self._listeners = tuple(
                proxy(config.origin, self._record, port=config.port, bind_host=config.bind_host,
                      ca_file=ca_file if index == 0 else None)
                for index, config in enumerate(configs)
            )
            # Reserve requested ports before the operating system assigns dynamic ones.
            self._bind_order = tuple(sorted(range(len(configs)), key=lambda index: configs[index].port == 0))
        self._finished = threading.Event()
        self._drained = threading.Event()
        self._lifecycle = threading.Lock()
        self._lock = threading.Lock()
        self._ports: tuple[int, ...] = ()
        self._saved = 0
        self._queue_drops = 0
        self._diagnostic_drops = 0
        self._diagnostic_drops_total = 0
        self._pending_diagnostics = 0
        self._failed = 0
        self._stop_failures = 0
        self._writer_failed = False
        self._writer_started = False
        self._discard_records = False
        self._stopping = False
        self._stop_failed = False
        self._on_listeners_stopped: Callable[[], list[DiagnosticRecord]] | None = None

    def start(self) -> int:
        with self._lifecycle:
            if self._stopping:
                raise OSError("Capture shutdown has already been requested.")
            if self._ports:
                return self._ports[0]
            ports = [0] * len(self._listeners)
            ready = threading.Event()
            started = False
            verified_writer = self._project_signature is not None

            def listeners_started() -> bool:
                ready.wait()
                return started

            def write_when_ready() -> None:
                if listeners_started():
                    self._write()

            try:
                if verified_writer:
                    self._start_writer(lambda: self._write(listeners_started=listeners_started))
                    self._writer_started = True
                    if not self._writer_ready.wait(timeout=4):
                        raise ProjectBusyError("The project writer did not become ready")
                    if self._writer_start_error is not None:
                        raise self._writer_start_error
                for index in self._bind_order:
                    ports[index] = self._listeners[index].start()
                if not verified_writer:
                    self._start_writer(write_when_ready)
                self._ports = tuple(ports)
                self._writer_started = started = True
            except BaseException as error:
                started = False
                if not verified_writer:
                    self._writer_started = False
                self._discard_records = True
                self._ports, failures = self._close_ports(ports)
                self._stop_failed = self._stopping = self._discard_records = bool(self._ports)
                if verified_writer:
                    self._stopping = True
                    if not self._ports:
                        self._finish()
                else:
                    self._pending = queue.Queue(maxsize=self._pending.maxsize)
                with self._lock:
                    self._queue_drops = 0
                    self._stop_failures += failures
                if isinstance(error, RuntimeError):
                    raise OSError("Unable to start a capture listener.") from error
                raise
            finally:
                ready.set()
            return self._ports[0]

    @staticmethod
    def _start_writer(target) -> None:
        try:
            threading.Thread(target=target, name="project-writer").start()
        except RuntimeError as error:
            raise OSError("Unable to start the project writer.") from error

    def stop(self, on_listeners_stopped: Callable[[], list[DiagnosticRecord]] | None = None) -> None:
        with self._lifecycle:
            if on_listeners_stopped is not None:
                self._on_listeners_stopped = on_listeners_stopped
            if self._stopping and not self._stop_failed:
                return
            self._stopping = True
            self._stop_failed = False
            if not self._ports:
                self._finish()
                return
        try:
            threading.Thread(target=self._stop_listeners, name="proxy-stop").start()
        except RuntimeError:
            self._stop_listeners()

    @property
    def ports(self) -> tuple[int, ...]:
        """Listener ports in configuration order. A zero slot was closed or never bound."""
        return self._ports

    @property
    def stopped(self) -> bool:
        return self._finished.is_set() and self._drained.is_set()

    @property
    def settled_signature(self) -> tuple[int, int, int, int, int] | None:
        """The confirmed closed snapshot after an approved writer stops."""
        return self._settled_signature if self.stopped else None

    @property
    def stop_failed(self) -> bool:
        """A listener still needs to be stopped after the last close attempt."""
        return self._stop_failed

    @property
    def status(self) -> CaptureStatus:
        with self._lock:
            listener_drops, failed, tls_failed, queue_drops = 0, self._stop_failures, 0, self._queue_drops
            for listener in self._listeners:
                if isinstance(listener, NativeProxy):
                    dropped, errors, tls_errors, event_drops = listener.counts
                    listener_drops += dropped
                    failed += errors
                    tls_failed += tls_errors
                    queue_drops += event_drops
                else:
                    listener_drops += listener.dropped_connections
                    failed += listener.failed_connections
                    if isinstance(listener, Proxy):
                        tls_failed += listener.tls_failed_connections
            return CaptureStatus(
                saved=self._saved,
                skipped=queue_drops + listener_drops,
                failed=self._failed + failed,
                writer_failed=self._writer_failed,
                listener_drops=listener_drops,
                queue_drops=queue_drops,
                tls_failed=tls_failed,
                write_failures=self._failed,
                diagnostic_drops=self._diagnostic_drops_total,
            )

    def read_project_snapshot(self, operation: Callable[[Project], dict]) -> dict:
        """Run one read on the writer thread between committed batches."""
        reads = self._project_reads
        if reads is None or not self._ports or self._stopping or self._drained.is_set():
            raise ProjectBusyError("Capture history is unavailable")
        result: Future[dict] = Future()
        try:
            reads.put_nowait(_ProjectRead(operation, time.monotonic() + _PROJECT_READ_WAIT, result))
        except queue.Full:
            raise ProjectBusyError("A capture history read is already queued") from None
        try:
            return result.result(timeout=_PROJECT_READ_WAIT)
        except TimeoutError:
            result.cancel()
            raise ProjectBusyError("Capture history read timed out") from None

    def drain_failure_details(self) -> tuple[list[dict[str, object]], int]:
        """Drain bounded, payload-free listener failures for this capture session."""
        details: list[dict[str, object]] = []
        dropped = 0
        for listener in self._listeners:
            if isinstance(listener, NativeProxy):
                records, overflow = listener.drain_failure_details()
                details.extend(records)
                dropped += overflow
        with self._lock:
            dropped += self._diagnostic_drops
            self._diagnostic_drops = 0
        return details, dropped

    def record_diagnostic(self, record: DiagnosticRecord) -> bool:
        """Persist a diagnostic through the active project's sole writer."""
        if not isinstance(record, DiagnosticRecord):
            raise TypeError("Expected a diagnostic record.")
        with self._lifecycle:
            if not self._ports or self._stopping or self._drained.is_set():
                return False
            return self._queue_diagnostic(record)

    def _queue_diagnostic(self, record: DiagnosticRecord, *, wait: float = 0.0) -> bool:
        with self._lock:
            self._pending_diagnostics += 1
        try:
            self._pending.put(record, timeout=wait)
        except queue.Full:
            with self._lock:
                self._pending_diagnostics -= 1
                self._diagnostic_drops += 1
                self._diagnostic_drops_total += 1
            return False
        return True

    def _record(self, exchange: BodyChunk | Exchange | RelayConnection) -> None:
        if self._discard_records:
            return
        if isinstance(exchange, BodyChunk) and (self._writer_failed or exchange.capture_token in self._failed_body_tokens):
            return
        try:
            if isinstance(exchange, BodyChunk) or isinstance(exchange, Exchange) and exchange.capture_token is not None:
                # The bounded writer queue slows forwarding under pressure instead of losing ordinary body bytes.
                self._pending.put(exchange, timeout=2.0)
            else:
                self._pending.put_nowait(exchange)
        except queue.Full:
            with self._lock:
                self._queue_drops += 1
                if isinstance(exchange, BodyChunk):
                    self._failed_body_tokens.add(exchange.capture_token)
        finally:
            if isinstance(exchange, Exchange) and exchange.capture_token is not None:
                self._failed_body_tokens.discard(exchange.capture_token)

    def _stop_listeners(self) -> None:
        ports, failures = self._close_ports(self._ports)
        with self._lifecycle:
            with self._lock:
                self._stop_failures += failures
            self._ports = ports
            self._stop_failed = bool(ports)
            if ports:
                self._discard_records = True
                return
            callback, self._on_listeners_stopped = self._on_listeners_stopped, None
        if callback is not None:
            try:
                records = callback()
                deadline = time.monotonic() + 1.0
                for record in records:
                    if not isinstance(record, DiagnosticRecord):
                        raise TypeError("Expected a diagnostic record.")
                    self._queue_diagnostic(record, wait=max(0.0, deadline - time.monotonic()))
            except Exception:
                with self._lock:
                    self._diagnostic_drops += 1
                    self._diagnostic_drops_total += 1
        with self._lifecycle:
            self._finish()

    def _finish(self) -> None:
        self._discard_records = True
        self._finished.set()
        if not self._writer_started:
            self._password = None
            self._pending = queue.Queue(maxsize=self._pending.maxsize)
            self._drained.set()

    def _close_ports(self, ports: Sequence[int]) -> tuple[tuple[int, ...], int]:
        remaining = list(ports)
        failures = 0
        for index in reversed(self._bind_order):
            if not remaining[index]:
                continue
            # A backend may fail before it releases the handle. Retry once, then retain it for Stop.
            for _ in range(2):
                try:
                    self._listeners[index].stop()
                except Exception:
                    failures += 1
                else:
                    remaining[index] = 0
                    break
        return (tuple(remaining) if any(remaining) else ()), failures

    def _http_batch(self, first: Exchange) -> list[Exchange]:
        batch = [first]
        deadline = time.monotonic() + HTTP_BATCH_WAIT
        for _ in range(HTTP_BATCH_LIMIT - 1):
            try:
                exchange = self._pending.get_nowait()
            except queue.Empty:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._finished.is_set():
                    break
                try:
                    exchange = self._pending.get(timeout=remaining)
                except queue.Empty:
                    break
            if not isinstance(exchange, Exchange) or exchange.capture_token is not None:
                self._deferred = exchange
                break
            batch.append(exchange)
        return batch

    def _recorded_http_batch(self, first: BodyChunk | Exchange) -> list[BodyChunk | Exchange]:
        # Keep fragments and the exchange that finalizes them in the same bounded
        # transaction. A commit per fragment cannot keep up on slower filesystems.
        batch = [first]
        deadline = time.monotonic() + HTTP_BATCH_WAIT
        for _ in range(HTTP_BATCH_LIMIT - 1):
            try:
                event = self._pending.get_nowait()
            except queue.Empty:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._finished.is_set():
                    break
                try:
                    event = self._pending.get(timeout=remaining)
                except queue.Empty:
                    break
            if not isinstance(event, BodyChunk) and not (
                isinstance(event, Exchange) and event.capture_token is not None
            ):
                self._deferred = event
                break
            batch.append(event)
        return batch

    def _serve_project_read(self, project: Project) -> None:
        reads = self._project_reads
        with self._lock:
            diagnostics_pending = self._pending_diagnostics > 0
        if reads is None or self._stopping or diagnostics_pending or self._pending.qsize() >= HTTP_BATCH_LIMIT:
            return
        try:
            request = reads.get_nowait()
        except queue.Empty:
            return
        if not request.result.set_running_or_notify_cancel():
            return
        deadline = min(request.deadline, time.monotonic() + _PROJECT_QUERY_BUDGET)

        def interrupted() -> bool:
            return self._stopping or time.monotonic() >= deadline or self._pending.qsize() >= HTTP_BATCH_LIMIT

        try:
            with project.capture_snapshot(interrupted):
                result = request.operation(project)
        except Exception as error:
            request.result.set_exception(error)
        else:
            request.result.set_result(result)

    def _write(self, *, listeners_started: Callable[[], bool] | None = None) -> None:
        project = None
        try:
            try:
                options = {"capture_signature": self._project_signature} if self._project_signature is not None else {}
                project = Project(self._path, create=False, password=self._password, **options)
            except Exception as error:
                if self._project_signature is None and not isinstance(error, PROJECT_ERRORS):
                    raise
                with self._lock:
                    self._writer_failed = True
                if self._project_signature is not None:
                    self._writer_start_error = error
                    return
            finally:
                self._password = None
                self._writer_ready.set()
            # Validate the project before binding and persist exchanges only after all binds succeed.
            if listeners_started is not None and not listeners_started():
                return
            while not self._finished.is_set() or not self._pending.empty() or self._deferred is not None:
                if self._project_reads is not None and project is not None:
                    self._serve_project_read(project)
                if self._deferred is not None:
                    exchange, self._deferred = self._deferred, None
                else:
                    try:
                        exchange = self._pending.get(timeout=0.1)
                    except queue.Empty:
                        continue
                legacy_batch = self._http_batch(exchange) if isinstance(exchange, Exchange) and exchange.capture_token is None else None
                recorded_batch = self._recorded_http_batch(exchange) if isinstance(exchange, BodyChunk) or (
                    isinstance(exchange, Exchange) and exchange.capture_token is not None
                ) else None
                if legacy_batch is not None:
                    count = len(legacy_batch)
                elif recorded_batch is not None:
                    count = sum(isinstance(event, Exchange) for event in recorded_batch)
                elif isinstance(exchange, DiagnosticRecord):
                    count = 0
                else:
                    count = 1
                if project is None:
                    with self._lock:
                        self._failed += count
                        if isinstance(exchange, DiagnosticRecord):
                            self._pending_diagnostics -= 1
                    continue
                try:
                    if isinstance(exchange, RelayConnection):
                        project.append_relay(exchange)
                    elif isinstance(exchange, DiagnosticRecord):
                        project.append_diagnostic(exchange)
                    elif recorded_batch is not None:
                        project.append_recorded_http_batch(recorded_batch)
                    else:
                        project.append_http_batch(legacy_batch if legacy_batch is not None else (exchange,))
                except PROJECT_ERRORS:
                    with self._lock:
                        self._failed += count
                        self._writer_failed = True
                else:
                    with self._lock:
                        self._saved += count
                finally:
                    if isinstance(exchange, DiagnosticRecord):
                        with self._lock:
                            self._pending_diagnostics -= 1
        finally:
            try:
                if project is not None:
                    try:
                        project.discard_staged_body_chunks()
                    except PROJECT_ERRORS:
                        with self._lock:
                            self._writer_failed = True
                    if self._project_signature is None:
                        project.close()
                    else:
                        self._close_verified_writer(project)
            finally:
                self._drained.set()

    def _close_verified_writer(self, project: Project) -> None:
        try:
            try:
                settled = project.settle_capture()
            finally:
                project.close()
            if closed_project_signature(self._path) != settled:
                raise ProjectBusyError("The closed project changed after the capture checkpoint")
            self._settled_signature = settled
        except PROJECT_ERRORS:
            with self._lock:
                self._writer_failed = True
