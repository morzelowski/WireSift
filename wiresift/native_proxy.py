"""Adapt the optional Rust HTTP listener to the desktop capture session."""

from __future__ import annotations

import threading
from uuid import uuid4
from collections.abc import Callable
from ipaddress import ip_address
from os import PathLike

from .listener_settings import NetworkSettings
from .model import BodyChunk, Exchange, HttpClientSocket, TlsMetadata
from .proxy import DEFAULT_HTTP_BIND_HOST, TrustAnchorError, _parse_listener_origin, normalize_bind_host


class NativeProxyUnavailable(OSError):
    """The selected native listener is missing or incompatible."""


class NativeProxy:
    def __init__(
        self, origin: str | None, on_exchange: Callable[[Exchange], None], *, port: int = 0,
        ca_file: str | PathLike[str] | None = None, bind_host: str = DEFAULT_HTTP_BIND_HOST,
        desktop_proxy: bool = False,
        network: NetworkSettings = NetworkSettings(),
        ca_directory: str | PathLike[str] | None = None,
    ):
        self._bind_host = normalize_bind_host(bind_host, allow_ipv4_wildcard=origin is None)
        self._origin = None if origin is None else _parse_listener_origin(origin, self._bind_host)
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("Enter a port between 0 and 65535.")
        if ca_file is not None and (self._origin is None or self._origin.scheme != "https"):
            raise TrustAnchorError("A PEM trust anchor requires an HTTPS origin.")
        try:
            from ._native_capture import Listener
        except ImportError:
            raise NativeProxyUnavailable("The Rust HTTP capture engine is unavailable.") from None
        self._request_listener = None
        if network.configured and (not desktop_proxy or self._origin is not None):
            raise ValueError("Network settings require native desktop proxy routing.")
        if network.tls_inspection and ca_directory is None:
            raise ValueError("TLS inspection requires a local CA directory.")
        self._active_dns_overrides = tuple((rule.hostname, rule.address) for rule in network.dns_overrides
                                           if rule.enabled)
        if self._origin is None:
            desktop_listener = getattr(Listener, "from_desktop_proxy", None) if desktop_proxy else None
            if network.configured and (not callable(desktop_listener)
                                       or not getattr(Listener, "SUPPORTS_NETWORK_SETTINGS", False)):
                raise NativeProxyUnavailable("The installed Rust engine does not support desktop network settings.")
            if network.tls_inspection and not getattr(Listener, "SUPPORTS_TLS_INSPECTION", False):
                raise NativeProxyUnavailable("The installed Rust engine does not support TLS inspection.")
            if self._active_dns_overrides and not getattr(Listener, "SUPPORTS_DNS_OVERRIDES", False):
                raise NativeProxyUnavailable("The installed Rust engine does not support DNS overrides.")
            if network.upstream_rules and not getattr(Listener, "SUPPORTS_UPSTREAM_RULES", False):
                raise NativeProxyUnavailable("The installed Rust engine does not support ordered upstream rules.")
            if callable(desktop_listener):
                self._request_listener = desktop_listener
            elif ip_address(self._bind_host).is_loopback:
                self._request_listener = getattr(Listener, "from_request", None)
                if not callable(self._request_listener):
                    raise NativeProxyUnavailable("The installed Rust engine does not support request-selected routing.")
            else:
                self._request_listener = getattr(Listener, "from_local_interfaces", None)
                if not callable(self._request_listener):
                    raise NativeProxyUnavailable("The installed Rust engine does not support same-device interface listeners.")
        elif self._bind_host != DEFAULT_HTTP_BIND_HOST and not getattr(Listener, "SUPPORTS_BIND_HOST", False):
            raise NativeProxyUnavailable("The installed Rust engine does not support a custom listener address.")

        self._listener_type = Listener
        self._record = on_exchange
        self._capture_namespace = uuid4().hex
        self._port = port
        self._ca_file = ca_file
        self._network = network
        self._ca_directory = ca_directory
        self._lock = threading.Lock()
        self._listener = None
        self._reader = None
        self._final_counts = (0, 0, 0, 0)
        self._final_failure_details: list[dict[str, str | None]] = []
        self._final_failure_drops = 0

    @property
    def counts(self) -> tuple[int, int, int, int]:
        listener = self._listener
        return listener.counts() if listener is not None else self._final_counts

    def drain_failure_details(self) -> tuple[list[dict[str, str | None]], int]:
        """Return bounded failures without request paths, headers, or payloads."""
        with self._lock:
            listener = self._listener
            if listener is None:
                details, dropped = self._final_failure_details, self._final_failure_drops
                self._final_failure_details, self._final_failure_drops = [], 0
                return details, dropped
            drain = getattr(listener, "drain_failure_details", None)
            if not callable(drain):
                return [], 0
            records, dropped = drain()
            return [dict(zip(("code", "stage", "host", "reason"), record, strict=True)) for record in records], dropped

    def start(self) -> int:
        with self._lock:
            if self._listener is not None:
                return self._listener.port
            listener = self._start_listener()
            reader = threading.Thread(target=self._receive, args=(listener,), name="WireSift native records")
            try:
                reader.start()
            except RuntimeError as error:
                listener.stop()
                raise OSError("Unable to start the native capture reader.") from error
            self._listener, self._reader = listener, reader
            return listener.port

    def _start_listener(self):
        origin = self._origin
        if self._request_listener is not None:
            if self._network.configured:
                host, port = self._network.upstream or (None, None)
                options = {"upstream_host": host, "upstream_port": port, "dns_preference": self._network.dns_preference}
                if self._active_dns_overrides:
                    options["dns_overrides"] = list(self._active_dns_overrides)
                if self._network.upstream_rules:
                    options["upstream_rules"] = [
                        (rule.destination_host, rule.proxy) for rule in self._network.upstream_rules
                    ]
                if self._network.tls_inspection:
                    options.update(inspect_tls=True, ca_directory=self._ca_directory)
                return self._request_listener(self._port, self._bind_host, **options)
            return self._request_listener(self._port, self._bind_host)
        options = {} if self._bind_host == DEFAULT_HTTP_BIND_HOST else {"bind_host": self._bind_host}
        try:
            return self._listener_type(origin.scheme, origin.host, origin.port, self._port, self._ca_file, **options)
        except ValueError:
            raise TrustAnchorError("Unable to load the PEM trust anchor.") from None

    def stop(self) -> None:
        with self._lock:
            listener, reader = self._listener, self._reader
            if listener is None:
                return
            listener.stop()
            reader.join()
            self._final_counts = listener.counts()
            drain = getattr(listener, "drain_failure_details", None)
            if callable(drain):
                records, dropped = drain()
                self._final_failure_details.extend(
                    dict(zip(("code", "stage", "host", "reason"), record, strict=True)) for record in records
                )
                self._final_failure_drops += dropped
            self._listener = self._reader = None

    def _receive(self, listener) -> None:
        receive_event = getattr(listener, "receive_recording_event", None)
        if callable(receive_event):
            while (event := receive_event()) is not None:
                kind, capture_id, *fields = event
                token = f"{self._capture_namespace}:{capture_id}"
                if kind == "chunk":
                    direction, offset, data = fields
                    self._record(BodyChunk(token, "request" if direction == 0 else "response", offset, data))
                elif kind == "exchange":
                    self._record(self._exchange(tuple(fields), token))
            return
        receive = getattr(listener, "receive_with_socket", listener.receive)
        while (record := receive()) is not None:
            self._record(self._exchange(record))

    @staticmethod
    def _exchange(record: tuple, token: str | None = None) -> Exchange:
        first_lines = (None, None)
        if len(record) == 15:
            record, first_lines = record[:13], record[13:]
        if len(record) == 12:
            # Previously packaged native listeners do not report the accepted socket.
            record = (*record, None)
        (
            started, duration, method, url, status, request_headers, response_headers,
            request, response, sent, received, tls, client_socket,
        ) = record
        return Exchange(
            started, duration, method, url, status, tuple(request_headers), tuple(response_headers),
            request, response, sent, received, TlsMetadata(*tls) if tls else None,
            HttpClientSocket(*client_socket) if client_socket is not None else None, token, *first_lines,
        )
