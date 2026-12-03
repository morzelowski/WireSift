from dataclasses import dataclass

HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")


@dataclass(frozen=True, slots=True)
class TlsMetadata:
    protocol: str
    cipher: str
    peer_sha256: str
    not_after_ns: int | None


@dataclass(frozen=True, slots=True)
class HttpClientSocket:
    client_endpoint: str
    listener_endpoint: str
    accepted_ns: int


@dataclass(frozen=True, slots=True)
class HttpOpeningCandidate:
    exchange_id: int
    accepted_ns: int


@dataclass(frozen=True, slots=True)
class HttpTimelineTiming:
    accepted_ns: int | None
    started_ns: int | None
    duration_ns: int | None


@dataclass(frozen=True, slots=True)
class Exchange:
    started_ns: int
    duration_ns: int
    method: str
    url: str
    status: int
    request_headers: tuple[tuple[str, str], ...]
    response_headers: tuple[tuple[str, str], ...]
    request_preview: bytes
    response_preview: bytes
    request_bytes: int
    response_bytes: int
    tls: TlsMetadata | None = None
    client_socket: HttpClientSocket | None = None
    capture_token: str | None = None
    request_first_line: str | None = None
    response_first_line: str | None = None


@dataclass(frozen=True, slots=True)
class BodyChunk:
    capture_token: str
    direction: str
    offset: int
    data: bytes


@dataclass(frozen=True, slots=True)
class HttpBodyChunk:
    offset: int
    data: bytes
    available_bytes: int
    total_bytes: int
    complete: bool

    @property
    def next_offset(self) -> int:
        return self.offset + len(self.data)


@dataclass(frozen=True, slots=True)
class ImportedHarExchange:
    exchange: Exchange
    source_index: int
    request_incomplete: bool
    response_incomplete: bool
    duration_known: bool = True


@dataclass(frozen=True, slots=True)
class HarProvenance:
    source_digest: str
    source_name: str
    source_index: int
    request_incomplete: bool
    response_incomplete: bool
    duration_known: bool = True


@dataclass(frozen=True, slots=True)
class HttpMessagePreview:
    headers: tuple[tuple[str, str], ...] | None
    body: bytes
    body_bytes: int


@dataclass(frozen=True, slots=True)
class HttpExchangePreview:
    method: str
    url: str
    summary_truncated: bool
    status: int
    request: HttpMessagePreview
    response: HttpMessagePreview
    has_tls: bool
    url_truncated: bool = False


@dataclass(frozen=True, slots=True)
class RecordedResponseHead:
    exchange_id: int
    url: str
    method: str
    status: int
    headers: tuple[tuple[str, str], ...]
    imported: bool


@dataclass(frozen=True, slots=True)
class HttpExchangeMetrics:
    method: str | None
    status: int | None
    duration_ns: int | None
    request_bytes: int | None
    response_bytes: int | None
    started_ns: int | None = None


@dataclass(frozen=True, slots=True)
class HistoryRow:
    id: int
    started_ns: int
    method: str
    url: str
    status: int
    duration_ns: int
    bookmarked: bool = False
    response_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class SavedHistoryFilter:
    id: int
    name: str
    query: str
    status_class: int | None
    bookmarked_only: bool


@dataclass(frozen=True, slots=True)
class Annotation:
    note: str = ""
    bookmarked: bool = False


@dataclass(frozen=True, slots=True)
class RelayConnection:
    started_ns: int
    duration_ns: int
    client_endpoint: str
    upstream_endpoint: str
    client_preview: bytes
    upstream_preview: bytes
    client_bytes: int
    upstream_bytes: int
    client_eof: bool
    upstream_eof: bool
    outcome: str


@dataclass(frozen=True, slots=True)
class RelayRow:
    id: int
    started_ns: int
    duration_ns: int
    client_endpoint: str
    upstream_endpoint: str
    client_bytes: int
    upstream_bytes: int
    client_eof: bool
    upstream_eof: bool
    outcome: str
