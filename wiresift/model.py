from dataclasses import dataclass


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


@dataclass(frozen=True, slots=True)
class HistoryRow:
    id: int
    started_ns: int
    method: str
    url: str
    status: int
    duration_ns: int
