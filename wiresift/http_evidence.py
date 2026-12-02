"""Format the approved metadata of one recorded exchange as a standalone report."""

from datetime import datetime, timedelta, timezone
import json

from . import __version__
from .model import HttpExchangeMetrics

PUBLIC_NOTE_LIMIT = 240


def evidence_document(exchange: HttpExchangeMetrics, public_note: str = "") -> str:
    if len(public_note) > PUBLIC_NOTE_LIMIT:
        raise ValueError("The evidence note is too long")
    values = {
        "format": "wiresift-http-evidence",
        "version": 1,
        "method": exchange.method,
        "status": exchange.status,
        "duration_ms": None if exchange.duration_ns is None else exchange.duration_ns // 1_000_000,
        "request_body_bytes": exchange.request_bytes,
        "response_body_bytes": exchange.response_bytes,
    }
    if public_note:
        values["public_note"] = public_note
    return json.dumps(values, indent=2) + "\n"


def har_evidence_document(exchange: HttpExchangeMetrics) -> str:
    if (exchange.started_ns is None or exchange.duration_ns is None
            or exchange.method is None or exchange.status is None):
        raise ValueError("The exchange is missing required HAR metrics")

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    started = epoch + timedelta(microseconds=exchange.started_ns // 1_000)
    duration_ms = exchange.duration_ns / 1_000_000
    entry = {
        "startedDateTime": started.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "time": duration_ms,
        "request": {
            "method": exchange.method,
            "url": "http://redacted.invalid/exchange",
            "httpVersion": "",
            "cookies": [],
            "headers": [],
            "queryString": [],
            "headersSize": -1,
            "bodySize": -1 if exchange.request_bytes is None else exchange.request_bytes,
        },
        "response": {
            "status": exchange.status,
            "statusText": "",
            "httpVersion": "",
            "cookies": [],
            "headers": [],
            "content": {"size": 0, "mimeType": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1 if exchange.response_bytes is None else exchange.response_bytes,
        },
        "cache": {},
        # DevTools imports the recorded total with unknown phase durations.
        "timings": {"send": -1, "wait": -1, "receive": -1},
        "_wiresift": {
            "timingSource": "recorded_total",
            "phaseTimingsRecorded": False,
            "responseContentOmitted": True,
        },
    }
    log = {"version": "1.2", "creator": {"name": "WireSift", "version": __version__}, "entries": [entry]}
    return json.dumps({"log": log}, indent=2) + "\n"
