"""Format the approved metadata of one recorded exchange as a standalone report."""

import json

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
