"""Toolkit-independent rendering of bounded, recorded HTTP message previews."""

from collections.abc import Callable
import json
import re

from .model import HttpMessagePreview


_JSON_TOKENS = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:"]+')
_PRETTY_DEPTH_LIMIT = 40
_PRETTY_TEXT_LIMIT = 64 * 1024


def visible_text(text: str, *, multiline: bool = True) -> str:
    whitespace = "\n\t" if multiline else ""
    return "".join(char if char.isprintable() or char in whitespace else f"\\u{ord(char):04x}" for char in text)


def recorded_header_text(headers: tuple[tuple[str, str], ...] | None, tr: Callable[..., str]) -> str:
    if headers is None:
        return tr("message_headers_omitted")
    return "\n".join(
        f"{visible_text(name, multiline=False)}: {visible_text(value, multiline=False)}"
        for name, value in headers
    )


def _preview_bytes(data: bytes, *, as_hex: bool, annotate_hex: bool = False) -> str:
    if not as_hex:
        return data.decode("utf-8", errors="backslashreplace")
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        pairs = chunk.hex(" ")
        if annotate_hex:
            ascii_text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
            pairs = f"{offset:06x}  {pairs:<47}  {ascii_text}"
        lines.append(pairs)
    return "\n".join(lines)


def _pretty_json(text: str) -> str | None:
    try:
        json.loads(text, parse_int=str, parse_float=str)
    except (ValueError, RecursionError):
        return None

    # Whitespace is the only change. Keep keys, escapes and number spellings as recorded.
    openers, closers = ("{", "["), ("}", "]")
    depth = size = 0
    previous = ""
    parts = []
    for token in _JSON_TOKENS.findall(text):
        if token in ("NaN", "Infinity", "-Infinity"):
            return None
        prefix = ""
        if token in closers:
            depth -= 1
            if previous not in openers:
                prefix = "\n" + "  " * depth
        elif previous in (*openers, ","):
            prefix = "\n" + "  " * depth
        elif previous == ":":
            prefix = " "
        if token in openers:
            depth += 1
            if depth > _PRETTY_DEPTH_LIMIT:
                return None
        size += len(prefix) + len(token)
        if size > _PRETTY_TEXT_LIMIT:
            return None
        parts.append(prefix + token)
        previous = token
    return "".join(parts)


def inline_http_message_text(
    first_line: str, message: HttpMessagePreview, mode: str, tr: Callable[..., str],
) -> str:
    headers = recorded_header_text(message.headers, tr)
    summary = f"{first_line}\n{headers}" if headers else first_line
    if not message.body:
        return summary
    if mode == "pretty" and len(message.body) == message.body_bytes:
        try:
            text = message.body.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None and (formatted := _pretty_json(text)) is not None:
            return f"{summary}\n\n{formatted}"
    body = _preview_bytes(message.body, as_hex=mode == "hex", annotate_hex=mode == "hex")
    if mode == "hex" and (caption := tr("msg_hex_body")):
        body = f"{caption}\n{body}"
    return f"{summary}\n\n{body}"
