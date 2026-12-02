"""Validate desktop listener groups and their project representation."""

import json

from .proxy import normalize_bind_host

HTTP_LISTENER_LIMIT = 8
LISTENER_SETTINGS_BYTES = 2048
DEFAULT_LISTENER_SETTINGS = '{"version":1,"listeners":[{"bindHost":"127.0.0.1","port":8080}],"autoStart":false}'


class InvalidListenerSettings(ValueError):
    """The project listener document is invalid or too large."""


def listener_endpoints(listeners: object) -> tuple[tuple[str, int], ...]:
    """Return ordered endpoints for a bounded desktop listener group."""
    if not isinstance(listeners, list) or not 1 <= len(listeners) <= HTTP_LISTENER_LIMIT:
        raise InvalidListenerSettings("Invalid number of listeners")
    endpoints = []
    fixed_ports = set()
    for listener in listeners:
        if not isinstance(listener, dict) or listener.keys() != {"bindHost", "port"}:
            raise InvalidListenerSettings("Invalid listener fields")
        port = listener["port"]
        if type(port) is not int or not 0 <= port <= 65535 or port in fixed_ports:
            raise InvalidListenerSettings("Invalid listener endpoint")
        try:
            host = normalize_bind_host(listener["bindHost"], allow_ipv4_wildcard=True)
        except ValueError:
            raise InvalidListenerSettings("Invalid listener address") from None
        endpoints.append((host, port))
        if port:
            fixed_ports.add(port)
    return tuple(endpoints)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InvalidListenerSettings("Duplicate listener settings field")
    return fields


def encode_listener_settings(document: object) -> bytes:
    """Validate a versioned settings document, preserving its exact UTF-8 bytes."""
    if not isinstance(document, str) or not 1 <= len(document) <= LISTENER_SETTINGS_BYTES:
        raise InvalidListenerSettings("Invalid listener settings size")
    try:
        encoded = document.encode("utf-8")
        if len(encoded) > LISTENER_SETTINGS_BYTES:
            raise InvalidListenerSettings("Invalid listener settings size")
        fields = json.loads(document, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise InvalidListenerSettings("Invalid listener settings JSON") from None
    if (not isinstance(fields, dict) or fields.keys() != {"version", "listeners", "autoStart"}
            or type(fields["version"]) is not int or fields["version"] != 1
            or type(fields["autoStart"]) is not bool):
        raise InvalidListenerSettings("Invalid listener settings fields")
    listener_endpoints(fields["listeners"])
    return encoded
