"""Persist ordered HTTP listener settings independently from capture state."""

import json
import os
from pathlib import Path
import stat

from .capture import HTTP_LISTENER_LIMIT, HttpListenerConfig
from .l10n import _write_preferences
from .proxy import DEFAULT_HTTP_BIND_HOST


_MAX_SETTINGS_BYTES = 16 * 1024
_LISTENERS_KEY = "http_listeners"


def _validate_settings(configs: tuple[HttpListenerConfig, ...]) -> None:
    if not isinstance(configs, tuple) or not 1 <= len(configs) <= HTTP_LISTENER_LIMIT:
        raise ValueError(f"Save between one and {HTTP_LISTENER_LIMIT} HTTP listeners.")
    if any(not isinstance(config, HttpListenerConfig) for config in configs):
        raise ValueError("Invalid HTTP listener configuration.")
    fixed_ports = [config.port for config in configs if config.port]
    if len(fixed_ports) != len(set(fixed_ports)):
        raise ValueError("HTTP listener settings need distinct fixed ports.")


def load_http_listener_settings(path: Path) -> tuple[HttpListenerConfig, ...] | None:
    """Return a complete saved listener list, or None to use the desktop defaults."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            content = stream.read(_MAX_SETTINGS_BYTES + 1)
        if len(content) > _MAX_SETTINGS_BYTES:
            return None
        data = json.loads(content.decode("utf-8"))
        if not isinstance(data, dict) or data.keys() != {_LISTENERS_KEY}:
            return None
        rows = data[_LISTENERS_KEY]
        if not isinstance(rows, list) or not 1 <= len(rows) <= HTTP_LISTENER_LIMIT:
            return None
        if any(not isinstance(row, dict) or row.keys() not in ({"origin", "port"}, {"origin", "port", "bind_host"})
               for row in rows):
            return None
        configs = tuple(
            HttpListenerConfig(row["origin"], row["port"], row.get("bind_host", DEFAULT_HTTP_BIND_HOST))
            for row in rows
        )
        _validate_settings(configs)
        return configs
    except (OSError, RecursionError, ValueError):
        return None


def save_http_listener_settings(path: Path, configs: tuple[HttpListenerConfig, ...]) -> None:
    """Replace the settings file atomically with a complete listener list."""
    _validate_settings(configs)
    if any(len(config.origin) > _MAX_SETTINGS_BYTES for config in configs):
        raise ValueError("HTTP listener settings are too large.")
    rows = []
    for config in configs:
        row = {"origin": config.origin, "port": config.port}
        if config.bind_host != DEFAULT_HTTP_BIND_HOST:
            row["bind_host"] = config.bind_host
        rows.append(row)
    data = {_LISTENERS_KEY: rows}
    # The shared writer uses the same JSON defaults, including ASCII escaping.
    if len(json.dumps(data)) > _MAX_SETTINGS_BYTES:
        raise ValueError("HTTP listener settings are too large.")
    _write_preferences(path, data)
