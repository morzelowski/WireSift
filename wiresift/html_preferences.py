"""Persist GTK desktop presentation choices outside its ephemeral WebView."""

import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from .l10n import configuration_path


_VALUE_BYTES = 256
_KEYS = (
    "theme", "locale", "editor-text-size", "table-density", "history-hidden-columns",
    "split-work-area", "split-workspace-body", "split-message-pair", "split-message-area",
    "split-project-search-layout", "split-project-search-pair", "split-comparison-pair",
    "split-resource-analysis-layout", "split-resource-analysis-pair",
    "split-decoder-pair", "split-workbench-pair", "split-workbench-layout", "split-organizer-workspace",
    "split-organizer-main", "split-organizer-pair", "split-activity-split", "split-review-split",
)


def valid_preference(key: object, value: object) -> bool:
    return (isinstance(key, str) and key in _KEYS and isinstance(value, str)
            and len(value) <= _VALUE_BYTES and all(" " <= character <= "~" for character in value))


def preference_directory() -> Path:
    return configuration_path().with_name("html-preferences")


def _read_preference(path: Path) -> str | None:
    # Open without following links or waiting on pipes, then bound reads from the opened file.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _VALUE_BYTES:
            return None
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read(_VALUE_BYTES + 1).decode("ascii")
    finally:
        os.close(descriptor)


def load_preferences(directory: Path) -> dict[str, str]:
    preferences = {}
    for key in _KEYS:
        try:
            value = _read_preference(directory / key)
        except (OSError, UnicodeError):
            continue
        if value is not None and valid_preference(key, value):
            preferences[key] = value
    return preferences


def save_preference(directory: Path, key: str, value: str) -> None:
    if not valid_preference(key, value):
        raise ValueError("Invalid desktop preference")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Each key has its own file so concurrent windows can update independent choices.
    stream = NamedTemporaryFile(mode="wb", dir=directory, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(value.encode("ascii"))
        temporary.replace(directory / key)
    finally:
        temporary.unlink(missing_ok=True)
