"""Private per-user location and public-certificate access for TLS inspection."""

from __future__ import annotations

from pathlib import Path

from . import l10n


def ca_directory() -> Path:
    """The app-owned CA lives outside every project and is never renderer-selected."""
    return l10n.configuration_path().parent / "inspection-ca"


def _native_ca():
    from . import _native_capture

    return _native_capture


def _function(name: str):
    function = getattr(_native_ca(), name, None)
    if not callable(function):
        raise ImportError("The installed Rust engine does not support TLS inspection")
    return function


def ca_status() -> tuple[Path, str] | None:
    """Inspect an existing CA without creating it or returning the private key."""
    status = _function("ca_status")(ca_directory())
    return None if status is None else (Path(status[0]), status[1])


def ensure_ca() -> tuple[Path, str]:
    """Create the app-owned CA on an explicit request or enabled capture start."""
    public_path, fingerprint = _function("ensure_ca")(ca_directory())
    return Path(public_path), fingerprint


def ca_public_path() -> Path | None:
    """Private host helper for a browser certificate importer."""
    status = ca_status()
    return None if status is None else status[0]
