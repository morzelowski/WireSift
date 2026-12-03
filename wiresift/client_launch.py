"""Launch explicitly selected clients with per-process HTTP proxy settings."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import tempfile
from time import monotonic

from .proxy import DEFAULT_HTTP_BIND_HOST, _parse_origin, normalize_bind_host


_PROXY_KEYS = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})
_PROFILE_QUIET_SECONDS = 2.0


def format_proxy_address(port: int, bind_host: str = DEFAULT_HTTP_BIND_HOST) -> str:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("An active local HTTP proxy port is required.")
    host = normalize_bind_host(bind_host)
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _executable_path(executable: Path) -> Path:
    path = Path(executable)
    if not path.is_absolute():
        raise ValueError("Choose an absolute path to the client executable.")
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("Choose an existing executable file.")
    if os.name == "nt" and path.suffix.casefold() != ".exe":
        raise ValueError("Choose a Windows .exe file.")
    return path


def _client_environment(proxy_address: str) -> dict[str, str]:
    child = {key: value for key, value in os.environ.items() if key.casefold() not in _PROXY_KEYS}
    child["http_proxy"] = child["HTTP_PROXY"] = f"http://{proxy_address}"
    return child


def launch_client(
    executable: Path, arguments: Sequence[str], proxy_port: int, *, bind_host: str = DEFAULT_HTTP_BIND_HOST,
) -> subprocess.Popen[bytes]:
    """Launch one client with the local HTTP proxy in its own environment."""
    path = _executable_path(executable)
    if isinstance(arguments, (str, bytes)) or any(
        not isinstance(argument, str) or "\0" in argument for argument in arguments
    ):
        raise ValueError("Provide the client arguments as individual strings.")
    address = format_proxy_address(proxy_port, bind_host)
    return subprocess.Popen([str(path), *arguments], env=_client_environment(address), shell=False, close_fds=True)


@dataclass
class BrowserLaunch:
    process: subprocess.Popen[bytes]
    _directory: tempfile.TemporaryDirectory[str]
    _profile_absent_since: float | None = field(init=False, default=None)

    @property
    def profile(self) -> Path:
        return Path(self._directory.name)

    def poll(self) -> int | None:
        return self.process.poll()

    def clean_up(self) -> bool:
        """Remove the exited browser's profile and wait for helper writes to settle."""
        if self.poll() is None:
            return False
        profile = self.profile
        if profile.exists():
            self._profile_absent_since = None
            self._directory.cleanup()
            if profile.exists():
                return False
        now = monotonic()
        if self._profile_absent_since is None:
            self._profile_absent_since = now
        return now - self._profile_absent_since >= _PROFILE_QUIET_SECONDS


def launch_chromium(
    executable: Path, origin: str | None, proxy_port: int, *, bind_host: str = DEFAULT_HTTP_BIND_HOST,
) -> BrowserLaunch:
    """Open a new Chromium profile using the selected HTTP proxy address."""
    path = _executable_path(executable)
    start_url = "about:blank"
    if origin is not None:
        local = _parse_origin(origin)
        if local.scheme != "http":
            raise ValueError("The Chromium launcher requires a local HTTP origin.")
        start_url = f"http://{local.authority}/"
    address = format_proxy_address(proxy_port, bind_host)
    # Keep a live browser's profile when the WireSift desktop closes first.
    profile = tempfile.TemporaryDirectory(prefix="wiresift-chromium-", delete=False)
    try:
        process = subprocess.Popen(
            [str(path),
             f"--user-data-dir={profile.name}",
             f"--proxy-server=http={address}",
             "--proxy-bypass-list=<-loopback>",
             "--no-first-run",
             "--no-default-browser-check",
             "--disable-background-networking",
             "--new-window",
             start_url],
            # Keep the browser independent of the desktop's current directory,
            # which may be a project or build volume. Its profile is writable.
            cwd=profile.name, env=_client_environment(address), shell=False, close_fds=True,
        )
    except BaseException:
        try:
            profile.cleanup()
        except OSError:
            pass
        raise
    return BrowserLaunch(process, profile)
