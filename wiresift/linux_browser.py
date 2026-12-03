"""Manage a packaged Chromium process and its disposable same-device profile."""

from contextlib import suppress
from dataclasses import dataclass
import os
from pathlib import Path
import signal
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic, sleep


_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_BROWSER_DIRECTORY = _PACKAGE_ROOT / "chromium"
_BROWSER_EXECUTABLE = _BROWSER_DIRECTORY / "chrome"
_BROWSER_ENVIRONMENT_OVERRIDES = {
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "chrome_devel_sandbox", "chromium_flags", "chromium_user_flags", "sslkeylogfile",
}


def _bundled_executable() -> Path | None:
    # The package manager owns the executable and the directories that select it.
    try:
        for directory in (_PACKAGE_ROOT, _BROWSER_DIRECTORY):
            details = directory.lstat()
            if details.st_uid != 0 or not stat.S_ISDIR(details.st_mode) or details.st_mode & 0o022:
                return None
        details = _BROWSER_EXECUTABLE.lstat()
        if (details.st_uid != 0 or not stat.S_ISREG(details.st_mode)
                or details.st_mode & 0o6022 or not os.access(_BROWSER_EXECUTABLE, os.X_OK)):
            return None
    except OSError:
        return None
    return _BROWSER_EXECUTABLE


def browser_proxy(address: str) -> str:
    """Use a concrete same-device address for a validated live listener."""
    if address.startswith("0.0.0.0:"):
        return "127.0.0.1:" + address.split(":", 1)[1]
    return address


@dataclass(slots=True)
class _Session:
    process: subprocess.Popen
    profile: TemporaryDirectory
    proxy: str
    stop: Event


class DesktopBrowser:
    """Own one process group and one private profile for the Linux workspace."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._session: _Session | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return _bundled_executable() is not None

    def open(self, proxy: str) -> str | None:
        executable = _bundled_executable()
        if executable is None:
            return "browser_unavailable"
        with self._lock:
            if self._closed:
                return "browser_requires_capture"
            if self._session is not None:
                if self._session.stop.is_set() or self._session.proxy != proxy:
                    return "browser_listener_in_use"
                return None
            profile = None
            process = None
            try:
                profile = TemporaryDirectory(prefix="wiresift-browser-")
                environment = {key: value for key, value in os.environ.items()
                               if key.lower() not in _BROWSER_ENVIRONMENT_OVERRIDES}
                process = subprocess.Popen(
                    [str(executable), f"--user-data-dir={profile.name}", f"--proxy-server=http://{proxy}",
                     "--proxy-bypass-list=<-loopback>", "--ignore-certificate-errors",
                     "--disable-background-networking", "--no-first-run",
                     "--no-default-browser-check", "--guest", "--new-window", "about:blank"],
                    cwd=executable.parent, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True,
                    env=environment,
                )
                sleep(0.15)
                if self._exited(process):
                    raise RuntimeError("The bundled browser exited during launch.")
                self._session = _Session(process, profile, proxy, Event())
                Thread(target=self._reap, args=(self._session,), name="WireSift browser cleanup").start()
            except (OSError, RuntimeError, subprocess.SubprocessError):
                self._session = None
                if process is not None:
                    self._close_process(process)
                return "browser_launch_failed"
            finally:
                if self._session is None and profile is not None:
                    with suppress(OSError):
                        profile.cleanup()
        return None

    def stop(self) -> None:
        with self._lock:
            if self._session is not None:
                self._session.stop.set()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._session is not None:
                self._session.stop.set()

    @staticmethod
    def _exited(process: subprocess.Popen) -> bool:
        # Keep the group leader unreaped until after the final group signal.
        return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    @classmethod
    def _close_process(cls, process: subprocess.Popen) -> None:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        deadline = monotonic() + 2.0
        while monotonic() < deadline and not cls._exited(process):
            sleep(0.05)
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1.0)

    def _reap(self, session: _Session) -> None:
        try:
            while not session.stop.wait(0.15) and not self._exited(session.process):
                pass
            self._close_process(session.process)
        finally:
            with suppress(OSError):
                session.profile.cleanup()
            with self._lock:
                self._session = None
