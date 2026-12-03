"""Manage a packaged Chromium process and its disposable same-device profile."""

from binascii import Error as Base64Error
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import signal
import ssl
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
    "nss_default_db_type",
}
_CERTUTIL = Path("/usr/bin/certutil")
_MAX_CA_BYTES = 64 * 1024
_CA_NICKNAME = "WireSift local inspection CA"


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


def _certutil_executable() -> Path | None:
    """Use the packaged system NSS utility, never an executable from a user PATH."""
    try:
        details = _CERTUTIL.lstat()
        if (details.st_uid != 0 or not stat.S_ISREG(details.st_mode)
                or details.st_mode & 0o6022 or not os.access(_CERTUTIL, os.X_OK)):
            return None
    except OSError:
        return None
    return _CERTUTIL


def _public_ca(path: Path, fingerprint: str) -> bytes | None:
    """Match one public PEM certificate to the CA validated by the native engine."""
    try:
        if (not path.is_absolute() or path.is_symlink() or len(fingerprint) != 64
                or any(digit not in "0123456789abcdef" for digit in fingerprint)):
            return None
        details = path.stat()
        if not stat.S_ISREG(details.st_mode) or not 1 <= details.st_size <= _MAX_CA_BYTES:
            return None
        pem = path.read_bytes()
        prefix, suffix = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
        if not (pem.startswith(prefix) and pem.rstrip().endswith(suffix)
                and pem.count(prefix) == pem.count(suffix) == 1):
            return None
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    except (OSError, UnicodeError, ValueError, Base64Error):
        return None
    return pem if sha256(der).hexdigest() == fingerprint else None


def _private_environment(profile: Path) -> tuple[dict[str, str], Path]:
    """Keep Chromium's NSS database and all browser data in a disposable home."""
    home = profile / "home"
    database = home / ".local" / "share" / "pki" / "nssdb"
    database.mkdir(parents=True, mode=0o700)
    environment = {key: value for key, value in os.environ.items()
                   if key.lower() not in _BROWSER_ENVIRONMENT_OVERRIDES
                   and key not in {"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"}}
    environment.update({
        "HOME": str(home), "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
    })
    return environment, database


def _prepare_ca(profile: Path, pem: bytes, fingerprint: str, certutil: Path,
                environment: dict[str, str], database: Path) -> str | None:
    """Trust only the expected CA and verify imported DER and NSS trust flags."""
    public_copy = profile / "inspection-ca.pem"
    try:
        public_copy.write_bytes(pem)
        public_copy.chmod(0o600)
    except OSError:
        return "browser_ca_unavailable"
    store = f"sql:{database}"
    commands = (
        ["-N", "--empty-password", "-d", store],
        ["-A", "-d", store, "-n", _CA_NICKNAME, "-t", "C,,", "-i", str(public_copy)],
        ["-L", "-d", store, "-n", _CA_NICKNAME, "-r"],
        ["-L", "-d", store],
    )
    for index, arguments in enumerate(commands):
        try:
            result = subprocess.run([str(certutil), *arguments], env=environment,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            return "browser_ca_unavailable"
        if result.returncode != 0 or len(result.stdout) > _MAX_CA_BYTES:
            return "browser_ca_unavailable" if index == 0 else "browser_ca_invalid"
        if index == 2 and sha256(result.stdout).hexdigest() != fingerprint:
            return "browser_ca_invalid"
        if index == 3:
            trusted = [*_CA_NICKNAME.split(), "C,,"]
            if not any(line.split() == trusted for line in result.stdout.decode("ascii", errors="replace").splitlines()):
                return "browser_ca_invalid"
    with suppress(OSError):
        public_copy.unlink()
    return None


@dataclass(slots=True)
class _Session:
    process: subprocess.Popen
    profile: TemporaryDirectory
    proxy: str
    ca_fingerprint: str | None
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

    def open(self, proxy: str, ca: tuple[Path, str] | None = None) -> str | None:
        executable = _bundled_executable()
        if executable is None:
            return "browser_unavailable"
        fingerprint = None
        pem = None
        if ca is not None:
            if (not isinstance(ca, tuple) or len(ca) != 2 or not isinstance(ca[0], Path)
                    or not isinstance(ca[1], str)):
                return "browser_ca_invalid"
            fingerprint = ca[1]
            pem = _public_ca(ca[0], fingerprint)
            if pem is None:
                return "browser_ca_invalid"
        with self._lock:
            if self._closed:
                return "browser_requires_capture"
            if self._session is not None:
                if (self._session.stop.is_set() or self._session.proxy != proxy
                        or self._session.ca_fingerprint != fingerprint):
                    return "browser_listener_in_use"
                return None
            profile = None
            process = None
            try:
                profile = TemporaryDirectory(prefix="wiresift-browser-")
                environment, database = _private_environment(Path(profile.name))
                if pem is not None:
                    certutil = _certutil_executable()
                    if certutil is None:
                        return "browser_ca_unavailable"
                    error = _prepare_ca(Path(profile.name), pem, fingerprint, certutil, environment, database)
                    if error is not None:
                        return error
                process = subprocess.Popen(
                    [str(executable), f"--user-data-dir={profile.name}", f"--proxy-server=http://{proxy}",
                     "--proxy-bypass-list=<-loopback>", "--disable-background-networking", "--no-first-run",
                     "--no-default-browser-check", "--incognito", "--new-window", "about:blank"],
                    cwd=executable.parent, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True,
                    env=environment,
                )
                sleep(0.15)
                if self._exited(process):
                    raise RuntimeError("The bundled browser exited during launch.")
                self._session = _Session(process, profile, proxy, fingerprint, Event())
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
