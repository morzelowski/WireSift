"""Provision and verify the public local CA in a pinned Chromium profile before launch.

Chromium owns this database. An unknown browser or schema is left untouched and
the native host refuses to launch that browser profile.
"""

from contextlib import closing
import errno
from hashlib import sha256
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
from tempfile import mkstemp


_SUPPORTED_CHROMIUM = {"157.0.8103.78", "158.0.8127.88-1.1"}
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TRUSTED_CA = b"\x0a\x02\x08\x03"  # CertificateMetadata.trust.trust_type = TRUSTED.
_MAX_CA_BYTES = 16_384
_MAX_DATABASE_BYTES = 16 * 1024 * 1024
_MAX_SINGLETON_TARGET_BYTES = 255 + 1 + 10  # Hostname, separator and decimal PID.
_META_COLUMNS = [("key", "LONGVARCHAR", 1, 1), ("value", "LONGVARCHAR", 0, 0)]
_CERT_COLUMNS = [("sha256hash_hex", "TEXT", 0, 1), ("der_cert", "BLOB", 1, 0),
                 ("trust_settings", "BLOB", 1, 0)]


def _private_directory(path: Path, *, app_root: bool = False) -> bool:
    try:
        info = path.lstat()
        return (stat.S_ISDIR(info.st_mode) and not path.is_junction()
                and (os.name == "nt" or (info.st_uid == os.geteuid()
                                      and info.st_mode & (0o022 if app_root else 0o077) == 0)))
    except OSError:
        return False


def _certificate(path: Path, fingerprint: str) -> bytes | None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 1 <= info.st_size <= _MAX_CA_BYTES:
            return None
        if os.name != "nt" and info.st_uid != os.geteuid():
            return None
        pem = path.read_bytes()
        begin, end = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
        if not (pem.startswith(begin) and pem.rstrip().endswith(end)
                and pem.count(begin) == pem.count(end) == 1):
            return None
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        return der if sha256(der).hexdigest() == fingerprint else None
    except (OSError, UnicodeError, ValueError):
        return None


def _singleton_unowned(profile: Path) -> bool:
    """Accept only an absent lock or a local Chromium lock whose PID is gone.

    Leave stale symlinks for Chromium's own singleton handling on launch.
    """
    lock = profile / "SingletonLock"
    try:
        info = lock.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if (os.name == "nt" or not stat.S_ISLNK(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or not 1 <= info.st_size <= _MAX_SINGLETON_TARGET_BYTES):
        return False
    try:
        target = os.readlink(lock)
    except OSError:
        return False
    host, separator, pid_text = target.rpartition("-")
    if (separator != "-" or host != socket.gethostname() or not pid_text.isascii()
            or not pid_text.isdecimal() or len(pid_text) > 10):
        return False
    pid = int(pid_text)
    if not 1 <= pid < 2**31:
        return False
    try:
        os.kill(pid, 0)
    except OSError as error:
        return error.errno == errno.ESRCH
    return False


def _schema_matches(connection: sqlite3.Connection) -> bool:
    def columns(table: str) -> list[tuple[str, str, int, int]]:
        return [(row[1], row[2], row[3], row[5]) for row in connection.execute(f"PRAGMA table_info({table})")]

    return (columns("meta") == _META_COLUMNS and columns("certificates") == _CERT_COLUMNS
            and connection.execute("SELECT value FROM meta WHERE key='version'").fetchone() == ("1",)
            and connection.execute("SELECT value FROM meta WHERE key='last_compatible_version'").fetchone() == ("1",)
            and connection.execute("PRAGMA quick_check").fetchone() == ("ok",))


def _read_back(path: Path, fingerprint: str, der: bytes) -> bool:
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0)) as connection:
            return (_schema_matches(connection) and connection.execute(
                "SELECT der_cert, trust_settings FROM certificates WHERE sha256hash_hex=?", (fingerprint,)
            ).fetchone() == (der, _TRUSTED_CA))
    except sqlite3.Error:
        return False


def _create_database(path: Path, fingerprint: str, der: bytes) -> bool:
    descriptor, staged_name = mkstemp(prefix=".ServerCertificate-", dir=path.parent)
    os.close(descriptor)
    staged = Path(staged_name)
    try:
        with closing(sqlite3.connect(staged, timeout=0)) as connection:
            connection.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
            connection.executemany("INSERT INTO meta(key,value) VALUES (?,?)",
                                   [("version", "1"), ("last_compatible_version", "1")])
            connection.execute("CREATE TABLE certificates(sha256hash_hex TEXT PRIMARY KEY, "
                               "der_cert BLOB NOT NULL, trust_settings BLOB NOT NULL)")
            connection.execute("INSERT INTO certificates VALUES (?,?,?)", (fingerprint, der, _TRUSTED_CA))
            connection.commit()
        if not _read_back(staged, fingerprint, der):
            return False
        # Windows _commit requires a handle opened with write access.
        with staged.open("r+b") as stream:
            os.fsync(stream.fileno())
        if not _singleton_unowned(path.parent.parent):
            return False
        os.link(staged, path)  # Exclusive publication; never replace another profile database.
        return _read_back(path, fingerprint, der)
    finally:
        staged.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            staged.with_name(staged.name + suffix).unlink(missing_ok=True)


def _update_database(path: Path, fingerprint: str, der: bytes) -> bool:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_DATABASE_BYTES:
        return False
    if os.name != "nt" and info.st_uid != os.geteuid():
        return False
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True, timeout=0)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        if not _singleton_unowned(path.parent.parent):
            connection.rollback()
            return False
        if not _schema_matches(connection):
            connection.rollback()
            return False
        row = connection.execute(
            "SELECT der_cert, trust_settings FROM certificates WHERE sha256hash_hex=?", (fingerprint,)
        ).fetchone()
        if row is not None and row != (der, _TRUSTED_CA):
            connection.rollback()  # Respect a user's explicit change in Chromium.
            return False
        if row is None:
            connection.execute("INSERT INTO certificates VALUES (?,?,?)", (fingerprint, der, _TRUSTED_CA))
        connection.commit()
    return _read_back(path, fingerprint, der)


def provision_profile_ca(profile: Path, ca_path: Path, fingerprint: str, chromium_version: str) -> bool:
    """Return true only when the exact public CA has trusted profile metadata."""
    if (chromium_version not in _SUPPORTED_CHROMIUM or _DIGEST.fullmatch(fingerprint) is None
            or not profile.is_absolute() or profile.name != "ca-" + fingerprint
            or profile.parent.name != "Chromium" or profile.parent.parent.name != "WireSift"
            or ca_path != profile / "WireSift-CA.pem"
            or not _private_directory(profile.parent.parent, app_root=True)
            or not all(_private_directory(path) for path in (profile.parent, profile))
            or not _singleton_unowned(profile)):
        return False
    der = _certificate(ca_path, fingerprint)
    if der is None:
        return False
    directory = profile / "Default"
    try:
        if not directory.exists():
            directory.mkdir(mode=0o700)
        if not _private_directory(directory):
            return False
        database = directory / "ServerCertificate"
        sidecars = [directory / (database.name + suffix) for suffix in ("-journal", "-wal", "-shm")]
        sidecar_present = False
        for sidecar in sidecars:
            try:
                info = sidecar.lstat()
            except FileNotFoundError:
                continue
            sidecar_present = True
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or not 0 <= info.st_size <= _MAX_DATABASE_BYTES
                    or (os.name != "nt" and info.st_uid != os.geteuid())):
                return False
        if database.exists() or database.is_symlink():
            # SQLite resolves a closed profile's journal/WAL under BEGIN IMMEDIATE.
            # The schema, exact trust row and integrity are checked after recovery.
            return _update_database(database, fingerprint, der)
        if sidecar_present:
            return False  # Do not create a new database over orphaned SQLite state.
        return _create_database(database, fingerprint, der)
    except (OSError, sqlite3.Error, ValueError):
        return False
