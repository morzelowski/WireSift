"""Create and verify an encrypted snapshot before publishing it."""

import errno
import os
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from . import project_cipher
from .project import (
    APPLICATION_ID, SCHEMA_VERSION, Project, ProjectChangedError, ProjectFormatError, ProjectUnlockError,
    _assert_project_signature, closed_project_signature,
)
from .project_file import ProjectPublishDurabilityError as ProjectCopyDurabilityError
from .project_file import publish_project, require_unused_project_path


class ProjectCopyCancelled(Exception):
    """The copy was cancelled before it was published."""


def create_encrypted_copy(
    source: Path, destination: Path, *, source_password: str | None, destination_password: str,
    cancelled: Callable[[], bool] | None = None,
    expected_source_signature: tuple[int, int, int, int, int] | None = None,
) -> None:
    """Save a committed project snapshot under a new path and passphrase."""
    source, destination = Path(source).absolute(), Path(destination).absolute()
    suffix = project_cipher.ENCRYPTED_PROJECT_SUFFIX
    if destination.suffix.casefold() != suffix:
        raise ProjectFormatError("An encrypted copy requires the encrypted project file extension")
    source_encrypted = source.suffix.casefold() == suffix
    if not source_encrypted and source_password is not None:
        raise ProjectFormatError("A plaintext project does not have a passphrase")
    source_phrase = project_cipher.key_phrase(source_password) if source_encrypted else ""
    destination_phrase = project_cipher.key_phrase(destination_password)
    _check_cancelled(cancelled)
    _check_closed_source(source, expected_source_signature)
    require_unused_project_path(destination)
    backend = project_cipher.require_sqlcipher()

    work = TemporaryDirectory(prefix=".wiresift-copy-", dir=destination.parent, ignore_cleanup_errors=True)
    try:
        staged = Path(work.name) / f"project{suffix}"
        os.close(os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        try:
            with closing(backend.connect(
                f"{staged.as_uri()}?mode=rw", uri=True, timeout=1.0, cached_statements=0,
            )) as db:
                project_cipher.configure_encryption(db, destination_phrase)
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA synchronous = FULL")
                _check_closed_source(source, expected_source_signature)
                _export_snapshot(db, source, source_phrase, cancelled, expected_source_signature is not None)
            _check_cancelled(cancelled)
            _verify_staged_copy(staged, destination_password, cancelled)
        except (sqlite3.Error, backend.Error) as error:
            _check_cancelled(cancelled)
            _check_closed_source(source, expected_source_signature)
            code = (getattr(error, "sqlite_errorcode", 0) or 0) & 0xFF
            if code == sqlite3.SQLITE_FULL or str(error) == "database or disk is full":
                raise OSError(errno.ENOSPC, "The encrypted copy destination is full") from None
            raise ProjectFormatError("The encrypted copy could not be verified") from None

        with staged.open("r+b") as file:
            os.fsync(file.fileno())
        require_unused_project_path(destination)
        _check_cancelled(cancelled)
        _check_closed_source(source, expected_source_signature)
        publish_project(staged, destination)
    finally:
        try:
            work.cleanup()
        except OSError:
            # A denied permission repair can still leave private staging behind.
            pass


def _check_closed_source(source: Path, expected_signature: tuple[int, int, int, int, int] | None) -> None:
    if expected_signature is not None:
        _assert_project_signature(source, expected_signature)
        try:
            current = closed_project_signature(source)
        except (FileNotFoundError, ProjectFormatError):
            raise ProjectChangedError("The source project moved") from None
        if current != expected_signature:
            raise ProjectChangedError("The source project changed")


def _export_snapshot(
    db, source: Path, phrase: str, cancelled: Callable[[], bool] | None, closed_source: bool,
) -> None:
    # Match the closed project reader so opening the source does not create WAL/SHM files.
    options = "mode=ro&immutable=1" if closed_source else "mode=ro"
    try:
        db.execute("ATTACH DATABASE ? AS source KEY ?", (f"{source.as_uri()}?{options}", phrase))
    except project_cipher.SQLCIPHER_ERRORS as error:
        if phrase and (getattr(error, "sqlite_errorcode", 0) & 0xFF) in (
            sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT,
        ):
            raise ProjectUnlockError("The encrypted source project could not be unlocked") from None
        raise

    if cancelled is not None:
        db.set_progress_handler(cancelled, 1000)
    try:
        # A deferred read transaction keeps the attached source on one WAL snapshot.
        db.execute("BEGIN")
        application_id = db.execute("PRAGMA source.application_id").fetchone()[0]
        version = db.execute("PRAGMA source.user_version").fetchone()[0]
        if application_id != APPLICATION_ID or not 1 <= version <= SCHEMA_VERSION:
            raise ProjectFormatError("The source is not a supported WireSift project")
        if db.execute("PRAGMA source.integrity_check(1)").fetchone() != ("ok",):
            raise ProjectFormatError("The source project failed its integrity check")
        db.execute("SELECT sqlcipher_export('main', 'source')").fetchone()
        db.execute(f"PRAGMA main.application_id = {APPLICATION_ID}")
        db.execute(f"PRAGMA main.user_version = {version}")
        db.commit()
    finally:
        if cancelled is not None:
            db.set_progress_handler(None, 0)


def _verify_staged_copy(path: Path, password: str, cancelled: Callable[[], bool] | None) -> None:
    # The normal project opener validates the format and migrates older schemas in the copy.
    with closing(Project(path, create=False, password=password)) as copied:
        db = copied._db
        if cancelled is not None:
            db.set_progress_handler(cancelled, 1000)
        if db.execute("PRAGMA journal_mode = DELETE").fetchone()[0] != "delete":
            raise ProjectFormatError("The encrypted copy could not be sealed as one file")
        if (
            db.execute("PRAGMA cipher_integrity_check").fetchone() is not None
            or db.execute("PRAGMA integrity_check(1)").fetchone()[0] != "ok"
            or db.execute("PRAGMA foreign_key_check").fetchone() is not None
        ):
            raise ProjectFormatError("The encrypted copy failed its integrity check")
    if any(os.path.lexists(f"{path}{suffix}") for suffix in ("-journal", "-wal", "-shm")):
        raise ProjectFormatError("The encrypted copy could not be sealed as one file")


def _check_cancelled(cancelled: Callable[[], bool] | None) -> None:
    if cancelled is not None and cancelled():
        raise ProjectCopyCancelled from None
