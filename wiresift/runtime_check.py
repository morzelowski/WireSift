"""Packaged runtime check for authenticated project storage."""

from __future__ import annotations

import secrets
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from .model import Exchange
from .project import ENCRYPTED_PROJECT_SUFFIX, Project, ProjectUnlockError


def verify_project_encryption() -> None:
    marker = b"WireSift synthetic encrypted runtime check"
    password = secrets.token_urlsafe(32)
    exchange = Exchange(
        0, 0, "GET", "http://127.0.0.1/runtime-check", 200, (), (),
        b"", marker, 0, len(marker),
    )
    with tempfile.TemporaryDirectory(prefix="wiresift-encryption-check-") as directory:
        path = Path(directory) / f"synthetic{ENCRYPTED_PROJECT_SUFFIX}"
        with closing(Project(path, password=password)) as project:
            exchange_id = project.append(exchange)
        with closing(Project(path, create=False, password=password)) as project:
            if project.get(exchange_id) != exchange:
                raise RuntimeError("The installed encrypted runtime could not recover a synthetic exchange")
        try:
            with closing(Project(path, create=False, password=secrets.token_urlsafe(32))):
                pass
        except ProjectUnlockError:
            pass
        else:
            raise RuntimeError("The installed encrypted runtime accepted an unrelated passphrase")
        if marker in path.read_bytes():
            raise RuntimeError("The installed encrypted runtime wrote synthetic content in plaintext")
        try:
            with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as reader:
                reader.execute("SELECT name FROM sqlite_schema").fetchall()
        except sqlite3.DatabaseError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_NOTADB:
                raise
        else:
            raise RuntimeError("Ordinary SQLite could read the encrypted runtime's project")
