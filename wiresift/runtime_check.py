"""Runtime checks for optional project storage and capture components."""

from __future__ import annotations

import secrets
import sqlite3
import tempfile
import threading
import time
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer

from .capture import CaptureSession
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
        _verify_encrypted_file(path, marker)


def _verify_encrypted_file(path: Path, marker: bytes) -> None:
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


def verify_native_capture(*, encrypted: bool = False) -> None:
    marker = b"WireSift synthetic native capture check"
    probe_path = "/native-capture-check"
    password = secrets.token_urlsafe(32) if encrypted else None
    suffix = ENCRYPTED_PROJECT_SUFFIX if encrypted else ".wiresift"

    class Origin(BaseHTTPRequestHandler):
        timeout = 3

        def do_GET(self):
            if self.path != probe_path:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(marker)))
            self.end_headers()
            self.wfile.write(marker)

        def log_message(self, *_):
            pass

    with (
        tempfile.TemporaryDirectory(prefix="wiresift-native-capture-check-") as temporary,
        TCPServer(("127.0.0.1", 0), Origin) as origin,
    ):
        path = Path(temporary) / f"fixture{suffix}"
        Project(path, password=password).close()
        authority = f"127.0.0.1:{origin.server_address[1]}"
        target = f"http://{authority}"
        session = CaptureSession(path, target, password=password, http_engine="rust")
        origin.timeout = 3
        service = threading.Thread(target=origin.handle_request, name="WireSift capture check origin", daemon=True)
        service.start()
        try:
            listener_port = session.start()
            try:
                with closing(HTTPConnection("127.0.0.1", listener_port, timeout=3)) as client:
                    client.request("GET", probe_path, headers={"Host": authority})
                    with client.getresponse() as response:
                        if response.status != 200 or response.read(len(marker) + 1) != marker:
                            raise RuntimeError("Native capture did not forward the synthetic response")
                deadline = time.monotonic() + 5
                while session.status.saved == 0 and time.monotonic() < deadline:
                    time.sleep(0.01)
            finally:
                session.stop()
                deadline = time.monotonic() + 5
                while not session.stopped and time.monotonic() < deadline:
                    time.sleep(0.01)
            status = session.status
            if not session.stopped or status.saved != 1 or status.skipped or status.failed or status.writer_failed:
                raise RuntimeError("Native capture did not save the synthetic exchange")
            with closing(Project(path, create=False, password=password)) as reopened:
                rows = reopened.history("native-capture-check")
                record = reopened.get(rows[0].id) if len(rows) == 1 else None
                if record is None or (record.method, record.url, record.status, record.response_preview) != (
                    "GET", target + probe_path, 200, marker,
                ):
                    raise RuntimeError("Native capture history could not be reopened")
            if encrypted:
                _verify_encrypted_file(path, marker)
        finally:
            service.join()
