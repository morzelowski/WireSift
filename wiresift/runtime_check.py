"""Runtime checks for optional project storage and capture components."""

from __future__ import annotations

import secrets
import sqlite3
import tempfile
import threading
import time
from contextlib import ExitStack, closing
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
    fixed_path = "/native-capture-check/fixed"
    selected_path = "/native-capture-check/selected"
    password = secrets.token_urlsafe(32) if encrypted else None
    suffix = ENCRYPTED_PROJECT_SUFFIX if encrypted else ".wiresift"

    def body(port: int, path: str) -> bytes:
        return marker + f" {port} {path}".encode("ascii")

    class Origin(BaseHTTPRequestHandler):
        timeout = 3

        def do_GET(self):
            if self.path not in (fixed_path, selected_path):
                self.send_error(404)
                return
            reply = body(self.server.server_address[1], self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_):
            pass

    with (
        tempfile.TemporaryDirectory(prefix="wiresift-native-capture-check-") as temporary,
        TCPServer(("127.0.0.1", 0), Origin) as first,
        TCPServer(("127.0.0.1", 0), Origin) as second,
        ExitStack() as running,
    ):
        path = Path(temporary) / f"fixture{suffix}"
        Project(path, password=password).close()
        for origin in (first, second):
            worker = threading.Thread(
                target=origin.serve_forever, kwargs={"poll_interval": 0.05},
                name="WireSift capture check origin", daemon=True,
            )
            worker.start()
            running.callback(worker.join)
            running.callback(origin.shutdown)

        first_port, second_port = first.server_address[1], second.server_address[1]
        first_authority = f"127.0.0.1:{first_port}"
        second_authority = f"127.0.0.1:{second_port}"
        first_origin = f"http://{first_authority}"
        fixed_reply = body(first_port, fixed_path)
        fixed = CaptureSession(path, first_origin, password=password, http_engine="rust")
        _probe_capture(fixed, ((fixed_path, first_authority, fixed_reply),))

        selected = tuple(
            (f"http://{authority}{selected_path}", authority, body(port, selected_path))
            for authority, port in ((first_authority, first_port), (second_authority, second_port))
        )
        request_selected = CaptureSession(path, None, password=password, http_engine="rust")
        _probe_capture(request_selected, selected)

        expected = {first_origin + fixed_path: fixed_reply}
        expected.update((target, reply) for target, _, reply in selected)
        with closing(Project(path, create=False, password=password)) as reopened:
            rows = reopened.history(limit=len(expected) + 1)
            if len(rows) != len(expected):
                raise RuntimeError("Native capture history could not be reopened")
            for row in rows:
                record = reopened.get(row.id)
                reply = expected.pop(row.url, None)
                if record is None or reply is None or (record.method, record.status, record.response_preview) != (
                    "GET", 200, reply,
                ):
                    raise RuntimeError("Native capture history could not be reopened")
        if encrypted:
            _verify_encrypted_file(path, marker)


def _probe_capture(session: CaptureSession, requests: tuple[tuple[str, str, bytes], ...]) -> None:
    try:
        port = session.start()
        for target, authority, reply in requests:
            with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
                client.request("GET", target, headers={"Host": authority})
                with client.getresponse() as response:
                    if response.status != 200 or response.read(len(reply) + 1) != reply:
                        raise RuntimeError("Native capture did not forward the synthetic response")
        deadline = time.monotonic() + 5
        while session.status.saved < len(requests) and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        session.stop()
        deadline = time.monotonic() + 5
        while not session.stopped and time.monotonic() < deadline:
            time.sleep(0.01)
    status = session.status
    if not session.stopped or status.saved != len(requests) or status.skipped or status.failed or status.writer_failed:
        raise RuntimeError("Native capture did not save the synthetic exchanges")
