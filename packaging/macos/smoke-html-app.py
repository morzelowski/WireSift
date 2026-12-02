"""Verify the packaged AppKit and WKWebView workspace using disposable projects."""

import argparse
from contextlib import ExitStack, closing
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import plistlib
from secrets import token_urlsafe
import selectors
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from wiresift.model import Annotation, Exchange
from wiresift.project import Project, closed_project_signature


def executable(app: Path) -> Path:
    with (app / "Contents/Info.plist").open("rb") as stream:
        name = plistlib.load(stream)["CFBundleExecutable"]
    return app / "Contents/MacOS" / name


def launch(
    app: Path, project: Path, error: str | None = None, *, passphrase: str | None = None, mode: str = "--self-test",
) -> None:
    launcher = executable(app)
    arguments = [launcher, mode, project]
    if error is not None:
        arguments.extend(("--expect-error", error))
    if passphrase is not None:
        arguments.append("--passphrase-stdin")
    subprocess.run(arguments, input=None if passphrase is None else passphrase.encode("utf-8"),
                   cwd=launcher.parent, check=True, timeout=32)


def _capture_line(stream: BinaryIO, stage: str, timeout: int) -> bytes:
    deadline = monotonic() + timeout
    line = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while len(line) < 128 and b"\n" not in line:
            if not selector.select(max(0, deadline - monotonic())):
                raise RuntimeError(f"Timed out waiting for the WKWebView capture {stage}")
            data = os.read(stream.fileno(), 128 - len(line))
            if not data:
                raise RuntimeError(f"The capture smoke exited before reporting its {stage}")
            line.extend(data)
    if not line.endswith(b"\n") or line.count(b"\n") != 1:
        raise RuntimeError(f"The capture smoke reported an invalid {stage}")
    return bytes(line)


def _capture_port(stream: BinaryIO) -> int:
    line = _capture_line(stream, "listener", 24)
    try:
        payload = json.loads(line.decode("ascii"))
        address = payload["address"] if set(payload) == {"address"} else ""
        host, port_text = address.split(":")
        port = int(port_text)
        if host == "127.0.0.1" and port_text == str(port) and 1 <= port <= 65535:
            return port
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    raise RuntimeError("The capture smoke reported an invalid loopback listener")


def _run_capture(
    app: Path, path: Path, fixtures: tuple[tuple[str, str], ...], *,
    password: str | None = None, close_window: bool = False,
) -> int:
    launcher = executable(app)
    mode = "--self-test-capture-close" if close_window else "--self-test-capture"
    arguments = [launcher, mode, path]
    if password is not None:
        arguments.append("--passphrase-stdin")
    with subprocess.Popen(
        arguments, cwd=launcher.parent, stdout=subprocess.PIPE,
        stdin=subprocess.PIPE if password is not None else subprocess.DEVNULL,
    ) as process:
        try:
            if password is not None:
                assert process.stdin is not None
                with process.stdin as private_input:
                    private_input.write(password.encode("utf-8"))
            assert process.stdout is not None
            port = _capture_port(process.stdout)
            for origin, marker in fixtures:
                if request_through_proxy(port, origin, fixture=marker) != (201, RESPONSE_BODY):
                    raise RuntimeError("The local proxy did not return the synthetic origin response")
            if (process.wait(timeout=32) != 0 or _capture_line(process.stdout, "result", 2)
                    != b"The native WKWebView project bridge check passed.\n"):
                raise RuntimeError("The WKWebView capture smoke failed")
        finally:
            if process.poll() is None:
                process.kill()
    return port


def _verify_capture(
    path: Path, port: int, fixtures: tuple[tuple[str, str], ...], *,
    password: str | None, files: set[Path],
) -> None:
    with socket.socket() as client:
        client.settimeout(0.5)
        if client.connect_ex(("127.0.0.1", port)) != errno.ECONNREFUSED:
            raise RuntimeError("Closing capture left the local listener reachable")
    closed_project_signature(path)
    expected = {origin + REQUEST_PATH: marker for origin, marker in fixtures}
    with closing(Project(path, create=False, read_only=True, password=password)) as project:
        rows = project.history(REQUEST_PATH)
        if (len(project.history()) != len(fixtures) + 2 or len(rows) != len(fixtures)
                or {row.url for row in rows} != expected.keys()):
            raise RuntimeError("The project does not contain exactly the expected captured exchanges")
        for row in rows:
            exchange = project.get(row.id)
            if (
                (row.method, row.status) != ("POST", 201)
                or exchange is None
                or exchange.request_preview != REQUEST_BODY or exchange.response_preview != RESPONSE_BODY
                or ("x-fixture", expected[row.url])
                    not in tuple((name.lower(), value) for name, value in exchange.request_headers)
            ):
                raise RuntimeError("Captured project evidence differs from the synthetic exchange")
    if set(path.parent.iterdir()) != files:
        raise RuntimeError("Closing capture left unexpected files")
    if password is not None:
        stored = path.read_bytes()
        if stored.startswith(b"SQLite format 3\0") or REQUEST_BODY in stored or RESPONSE_BODY in stored:
            raise RuntimeError("The encrypted recording contains plaintext project data")


def _exercise_capture(app: Path, folder: Path, seed: Exchange, passphrase: str) -> None:
    scenarios = (
        ("Recorded traffic.wiresift", None, ("capture-one", "capture-two"), False),
        ("Encrypted recording.wiresiftx", passphrase, ("capture-one", "capture-two"), False),
        ("Close while recording.wiresift", None, ("capture-before-window-close",), True),
    )
    for name, password, markers, close_window in scenarios:
        path = folder / name
        with closing(Project(path, password=password)) as project:
            if project.append(seed) != 1:
                raise RuntimeError("The capture project did not contain its initial exchange")
            project.append(replace(seed, url="http://127.0.0.1/health-check"))
        files = set(folder.iterdir())
        with ExitStack() as origins:
            fixtures = tuple((origins.enter_context(serve_origin()), marker) for marker in markers)
            port = _run_capture(app, path, fixtures, password=password, close_window=close_window)
        _verify_capture(path, port, fixtures, password=password, files=files)
    print("WKWebView recorded local requests to plain and encrypted projects and released capture after window close.")


def main(app: Path, *, capture: bool = False) -> None:
    with TemporaryDirectory(prefix="wiresift-html-smoke-") as temporary:
        folder = Path(temporary).resolve()
        response = b'{"fixture":"inventory"}'
        fixture = Exchange(
            1, 2, "GET", "http://127.0.0.1/inventory?synthetic-query-marker=1", 200, (("Accept", "application/json"),),
            (("Content-Type", "application/json"),), b"", response, 0, len(response),
        )
        alternate = b'{"fixture":"alternate"}'
        selection = replace(fixture, url="https://assets.test/catalog", response_preview=alternate,
                            response_bytes=len(alternate))
        # The encrypted fixture verifies exact Unicode and whitespace using a disposable secret.
        passphrase = f" żółć {token_urlsafe(24)}  "
        note = Annotation("  Synthetic note żółć 🧪\n<review> & details  ", True)
        for suffix, password in ((".wiresift", None), (".wiresiftx", passphrase)):
            path = folder / f"Inventory review żółć{suffix}"
            with closing(Project(path, password=password)) as project:
                project.append(selection)
                annotated_id = project.append(fixture)
            before = path.read_bytes()
            if password is not None and (before.startswith(b"SQLite format 3\0") or response in before):
                raise RuntimeError("The encrypted fixture contains plaintext project data")
            original = set(folder.iterdir())
            if password is not None:
                launch(app, path, "unlock_failed", passphrase=password.strip())
            launch(app, path, passphrase=password)
            if path.read_bytes() != before or set(folder.iterdir()) != original:
                raise RuntimeError("The HTML workspace changed the synthetic project")

            launch(app, path, passphrase=password, mode="--self-test-annotation")
            with closing(Project(path, create=False, read_only=True, password=password)) as project:
                if project.annotation(annotated_id) != note or not project.history("")[0].bookmarked:
                    raise RuntimeError("The saved annotation did not survive re-open")
            encrypted_data = path.read_bytes() if password is not None else b""
            if set(folder.iterdir()) != original or note.note.encode("utf-8") in encrypted_data:
                raise RuntimeError("Annotation save left unexpected files or plaintext")

            with closing(Project(path, create=False, password=password)) as writer:
                writer.append(fixture)
                active = {item.name: item.read_bytes() for item in folder.iterdir()}
                launch(app, path, "project_busy", passphrase=password)
                if {item.name: item.read_bytes() for item in folder.iterdir()} != active:
                    raise RuntimeError("The HTML workspace changed files for the active project")

        missing = folder / "unavailable.wiresift"
        launch(app, missing, "unsupported_project")
        if missing.exists():
            raise RuntimeError("The HTML workspace created a missing project")

        created = folder / "New inventory żółć.wiresift"
        previous_files = set(folder.iterdir())
        launch(app, created, mode="--self-test-create")
        files_after_create = set(folder.iterdir())
        new_files = files_after_create - previous_files
        # macOS can return a decomposed spelling of the name in directory listings.
        if not (previous_files <= files_after_create and len(new_files) == 1 and new_files.pop().samefile(created)):
            raise RuntimeError("Project creation left unexpected files")
        before = created.read_bytes()
        launch(app, created, "project_exists", mode="--self-test-create")
        if created.read_bytes() != before or set(folder.iterdir()) != files_after_create:
            raise RuntimeError("A duplicate name changed the existing project")

        with closing(Project(created, create=False)) as writer:
            if writer.history(""):
                raise RuntimeError("The newly created project history is not empty")
            writer.append(selection)
            writer.append(fixture)
        launch(app, created)

        if capture:
            _exercise_capture(app, folder, fixture, passphrase)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="path to the packaged WireSift HTML.app")
    parser.add_argument("--capture", action="store_true", help="also verify local HTTP recording and shutdown")
    args = parser.parse_args()
    main(args.app.resolve(), capture=args.capture)
