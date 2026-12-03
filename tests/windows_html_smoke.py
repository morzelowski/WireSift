"""Verify the installed Windows WebView2 workspace with disposable local projects."""

import argparse
from collections.abc import Callable
from contextlib import closing, contextmanager
import ctypes
from ctypes import wintypes
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, NumericHTTPServer, SyntheticOrigin
from wiresift.model import Annotation, Exchange
from wiresift.project import Project, ProjectBusyError, closed_project_signature


_RESPONSE = b'{"fixture":"inventory"}'
_EXCHANGE = Exchange(
    1, 0, "GET", "http://127.0.0.1/inventory?synthetic=1", 200, (("Accept", "application/json"),),
    (("Content-Type", "application/json"),), b"", _RESPONSE, 0, len(_RESPONSE),
)
_OTHER_RESPONSE = b'{"fixture":"other"}'
_OTHER_EXCHANGE = replace(
    _EXCHANGE, url="http://127.0.0.1/other", response_preview=_OTHER_RESPONSE, response_bytes=len(_OTHER_RESPONSE),
)
_NOTE = Annotation("  Synthetic note żółć 🧪\n<review> & details  ", True)
_FAILURE_STAGE = re.compile(rb"WireSift HTML self-test failed at ([A-Za-z ]{1,40})\.")
_CAPTURE_TIMING = re.compile(
    rb"WireSift HTML self-test timing: total=([0-9]{1,6}) ms, Chromium=(-?[0-9]{1,6}) ms, "
    rb"exception=([A-Za-z]{1,60})\."
)
_INSPECTION_DIAGNOSTICS = b"WireSift HTML large inspection diagnostics: "
_CAPTURE_PORT = re.compile(rb"WireSift HTML self-test loopback port ([0-9]{1,5})\.")
_LARGE_REQUEST = b'{"fixture":"large-live-request","padding":"' + b"q" * 9216 + b'"}'
_LARGE_RESPONSE = b'{"fixture":"large-live-response","padding":"' + b"r" * 9216 + b'"}'
_GET_OWNER = 4
_GET_ROOT = 2
_SET_TEXT = 0x000C
_CLOSE_WINDOW = 0x0010
_GET_PASSWORD_CHAR = 0x00D2
_KEY_DOWN = 0x0100
_RETURN = 0x0D
_COMMAND = 0x0111
_ACCEPT = 1


class DesktopWindows:
    def __init__(self) -> None:
        self.api = ctypes.WinDLL("user32", use_last_error=True)
        self.callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        self.api.EnumWindows.argtypes = self.callback, wintypes.LPARAM
        self.api.EnumWindows.restype = wintypes.BOOL
        self.api.EnumChildWindows.argtypes = wintypes.HWND, self.callback, wintypes.LPARAM
        self.api.GetWindowThreadProcessId.argtypes = wintypes.HWND, ctypes.POINTER(wintypes.DWORD)
        self.api.GetWindowThreadProcessId.restype = wintypes.DWORD
        self.api.IsWindowVisible.argtypes = (wintypes.HWND,)
        self.api.IsWindowVisible.restype = wintypes.BOOL
        self.api.IsWindowEnabled.argtypes = self.api.IsWindowVisible.argtypes
        self.api.IsWindowEnabled.restype = wintypes.BOOL
        self.api.GetClassNameW.argtypes = wintypes.HWND, wintypes.LPWSTR, ctypes.c_int
        self.api.GetClassNameW.restype = ctypes.c_int
        self.api.GetWindowTextW.argtypes = self.api.GetClassNameW.argtypes
        self.api.GetWindowTextW.restype = ctypes.c_int
        self.api.GetWindow.argtypes = wintypes.HWND, wintypes.UINT
        self.api.GetWindow.restype = wintypes.HWND
        self.api.GetAncestor.argtypes = self.api.GetWindow.argtypes
        self.api.GetAncestor.restype = wintypes.HWND
        self.api.GetDlgItem.argtypes = wintypes.HWND, ctypes.c_int
        self.api.GetDlgItem.restype = wintypes.HWND
        self.api.SendMessageTimeoutW.argtypes = (
            wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
            wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t),
        )
        self.api.SendMessageTimeoutW.restype = ctypes.c_ssize_t
        self.api.PostMessageW.argtypes = wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
        self.api.PostMessageW.restype = wintypes.BOOL

    def _owned(self, handle: int | None, pid: int) -> bool:
        if not handle:
            return False
        process = wintypes.DWORD()
        return bool(self.api.GetWindowThreadProcessId(handle, ctypes.byref(process))) and process.value == pid

    def _class_name(self, handle: int) -> str:
        buffer = ctypes.create_unicode_buffer(256)
        self.api.GetClassNameW(handle, buffer, len(buffer))
        return buffer.value

    def _find(self, pid: int, owner: int | None, *, prompt: bool) -> int | None:
        windows = []

        @self.callback
        def visit(hwnd, _):
            if not self._owned(hwnd, pid) or not self.api.IsWindowVisible(hwnd):
                return True
            window_class = self._class_name(hwnd)
            if owner is not None:
                dialog_class = window_class.startswith("WindowsForms10.Window.") if prompt else window_class == "#32770"
                if dialog_class and self.api.GetWindow(hwnd, _GET_OWNER) == owner:
                    windows.append(hwnd)
            elif window_class.startswith("WindowsForms10.Window."):
                buffer = ctypes.create_unicode_buffer(256)
                self.api.GetWindowTextW(hwnd, buffer, len(buffer))
                if buffer.value == "WireSift":
                    windows.append(hwnd)
            return True

        if not self.api.EnumWindows(visit, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        assert len(windows) <= 1, "The smoke fixture launched multiple matching windows"
        return windows[0] if windows else None

    def wait(self, process: subprocess.Popen, *, owner: int | None = None, prompt: bool = False) -> int:
        description = "passphrase prompt" if prompt else "native project chooser" if owner else "installed WireSift window"
        return self._wait(process, lambda: self._find(process.pid, owner, prompt=prompt), description)

    def _wait(self, process: subprocess.Popen, probe: Callable[[], int | None], description: str) -> int:
        deadline = monotonic() + 30
        while monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(f"WireSift exited before opening the {description} ({process.returncode})")
            if window := probe():
                return window
            sleep(0.05)
        raise AssertionError(f"Timed out waiting for the {description}")

    def close(self, handle: int, pid: int) -> None:
        self._post(handle, pid, _CLOSE_WINDOW)

    def _post(self, handle: int, pid: int, message: int, wparam: int = 0, lparam: int = 0) -> None:
        if not self._owned(handle, pid) or not self.api.PostMessageW(handle, message, wparam, lparam):
            raise AssertionError("Could not post to the process-owned smoke window")

    def _query(self, handle: int, pid: int, message: int, wparam: int = 0, lparam: int = 0) -> int:
        result = ctypes.c_size_t()
        if not self._owned(handle, pid) or not self.api.SendMessageTimeoutW(
            handle, message, wparam, lparam, 0x22, 2000, ctypes.byref(result),
        ):
            raise AssertionError("The process-owned dialog control did not respond")
        return result.value

    def _text(self, edit: int, pid: int, text: str) -> None:
        buffer = ctypes.create_unicode_buffer(text)
        try:
            assert self._query(edit, pid, _SET_TEXT, lparam=ctypes.addressof(buffer)), "Could not set dialog text"
        finally:
            ctypes.memset(ctypes.addressof(buffer), 0, ctypes.sizeof(buffer))

    def _child(self, dialog: int, pid: int, matches: Callable[[int], bool]) -> int | None:
        candidates = []

        @self.callback
        def visit(hwnd, _):
            if (self._owned(hwnd, pid) and self.api.GetAncestor(hwnd, _GET_ROOT) == dialog
                    and self.api.IsWindowVisible(hwnd) and self.api.IsWindowEnabled(hwnd)):
                candidates.append(hwnd)
            return True

        assert self._owned(dialog, pid), "The smoke dialog belongs to a different process"
        self.api.EnumChildWindows(dialog, visit, 0)
        found = [hwnd for hwnd in candidates if matches(hwnd)]
        assert len(found) <= 1, "The smoke found more than one matching dialog control"
        return found[0] if found else None

    def accept_picker(self, process: subprocess.Popen, owner: int, dialog: int) -> None:
        pid = process.pid

        def accept_button() -> int | None:
            assert self._owned(dialog, pid) and self.api.GetWindow(dialog, _GET_OWNER) == owner
            button = self.api.GetDlgItem(dialog, _ACCEPT)
            if (self._owned(button, pid) and self.api.GetAncestor(button, _GET_ROOT) == dialog
                    and self.api.IsWindowVisible(button) and self.api.IsWindowEnabled(button)):
                return button
            return None

        # Confirm the existing selection using the real dialog's default button.
        button = self._wait(process, accept_button, "native picker confirmation button")
        self._post(dialog, pid, _COMMAND, _ACCEPT, button)

    def unlock(self, process: subprocess.Popen, dialog: int, passphrase: str) -> None:
        def password_edit(handle: int) -> bool:
            return self._class_name(handle).upper().startswith("WINDOWSFORMS10.EDIT.")

        pid = process.pid
        edit = self._wait(process, lambda: self._child(dialog, pid, password_edit), "native passphrase edit")
        assert self._query(edit, pid, _GET_PASSWORD_CHAR), "The native passphrase entry is unmasked"
        self._text(edit, pid, passphrase)
        # A queued Return addressed to the edit goes through the form's AcceptButton routing.
        self._post(edit, pid, _KEY_DOWN, _RETURN, 1)


@contextmanager
def _launch_window(launcher: Path, environment: dict[str, str], *args: str, capture_output: bool = False):
    output = subprocess.PIPE if capture_output else subprocess.DEVNULL
    with subprocess.Popen(
        [launcher, *args], cwd=launcher.parent, env=environment,
        stdin=subprocess.DEVNULL, stdout=output, stderr=output,
    ) as process:
        try:
            yield process
            assert process.wait(timeout=20) == 0, f"Windows desktop exited with code {process.returncode}"
        finally:
            if process.poll() is None:
                process.kill()


def _reported_stage(stderr: bytes) -> str:
    return next(
        (match[1].decode("ascii") for line in stderr.splitlines() if (match := _FAILURE_STAGE.fullmatch(line))),
        "startup or shutdown",
    )


def _reported_capture_diagnostics(stderr: bytes) -> str:
    """Expose bounded fields from the disposable fixture, never arbitrary host stderr."""
    summary = {}
    for line in stderr.splitlines():
        if match := _CAPTURE_TIMING.fullmatch(line):
            summary["totalMs"] = int(match[1])
            summary["chromiumMs"] = int(match[2])
            summary["exception"] = match[3].decode("ascii")
        if not line.startswith(_INSPECTION_DIAGNOSTICS):
            continue
        try:
            details = json.loads(line[len(_INSPECTION_DIAGNOSTICS):])
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(details, dict):
            continue
        for key in ("searchMatches", "hasRequestMarker", "hasRequestBody", "hasResponseBody",
                    "requestNoticeVisible", "responseNoticeVisible"):
            if type(details.get(key)) is bool:
                summary[key] = details[key]
        for key in ("rowCount", "requestPreviewLength", "responsePreviewLength"):
            if type(details.get(key)) is int and 0 <= details[key] <= 1_000_000:
                summary[key] = details[key]
        for key in ("selectedRow", "captureState", "browserState", "statusText"):
            value = details.get(key)
            if isinstance(value, str) and len(value) <= 200 and value.isprintable():
                summary[key] = value
    return f"; diagnostics={json.dumps(summary, ensure_ascii=True, separators=(',', ':'))}" if summary else ""


def _run(
    launcher: Path, environment: dict[str, str], mode: str, fixture: Path, *,
    passphrase: str | None = None, expected_error: str | None = None,
) -> None:
    arguments = [launcher, "--self-test", mode, str(fixture)]
    if expected_error is not None:
        arguments.extend(("--expect-error", expected_error))
    if passphrase is not None:
        arguments.append("--passphrase-stdin")
    try:
        result = subprocess.run(
            arguments, cwd=launcher.parent, env=environment, timeout=75, check=False,
            input=passphrase.encode("utf-8") if passphrase is not None else b"",
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    except subprocess.TimeoutExpired:
        raise AssertionError(f"Timed out waiting for the Windows {mode} scenario") from None
    if result.returncode:
        # The host reports fixed stages. Avoid copying external diagnostics into CI logs.
        stage = _reported_stage(result.stderr)
        raise AssertionError(f"Windows {mode} scenario failed at {stage} ({result.returncode})")


def _projects(launcher: Path, environment: dict[str, str], folder: Path) -> None:
    created = folder / "New inventory żółć.wiresift"
    _run(launcher, environment, "create", created)
    with closing(Project(created, create=False, read_only=True)) as reopened:
        assert reopened.history() == []
    assert set(folder.iterdir()) == {created}
    before = created.read_bytes()
    _run(launcher, environment, "create", created, expected_error="project_exists")
    assert created.read_bytes() == before and set(folder.iterdir()) == {created}

    password = f"  Fixture unlock żółć 🧪 {secrets.token_urlsafe(24)}  "
    for suffix, key in ((".wiresift", None), (".wiresiftx", password)):
        fixture = folder / f"Inventory review żółć{suffix}"
        with closing(Project(fixture, password=key)) as project:
            exchange_id = project.append(_EXCHANGE)
            other_id = project.append(_OTHER_EXCHANGE)
        assert (exchange_id, other_id) == (1, 2), "The smoke fixture must supply both exchange IDs"
        files = set(folder.iterdir())
        before = fixture.read_bytes()
        if key is not None:
            _run(launcher, environment, "open", fixture, passphrase=key.strip(), expected_error="unlock_failed")
            assert fixture.read_bytes() == before and set(folder.iterdir()) == files

        _run(launcher, environment, "annotate", fixture, passphrase=key)
        with closing(Project(fixture, create=False, read_only=True, password=key)) as reopened:
            assert reopened.annotation(1) == _NOTE
            assert reopened.get(1) == _EXCHANGE
        stored = fixture.read_bytes()
        assert set(folder.iterdir()) == files
        if key is not None:
            assert not stored.startswith(b"SQLite format 3\0")
            assert _NOTE.note.encode("utf-8") not in stored

        _run(launcher, environment, "read-note", fixture, passphrase=key)
        assert fixture.read_bytes() == stored and set(folder.iterdir()) == files


def _native_accept(
    windows: DesktopWindows, launcher: Path, environment: dict[str, str], folder: Path,
) -> None:
    created = folder / "Native save żółć.wiresift"
    files = set(folder.iterdir())
    with _launch_window(launcher, environment, "--self-test", "create", str(created), "--native-chooser") as process:
        form = windows.wait(process)
        windows.accept_picker(process, form, windows.wait(process, owner=form))
    with closing(Project(created, create=False, read_only=True)) as reopened:
        assert reopened.history() == []
    assert set(folder.iterdir()) == files | {created}

    encrypted = folder / "Native unlock żółć.wiresiftx"
    password = f"  Fixture unlock żółć 🧪 {secrets.token_urlsafe(24)}  "
    with closing(Project(encrypted, password=password)) as fixture:
        exchange_id = fixture.append(_EXCHANGE)
        fixture.append(replace(_EXCHANGE, url="http://127.0.0.1/other"))
    assert exchange_id == 1
    before = encrypted.read_bytes()
    files = set(folder.iterdir())
    with _launch_window(launcher, environment, "--self-test", "open", str(encrypted), "--native-chooser") as process:
        form = windows.wait(process)
        windows.accept_picker(process, form, windows.wait(process, owner=form))
        windows.unlock(process, windows.wait(process, owner=form, prompt=True), password)
    assert encrypted.read_bytes() == before and set(folder.iterdir()) == files
    print("Native Save and encrypted Open accepted the fixtures through their dialogs.")


class _CaptureOrigin(SyntheticOrigin):
    def do_POST(self):
        if self.headers.get("X-Fixture") != "capture-two":
            super().do_POST()
            return
        length = int(self.headers.get("Content-Length", 0))
        if self.path != REQUEST_PATH or length != len(_LARGE_REQUEST) or self.rfile.read(length) != _LARGE_REQUEST:
            self.send_error(400)
            return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(_LARGE_RESPONSE)))
        self.end_headers()
        self.wfile.write(_LARGE_RESPONSE)


def _wait_capture_closed(fixture: Path, port: int, mode: str) -> None:
    deadline = monotonic() + 10
    winsock_refused = getattr(errno, "WSAECONNREFUSED", errno.ECONNREFUSED)
    status = None
    settled = False
    while (remaining := deadline - monotonic()) > 0:
        with socket.socket() as client:
            # Winsock can take about two seconds to report that a closed loopback port refused the connection.
            client.settimeout(min(4.0, remaining))
            status = client.connect_ex(("127.0.0.1", port))
        try:
            closed_project_signature(fixture)
        except ProjectBusyError:
            settled = False
        else:
            settled = True
        if status in (errno.ECONNREFUSED, winsock_refused) and settled:
            return
        sleep(0.05)
    raise AssertionError(f"Installed {mode} ({fixture.suffix}) did not settle on close "
                         f"(loopback status {status}, project closed: {settled})")


def _capture_projects(windows: DesktopWindows, launcher: Path, environment: dict[str, str], folder: Path) -> None:
    password = f"  Fixture unlock żółć 🧪 {secrets.token_urlsafe(24)}  "
    with NumericHTTPServer(("127.0.0.1", 0), _CaptureOrigin) as origin:
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            fixtures = (
                ("capture", "Live capture.wiresift", None),
                ("capture", "Encrypted live capture.wiresiftx", password),
                ("capture-close", "Close while capturing.wiresift", None),
            )
            for mode, name, key in fixtures:
                project_path = folder / name
                with closing(Project(project_path, password=key)) as project:
                    assert (project.append(_EXCHANGE), project.append(_OTHER_EXCHANGE)) == (1, 2)
                with _launch_window(
                    launcher, environment, "--self-test", mode, str(project_path),
                    "--origin-port", str(origin.server_port), capture_output=True,
                ) as process:
                    form = windows.wait(process)
                    windows.accept_picker(process, form, windows.wait(process, owner=form))
                    if key is not None:
                        windows.unlock(process, windows.wait(process, owner=form, prompt=True), key)
                    try:
                        out, diagnostics = process.communicate(timeout=75)
                    except subprocess.TimeoutExpired:
                        raise AssertionError(f"Timed out waiting for installed {mode}") from None
                    assert process.returncode == 0, (
                        f"Installed {mode} failed at {_reported_stage(diagnostics)}"
                        f"{_reported_capture_diagnostics(diagnostics)}"
                    )
                ports = [match[1] for line in out.splitlines() if (match := _CAPTURE_PORT.fullmatch(line))]
                assert len(ports) == 1 and 1 <= int(ports[0]) <= 65535
                _wait_capture_closed(project_path, int(ports[0]), mode)
                expected = [(REQUEST_BODY, RESPONSE_BODY, "capture-one")]
                if mode == "capture":
                    expected.append((_LARGE_REQUEST, _LARGE_RESPONSE, "capture-two"))
                with closing(Project(project_path, create=False, read_only=True, password=key)) as project:
                    rows = project.history(REQUEST_PATH)
                    assert len(rows) == len(expected)
                    for row, (request, response, marker) in zip(reversed(rows), expected, strict=True):
                        assert (row.method, row.status, row.url) == (
                            "POST", 201, f"http://127.0.0.1:{origin.server_port}{REQUEST_PATH}",
                        )
                        exchange = project.get(row.id)
                        assert exchange is not None
                        assert (exchange.request_preview, exchange.response_preview) == (request, response)
                        assert ("x-fixture", marker) in tuple((name.lower(), value) for name, value in exchange.request_headers)
                if key is not None:
                    assert b"large-live-response" not in project_path.read_bytes()
        finally:
            origin.shutdown()
            thread.join()
    print("Installed WebView2 verified live loopback history in plain and encrypted projects and release on close.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", required=True, type=Path, help="path to installed WireSiftHtml.exe")
    parser.add_argument("--native-accept", action="store_true", help="also accept the native Save and unlock dialogs")
    parser.add_argument("--capture", action="store_true", help="require and exercise the installed Rust capture helper")
    arguments = parser.parse_args()
    if sys.platform != "win32":
        parser.error("this smoke requires an interactive Windows desktop")
    launcher = arguments.launcher.resolve()
    if launcher.name.lower() != "wiresifthtml.exe" or not launcher.is_file():
        parser.error("the launcher must be an installed WireSiftHtml.exe file")

    windows = DesktopWindows()
    with TemporaryDirectory(prefix="wiresift-windows-html-smoke-") as directory:
        scratch = Path(directory).resolve()
        # Match .NET's native temp root to Python's canonical fixture location.
        environment = {**os.environ, "TEMP": str(scratch.parent), "TMP": str(scratch.parent)}
        with _launch_window(launcher, environment) as process:
            windows.close(windows.wait(process), process.pid)
        with _launch_window(launcher, environment, "--self-test", "chooser") as process:
            form = windows.wait(process)
            windows.close(windows.wait(process, owner=form), process.pid)
        _projects(launcher, environment, scratch)
        if arguments.native_accept:
            _native_accept(windows, launcher, environment, scratch)
        if arguments.capture:
            _capture_projects(windows, launcher, environment, scratch)
    print("Installed WebView2 verified native launch and chooser cancellation, annotations, comparison, and Appearance.")


if __name__ == "__main__":
    main()
