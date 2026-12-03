"""Launch graphical Chrome from WireSift and reopen its captured local navigation."""

from contextlib import closing, contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
from threading import Event, Thread
from time import monotonic
from tkinter import TclError
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from tests.http_fixture import NumericHTTPServer


PAGE_TITLE = "WireSift graphical browser smoke"
PAGE_BODY = "Synthetic loopback navigation from WireSift."
PAGE = f"<!doctype html><title>{PAGE_TITLE}</title><p>{PAGE_BODY}</p>".encode("utf-8")
WINDOW_DIAGNOSTIC_LIMIT = 256


class BrowserOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.server.navigation_seen.set()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *_):
        pass


@contextmanager
def serve_browser_origin():
    with NumericHTTPServer(("127.0.0.1", 0), BrowserOrigin) as server:
        server.navigation_seen = Event()
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", server.navigation_seen
        finally:
            server.shutdown()
            worker.join()


def linux_browser_window(pid: int) -> bool:
    tree = subprocess.check_output(["xwininfo", "-root", "-tree"], text=True, timeout=3)
    for window in re.findall(rf'^\s*(0x[0-9a-f]+) "{re.escape(PAGE_TITLE)}[^"\n]*"', tree, re.MULTILINE):
        owner = subprocess.run(
            ["xprop", "-id", window, "_NET_WM_PID"], capture_output=True, text=True, timeout=3,
        )
        if owner.returncode or owner.stdout.strip().partition(" = ")[2] != str(pid):
            continue
        info = subprocess.run(["xwininfo", "-id", window], capture_output=True, text=True, timeout=3)
        if not info.returncode and "Map State: IsViewable" in info.stdout:
            return True
    return False


def windows_window_probe():
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int

    def owns_window(pid: int, *, counts: dict[str, int] | None = None) -> bool:
        found = False
        title = ctypes.create_unicode_buffer(256)
        if counts is not None:
            counts.update(dict.fromkeys((
                "examined", "limit_reached", "visible", "owned", "owned_visible", "owned_fixture_title",
                "visible_fixture_title", "owned_visible_chromium_class", "matches",
            ), 0))
            class_name = ctypes.create_unicode_buffer(64)

        @callback
        def find_window(window, _data):
            nonlocal found
            if counts is not None and counts["examined"] >= WINDOW_DIAGNOSTIC_LIMIT:
                counts["limit_reached"] = 1
                return False
            owner = wintypes.DWORD()
            user32.GetWindowThreadProcessId(window, ctypes.byref(owner))
            owned = owner.value == pid
            if counts is None and not owned:
                return True
            visible = bool(user32.IsWindowVisible(window))
            if counts is None and not visible:
                return True
            fixture_title = (
                (owned or visible) and bool(user32.GetWindowTextW(window, title, len(title)))
                and title.value.startswith(PAGE_TITLE)
            )
            matching = owned and visible and fixture_title
            found = found or matching
            if counts is None:
                return not matching
            counts["examined"] += 1
            counts["visible"] += visible
            counts["owned"] += owned
            counts["owned_visible"] += owned and visible
            counts["owned_fixture_title"] += owned and fixture_title
            counts["visible_fixture_title"] += visible and fixture_title
            counts["matches"] += matching
            if owned and visible and user32.GetClassNameW(window, class_name, len(class_name)):
                counts["owned_visible_chromium_class"] += class_name.value == "Chrome_WidgetWin_1"
            return True

        completed = user32.EnumWindows(find_window, 0)
        if not completed and not found and not (counts and counts["limit_reached"]):
            raise ctypes.WinError(ctypes.get_last_error())
        return found

    return owns_window


def browser_window_probe():
    if sys.platform == "darwin":
        native_smoke = Path(__file__).resolve().parents[1] / "packaging" / "macos" / "smoke-app.py"
        return runpy.run_path(str(native_smoke))["owns_window"]
    if sys.platform == "win32":
        return windows_window_probe()
    if sys.platform == "linux":
        return linux_browser_window
    raise RuntimeError(f"No native browser window check for {sys.platform}")


def _navigation_row(desktop: Desktop, origin: str) -> str | None:
    history = desktop.app.history
    return next((row for row in history.get_children() if (
        history.set(row, "method") == "GET"
        and history.set(row, "url") == f"{origin}/"
        and str(history.set(row, "status")) == "200"
    )), None)


def inspect_navigation(desktop: Desktop, origin: str):
    matching_row = partial(_navigation_row, desktop, origin)
    desktop.until(matching_row, "local browser GET 200 in history")
    desktop.app.history.selection_set(matching_row())
    desktop.until(
        lambda: PAGE_BODY in desktop.app.response_text.get("1.0", "end"),
        "browser response in the inspector",
    )


def record_project(path: Path, origin: str, executable: Path):
    owns_window = browser_window_probe()
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        app.origin.set(origin)
        app.start_button.invoke()
        desktop.until(lambda: app._client_button.instate(("!disabled",)), "active client launcher button")
        app._client_button.invoke()
        launcher = desktop.root.nametowidget(".client_launch")
        desktop.until(launcher.winfo_viewable, "visible client launcher dialog")
        browser_mode = next(
            widget for group in launcher.winfo_children() for widget in group.winfo_children()
            if widget.winfo_class() == "TRadiobutton" and widget.cget("value") == "browser"
        )
        browser_mode.invoke()
        assert launcher.nametowidget("arguments").cget("state") == "disabled"
        with patch("wiresift.client_launch_ui.filedialog.askopenfilename", return_value=str(executable)):
            launcher.nametowidget("browse").invoke()
        launcher.nametowidget("launch").invoke()
        assert len(app._browser_processes) == 1, "WireSift did not launch a browser"
        browser = app._browser_processes[0]
        process = browser.process
        try:
            assert browser.profile.parent.resolve() == path.parent.resolve(), "Browser profile escaped test storage"
            assert browser.profile.is_dir()
            assert app._client_source_label.cget("text") == app.tr("client_launched", name=executable.name)

            def window_is_visible():
                assert process.poll() is None, f"Browser exited before showing a window ({process.returncode})"
                return owns_window(process.pid)

            try:
                # Hosted Windows runners can finish profile initialization well
                # before they create a visible desktop window. Keep verifying the
                # actual window and navigation, with a bounded startup allowance.
                started = monotonic()
                desktop.until(
                    window_is_visible, "visible native window owned by the launched browser",
                    timeout=45 if sys.platform == "win32" else 20,
                )
                print(f"Chromium native window visible after {monotonic() - started:.1f}s.", flush=True)
            except (AssertionError, OSError) as error:
                try:
                    navigation_seen = _navigation_row(desktop, origin) is not None
                except TclError:
                    error.add_note("WireSift history was unavailable while diagnosing browser navigation.")
                else:
                    error.add_note(f"Synthetic GET 200 visible in WireSift history: {navigation_seen}.")
                if sys.platform == "win32":
                    error.add_note(f"Chromium process {process.pid} exit status: {process.poll()}.")
                    try:
                        details = subprocess.run(
                            ["pwsh", "-NoProfile", "-Command", (
                                "Get-CimInstance Win32_Process -Filter 'ProcessId="
                                f"{process.pid}' | Select-Object ProcessId,ParentProcessId,SessionId "
                                "| ConvertTo-Json -Compress"
                            )], capture_output=True, text=True, timeout=5,
                        )
                    except (OSError, subprocess.TimeoutExpired) as diagnostic_error:
                        error.add_note(f"Chromium process details unavailable: {type(diagnostic_error).__name__}.")
                    else:
                        try:
                            values = json.loads(details.stdout) if details.returncode == 0 else None
                            metadata = {name: int(values[name]) for name in ("ProcessId", "ParentProcessId", "SessionId")}
                        except (TypeError, ValueError, KeyError):
                            metadata = None
                        error.add_note(f"Chromium process identifiers: {metadata}; CIM exit status: {details.returncode}.")
                    try:
                        local_state = (browser.profile / "Local State").is_file()
                        preferences = (browser.profile / "Default" / "Preferences").is_file()
                    except OSError as diagnostic_error:
                        error.add_note(f"Chromium profile milestones unavailable (errno {diagnostic_error.errno}).")
                    else:
                        error.add_note(f"Chromium initialized Local State: {local_state}, Default preferences: {preferences}.")
                    counts: dict[str, int] = {}
                    try:
                        owns_window(process.pid, counts=counts)
                    except OSError as diagnostic_error:
                        code = getattr(diagnostic_error, "winerror", None)
                        error.add_note(f"Win32 window counts unavailable (error {code}).")
                    else:
                        error.add_note(f"Win32 window counts, up to {WINDOW_DIAGNOSTIC_LIMIT} examined: {counts}.")
                raise
            inspect_navigation(desktop, origin)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            try:
                desktop.until(
                    lambda: browser not in app._browser_processes and not browser.profile.exists(),
                    "isolated browser profile cleanup", timeout=20,
                )
            except AssertionError as error:
                tracked = browser in app._browser_processes
                error.add_note(f"Browser exit code: {process.returncode}. Cleanup still tracked: {tracked}.")
                try:
                    browser.clean_up()
                except OSError as cleanup_error:
                    error.add_note(
                        f"Profile deletion failed with {type(cleanup_error).__name__}, errno {cleanup_error.errno}."
                    )
                raise
    print("Observed the isolated browser window and its saved navigation, then verified profile cleanup.")


def reopen_project(path: Path, origin: str):
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            app._open_button.invoke()
        app.search.set("no-such-browser-fixture")
        desktop.until(lambda: not app.history.get_children(), "nonmatching search in reopened history")
        app.search.set(origin)
        inspect_navigation(desktop, origin)
    print("Reopened the browser navigation in a fresh WireSift process.")


def main():
    variable = "WIRESIFT_TEST_CHROMIUM"
    executable = Path(os.environ.get(variable, ""))
    if not (executable.is_absolute() and executable.is_file() and os.access(executable, os.X_OK)):
        raise SystemExit(f"Set {variable} to the absolute path of a graphical Chromium-family executable.")

    if len(sys.argv) > 1:
        mode, filename, origin = sys.argv[1:]
        phase = {"record": partial(record_project, executable=executable), "reopen": reopen_project}[mode]
        run_phase(
            partial(phase, origin=origin), Path(filename),
            traceback_after=120 if sys.platform == "win32" and mode == "record" else 20,
        )
        return

    print(f"Browser executable: {executable}", flush=True)
    if sys.platform == "darwin":
        manifest = executable.resolve().parent.parent / "Info.plist"
        if manifest.is_file():
            with manifest.open("rb") as metadata:
                version = plistlib.load(metadata).get("CFBundleShortVersionString")
            if version:
                print(f"Browser bundle version: {version}", flush=True)

    with (
        tempfile.TemporaryDirectory(prefix="wiresift-browser-gui-") as temporary,
        serve_browser_origin() as (origin, navigation_seen),
    ):
        project = Path(temporary) / "browser-launch.wiresift"
        env = dict(os.environ, TMPDIR=temporary, TEMP=temporary, TMP=temporary)
        for mode in ("record", "reopen"):
            try:
                subprocess.run(
                    [sys.executable, "-m", "tests.gui_chromium_smoke", mode, str(project), origin],
                    check=True, timeout=130 if sys.platform == "win32" and mode == "record" else 90, env=env,
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                if sys.platform == "win32" and mode == "record":
                    error.add_note(f"Synthetic origin independently received a navigation: {navigation_seen.is_set()}.")
                raise


if __name__ == "__main__":
    main()
