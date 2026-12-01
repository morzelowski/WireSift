"""Launch graphical Chrome from WireSift and reopen its captured local navigation."""

from contextlib import closing, contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler
import os
from pathlib import Path
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
from threading import Thread
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from tests.http_fixture import NumericHTTPServer


PAGE_TITLE = "WireSift graphical browser smoke"
PAGE_BODY = "Synthetic loopback navigation from WireSift."
PAGE = f"<!doctype html><title>{PAGE_TITLE}</title><p>{PAGE_BODY}</p>".encode("utf-8")


class BrowserOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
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
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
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


def windows_browser_window(pid: int) -> bool:
    script = (
        f"$browser = Get-Process -Id {pid} -ErrorAction SilentlyContinue\n"
        "if ($browser -and $browser.MainWindowHandle -ne [IntPtr]::Zero "
        f"-and $browser.MainWindowTitle.StartsWith('{PAGE_TITLE}')) {{ 'visible' }}"
    )
    result = subprocess.check_output(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], text=True, timeout=5,
    )
    return result.strip() == "visible"


def browser_window_probe():
    if sys.platform == "darwin":
        native_smoke = Path(__file__).resolve().parents[1] / "packaging" / "macos" / "smoke-app.py"
        return runpy.run_path(str(native_smoke))["owns_window"]
    if sys.platform == "win32":
        return windows_browser_window
    if sys.platform == "linux":
        return linux_browser_window
    raise RuntimeError(f"No native browser window check for {sys.platform}")


def inspect_navigation(desktop: Desktop, origin: str):
    history = desktop.app.history

    def matching_row():
        return next((row for row in history.get_children() if (
            history.set(row, "method") == "GET"
            and history.set(row, "url") == f"{origin}/"
            and str(history.set(row, "status")) == "200"
        )), None)

    desktop.until(matching_row, "local browser GET 200 in history")
    history.selection_set(matching_row())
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

            desktop.until(window_is_visible, "visible native window owned by the launched browser")
            inspect_navigation(desktop, origin)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            desktop.until(lambda: not browser.profile.exists(), "isolated browser profile cleanup")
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
        run_phase(partial(phase, origin=origin), Path(filename))
        return

    print(f"Browser executable: {executable}", flush=True)
    if sys.platform == "darwin":
        manifest = executable.resolve().parent.parent / "Info.plist"
        if manifest.is_file():
            with manifest.open("rb") as metadata:
                version = plistlib.load(metadata).get("CFBundleShortVersionString")
            if version:
                print(f"Browser bundle version: {version}", flush=True)

    with tempfile.TemporaryDirectory(prefix="wiresift-browser-gui-") as temporary, serve_browser_origin() as origin:
        project = Path(temporary) / "browser-launch.wiresift"
        env = dict(os.environ, TMPDIR=temporary, TEMP=temporary, TMP=temporary)
        for mode in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_chromium_smoke", mode, str(project), origin],
                check=True, timeout=60, env=env,
            )


if __name__ == "__main__":
    main()
