"""Exercise the Tk application and an HTTP exchange across two process runs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
from unittest.mock import patch
import faulthandler
import subprocess
import sys
import tempfile
import time
import tkinter as tk

from tests.http_fixture import NumericHTTPServer
from wiresift.ui import WireSiftApp


REQUEST_PATH = "/synthetic/inventory-check"
REQUEST_BODY = b'{"fixture":"wire-check-request"}'
RESPONSE_BODY = b'{"fixture":"wire-check-response"}'


class SyntheticOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != REQUEST_PATH or self.rfile.read(length) != REQUEST_BODY:
            self.send_error(400)
            return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(RESPONSE_BODY)))
        self.end_headers()
        self.wfile.write(RESPONSE_BODY)

    def log_message(self, *_):
        pass


@contextmanager
def serve_origin():
    with NumericHTTPServer(("127.0.0.1", 0), SyntheticOrigin) as origin:
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{origin.server_port}"
        finally:
            origin.shutdown()
            worker.join()


def request_through_proxy(port: int, origin: str) -> tuple[int, bytes]:
    client = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(
            "POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY,
            {"Content-Type": "application/json", "X-Fixture": "inventory"},
        )
        with client.getresponse() as response:
            return response.status, response.read()
    finally:
        client.close()


class Desktop:
    def __init__(self):
        print(f"Creating Tk {tk.TkVersion} root", flush=True)
        self.root = tk.Tk(className="WireSift")
        print(f"Creating WireSift workspace ({self.root.tk.call('tk', 'windowingsystem')})", flush=True)
        self.callback_errors: list[BaseException] = []
        self.root.report_callback_exception = self.report_callback_exception
        self.app = WireSiftApp(self.root)
        self.until(self.root.winfo_viewable, "visible Tk window")

    def report_callback_exception(self, _error_type, error, _traceback):
        self.callback_errors.append(error)

    def until(self, condition, description: str):
        print(f"Waiting for {description}", flush=True)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.callback_errors:
                raise self.callback_errors.pop(0)
            if condition():
                return
            self.root.update()
            time.sleep(0.01)
        raise AssertionError(f"Timed out waiting for {description}")

    def inspect_exchange(self):
        def matching_row():
            history = self.app.history
            for row in history.get_children():
                method = history.set(row, "method")
                url = history.set(row, "url")
                status = history.set(row, "status")
                if method == "POST" and url.endswith(REQUEST_PATH) and str(status) == "201":
                    return row
            return None

        self.until(matching_row, "POST 201 entry in history")
        self.app.history.selection_set(matching_row())
        self.until(
            lambda: REQUEST_BODY.decode() in self.app.request_text.get("1.0", "end"),
            "request body in the inspector",
        )
        self.until(
            lambda: RESPONSE_BODY.decode() in self.app.response_text.get("1.0", "end"),
            "response body in the inspector",
        )

    def close(self):
        if not self.root.tk.call("info", "commands", "."):
            return
        command = self.root.protocol("WM_DELETE_WINDOW")
        assert command, "WireSift did not register a window-close action"
        self.root.tk.call(command)
        self.until(lambda: not self.root.tk.call("info", "commands", "."), "window close")


def record_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            desktop.app._new_button.invoke()
        with serve_origin() as origin:
            desktop.app.origin.set(origin)
            desktop.app.start_button.invoke()
            desktop.until(lambda: desktop.app.bound_port is not None, "proxy listener")
            with ThreadPoolExecutor(max_workers=1) as clients:
                exchange = clients.submit(request_through_proxy, desktop.app.bound_port, origin)
                desktop.until(exchange.done, "HTTP response through the actual proxy")
                assert exchange.result() == (201, RESPONSE_BODY)
            desktop.inspect_exchange()
    assert path.is_file(), "The project file was not created"
    print("Created project, captured POST 201, displayed both bodies, and closed the desktop.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        desktop.app.search.set("no-such-fixture")
        desktop.until(lambda: not desktop.app.history.get_children(), "nonmatching search")
        desktop.app.search.set("inventory-check")
        desktop.inspect_exchange()
    print("Reopened the project in a fresh process, searched history, and inspected both bodies.")


def run_phase(phase, path: Path):
    faulthandler.dump_traceback_later(20)
    try:
        settings = path.with_suffix(".preferences.json")
        with (
            patch("wiresift.l10n.configuration_path", return_value=settings),
            patch("wiresift.ui.configuration_path", return_value=settings),
        ):
            phase(path)
    finally:
        faulthandler.cancel_dump_traceback_later()


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-gui-") as temporary:
        project = Path(temporary) / "fixture.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )


if __name__ == "__main__":
    main()
