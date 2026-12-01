"""Exercise the Tk application and an HTTP exchange across two process runs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
import faulthandler
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import tkinter as tk

from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from tests.http_fixture import SyntheticOrigin as SyntheticOrigin
from wiresift.model import Annotation
from wiresift.ui import WireSiftApp


class Desktop:
    def __init__(self):
        engine = os.environ.get("WIRESIFT_TEST_HTTP_ENGINE", "python")
        assert engine in ("python", "rust"), f"Unknown HTTP capture engine: {engine}"
        print(f"Creating Tk {tk.TkVersion} root", flush=True)
        self.root = tk.Tk(className="WireSift")
        print(f"Creating WireSift workspace ({self.root.tk.call('tk', 'windowingsystem')}, {engine})", flush=True)
        self.callback_errors: list[BaseException] = []
        self.root.report_callback_exception = self.report_callback_exception
        self.app = WireSiftApp(self.root, http_engine=engine)
        self.until(self.root.winfo_viewable, "visible Tk window")

    def report_callback_exception(self, _error_type, error, _traceback):
        self.callback_errors.append(error)

    def until(self, condition, description: str, *, timeout: float = 8):
        print(f"Waiting for {description}", flush=True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.callback_errors:
                raise self.callback_errors.pop(0)
            if condition():
                return
            self.root.update()
            time.sleep(0.01)
        raise AssertionError(f"Timed out waiting for {description}")

    def inspect_exchange(self, *, select=True):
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
        if select:
            self.app.history.selection_set(matching_row())
        else:
            assert self.app.history.selection() == (matching_row(),)
        self.until(
            lambda: REQUEST_BODY.decode() in self.app.request_text.get("1.0", "end"),
            "request body in the inspector",
        )
        self.until(
            lambda: RESPONSE_BODY.decode() in self.app.response_text.get("1.0", "end"),
            "response body in the inspector",
        )

    def search_with_keyboard(self, query, history, *, matches):
        entry = self.app._search_entry
        self.root.focus_force()
        self.app._view_menu.invoke(0)
        self.until(lambda: self.root.focus_get() == entry, "search field focus")
        entry.delete(0, "end")
        entry.insert(0, query)
        entry.event_generate("<Return>")
        if matches:
            self.until(lambda: self.root.focus_get() == history, "history table focus")
            assert history.selection() == (history.get_children()[0],)
            assert history.focus() == history.selection()[0]
        else:
            assert not history.get_children()
            assert self.root.focus_get() == entry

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


def filter_status_with_keyboard(desktop: Desktop, path: Path, exchange_id: str):
    app = desktop.app
    selector = app._status_filter
    assert selector.current() == 0 and selector.get() == app.tr("status_all")
    original = app._project.get(int(exchange_id))
    jobs = replace(original, url="http://127.0.0.1:8000/jobs/500")
    bookmarked = str(app._project.append(replace(jobs, status=500)))
    server_error = str(app._project.append(replace(jobs, status=503)))
    success = str(app._project.append(replace(jobs, status=200)))
    app._project.save_annotation(int(bookmarked), Annotation(bookmarked=True))
    app._project.save_annotation(int(success), Annotation(bookmarked=True))

    with patch("wiresift.ui.PAGE_SIZE", 1):
        desktop.search_with_keyboard("jobs/500", app.history, matches=True)
        assert app.history.get_children() == (success,)
        app._older_button.invoke()
        app._older_button.invoke()
        assert app.history.get_children() == (bookmarked,)

        app._view_menu.invoke(0)
        app._search_entry.event_generate("<Tab>")
        desktop.until(lambda: desktop.root.focus_get() == selector, "HTTP status filter keyboard focus")
        selector.event_generate("<Down>")

        def focused_listbox():
            widget = desktop.root.tk.call("focus")
            return widget if widget and desktop.root.tk.call("winfo", "class", widget) == "Listbox" else ""

        desktop.until(focused_listbox, "status class list keyboard focus")
        choices = focused_listbox()
        for _ in range(5):
            desktop.root.tk.call("event", "generate", choices, "<Down>")
        desktop.root.tk.call("event", "generate", choices, "<Return>")
        desktop.until(lambda: app.history.get_children() == (server_error,), "first page of 5xx exchanges")
        assert selector.get() == "5xx"

        app._bookmark_filter.invoke()
        assert app.history.get_children() == (bookmarked,)
        app._capture_tabs.select(1)
        desktop.until(lambda: not selector.winfo_viewable(), "HTTP status filter hidden on TCP tab")
        app._capture_tabs.select(0)
        desktop.until(selector.winfo_viewable, "HTTP status filter restored on HTTP tab")
        assert selector.get() == "5xx"
        assert app.history.get_children() == (bookmarked,)

        language = "de" if app.language != "de" else "pl"
        menu = app._language_menu
        entries = {str(menu.entrycget(index, "value")): index for index in range(menu.index("end") + 1)}
        menu.invoke(entries[language])
        assert app.language == language
        assert selector.current() == 5 and selector.get() == "5xx"
        assert selector.cget("values")[0] == app.tr("status_all")
        assert app.history.get_children() == (bookmarked,)

        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            app._open_button.invoke()
        assert selector.current() == 0 and selector.get() == app.tr("status_all")
        assert app.history.get_children() == (success,)


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        desktop.search_with_keyboard("no-such-fixture", desktop.app.history, matches=False)
        desktop.search_with_keyboard("inventory-check", desktop.app.history, matches=True)
        desktop.inspect_exchange(select=False)
        (selected,) = desktop.app.history.selection()
        desktop.app._view_menu.invoke(0)
        entry = desktop.app._search_entry
        desktop.until(lambda: desktop.root.focus_get() == entry, "search field focus before a read error")
        with patch("wiresift.project.Project.history", side_effect=sqlite3.OperationalError("synthetic read error")):
            entry.delete(0, "end")
            entry.insert(0, "different-query")
            entry.event_generate("<Return>")
        assert entry.get() == "different-query"
        assert desktop.root.focus_get() == entry
        assert desktop.app._notice == "history_error"
        assert desktop.app.history.selection() == (selected,)
        filter_status_with_keyboard(desktop, path, selected)
    print("Reopened the project, inspected both bodies, and filtered HTTP history by status with the keyboard.")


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
