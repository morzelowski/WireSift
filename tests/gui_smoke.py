"""Exercise the Tk application and an HTTP exchange across two process runs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
import base64
import faulthandler
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import tkinter as tk
from tkinter import ttk
from urllib.parse import urlsplit

from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from tests.http_fixture import SyntheticOrigin as SyntheticOrigin
from wiresift.desktop_theme import PALETTES, SASH_THICKNESS
from wiresift.l10n import LANGUAGES, THEMES, TRAFFIC_LAYOUT_DEFAULTS, number
from wiresift.model import Annotation, Exchange
from wiresift.project import Project
from wiresift.proxy import PREVIEW_LIMIT
from wiresift.traffic_preview import RestoredPreviewFocus
from wiresift.ui import WireSiftApp


DETACHED_SIZES = {"request": (520, 330), "relay_upstream": (580, 374)}
DETACHED_POSITIONS = {"request": (96, 100), "relay_upstream": (130, 100)}
REQUEST_PRETTY = json.dumps(json.loads(REQUEST_BODY), indent=2)
RESPONSE_PRETTY = json.dumps(json.loads(RESPONSE_BODY), indent=2)
DEFAULT_TRAFFIC_RATIOS = tuple(
    tuple(TRAFFIC_LAYOUT_DEFAULTS[f"{protocol}_{split}"] for split in ("history", "preview"))
    for protocol in ("http", "tcp")
)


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
        history = self.app.history
        row = matching_row()
        assert str(history.set(row, "id")) == row
        assert history.set(row, "history_host") == urlsplit(history.set(row, "url")).netloc
        assert history.set(row, "history_path") == REQUEST_PATH
        assert str(history.set(row, "history_size")) == str(len(RESPONSE_BODY))
        if select:
            self.app.history.selection_set(matching_row())
        else:
            assert self.app.history.selection() == (matching_row(),)
        self.until(
            lambda: REQUEST_PRETTY in self.app.request_text.get("1.0", "end"),
            "request body in the inspector",
        )
        self.until(
            lambda: RESPONSE_PRETTY in self.app.response_text.get("1.0", "end"),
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

    def show_new_history_with_keyboard(self, history):
        button = self.app._show_new_button
        self.until(button.winfo_viewable, "visible Show New Entries button")
        assert button.cget("text") == self.app.tr("show_new_entries")
        self.root.focus_force()
        previous = button.tk_focusPrev()
        previous.focus_set()
        previous.event_generate("<Tab>")
        self.until(lambda: self.root.focus_get() == button, "keyboard focus on Show New Entries")
        button.event_generate("<KeyPress-space>")
        button.event_generate("<KeyRelease-space>")
        self.until(lambda: self.root.focus_get() == history, "history keyboard focus after showing new entries")
        assert not button.winfo_viewable()

    def close(self):
        if not self.root.tk.call("info", "commands", "."):
            return
        command = self.root.protocol("WM_DELETE_WINDOW")
        assert command, "WireSift did not register a window-close action"
        self.root.tk.call(command)
        self.until(lambda: not self.root.tk.call("info", "commands", "."), "window close")


def record_project(path: Path):
    with closing(Desktop()) as desktop, patch("wiresift.ui.PAGE_SIZE", 2):
        app = desktop.app
        initial = PALETTES["dark"]
        assert app._theme.get() == "dark" and desktop.root.cget("background") == initial.canvas
        if desktop.root.tk.call("tk", "windowingsystem") == "x11":
            assert str(app._http_history_menu.cget("activebackground")) == initial.menu_active
            assert str(app._appearance_menu.cget("selectcolor")) == initial.ink
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        with serve_origin() as origin, ThreadPoolExecutor(max_workers=1) as clients:
            app.origin.set(origin)
            app.start_button.invoke()
            desktop.until(lambda: app.bound_port is not None, "proxy listener")

            def capture(saved):
                exchange = clients.submit(request_through_proxy, app.bound_port, origin, fixture=f"history-entry-{saved}")
                desktop.until(exchange.done, "HTTP response through the actual proxy")
                assert exchange.result() == (201, RESPONSE_BODY)
                desktop.until(lambda: app._status.saved == saved, f"{saved} committed HTTP exchanges")

            capture(1)
            desktop.inspect_exchange()
            check_live_history(desktop, capture)
            record_traffic_layout(desktop, path)
            record_detached_layout(desktop)
        backend = desktop.root.tk.call("tk", "windowingsystem")
        if backend == "aqua":
            desktop.root.tk.call("::tk::mac::Quit")
            desktop.until(lambda: not desktop.root.tk.call("info", "commands", "."), "application Quit saved the layout")
    assert path.is_file(), "The project file was not created"
    saved = saved_detached_layout(path)
    assert set(saved) == set(DETACHED_SIZES)
    for direction, (width, height) in DETACHED_SIZES.items():
        assert (saved[direction]["width"], saved[direction]["height"]) == (width, height)
        if backend in ("aqua", "win32"):
            assert (saved[direction]["x"], saved[direction]["y"]) == DETACHED_POSITIONS[direction], saved[direction]
    print("Captured HTTP traffic, kept the inspector selection during live review, and showed new entries by keyboard.")


def check_live_history(desktop: Desktop, capture):
    app = desktop.app
    history, body, button = app.history, app.response_text, app._show_new_button
    (first,) = history.get_children()
    app._project.save_annotation(int(first), Annotation(bookmarked=True))
    app._bookmark_filter.invoke()
    desktop.root.update()
    body.tag_add("sel", "1.0", "1.4")
    capture(2)
    assert history.get_children() == (first,) and history.selection() == (first,)
    assert body.get("sel.first", "sel.last") == "HTTP"
    assert not button.winfo_viewable(), "An unbookmarked exchange produced a pending button"

    app._bookmark_filter.invoke()
    second, _ = history.get_children()
    history.selection_set(second)
    desktop.root.update()
    check_history_actions(desktop, first, second)
    body.tag_add("sel", "1.0", "1.4")
    body.focus_set()
    check_traffic_resize(desktop, history, body, app.request_text)
    capture(3)
    assert history.get_children() == (second, first) and history.selection() == (second,)
    assert body.get("sel.first", "sel.last") == "HTTP"
    with patch("wiresift.project.Project.history", side_effect=sqlite3.OperationalError("synthetic read error")):
        button.invoke()
    assert button.winfo_viewable() and history.selection() == (second,)
    desktop.show_new_history_with_keyboard(history)
    third, remaining = history.get_children()
    assert remaining == second and history.selection() == (second,)

    desktop.root.update()
    body.tag_add("sel", "1.0", "1.4")
    response_window, detached_response = open_detached_preview(desktop, "response", body)
    capture(4)
    assert history.get_children() == (third, second) and history.selection() == (second,)
    assert detached_response.get("sel.first", "sel.last") == "HTTP"
    assert RESPONSE_PRETTY in detached_response.get("1.0", "end-1c")
    detached_response.event_generate("<Escape>")
    check_preview_redocked(desktop, response_window, body)
    assert body.get("sel.first", "sel.last") == "HTTP"
    assert app._next_page == int(second), "Incoming entries changed the displayed page's cursor"
    desktop.show_new_history_with_keyboard(history)
    fourth, remaining = history.get_children()
    assert int(fourth) > int(third) and remaining == third
    assert history.focus() == fourth and history.selection() == (fourth,)
    desktop.until(lambda: "history-entry-4" in app.request_text.get("1.0", "end"), "newest HTTP request in inspector")
    history.event_generate("<Down>")
    assert history.focus() == third and history.selection() == (third,)
    desktop.until(lambda: "history-entry-3" in app.request_text.get("1.0", "end"), "next HTTP request in inspector")
    app._older_button.invoke()
    assert history.get_children() == (second, first)


def check_history_actions(desktop: Desktop, first: str, second: str) -> None:
    root, app = desktop.root, desktop.app
    history, menu = app.history, app._http_history_menu
    windowing_system = root.tk.call("tk", "windowingsystem")
    aqua = windowing_system == "aqua"
    pointer = "<Button-2>" if aqua else "<Button-3>"
    root.focus_force()
    history.focus_set()
    desktop.until(lambda: root.focus_get() == history, "history keyboard focus for row actions")
    x, y, _, height = history.bbox(first)
    with patch.object(menu, "tk_popup") as popup:
        history.event_generate(pointer, x=x + 5, y=2)
        history.event_generate(pointer, x=x + 5, y=y + height + 5)
        popup.assert_not_called()
        assert history.selection() == (second,)
        history.event_generate(pointer, x=x + 5, y=y + height // 2, rootx=100, rooty=120)
        popup.assert_called_once_with(100, 120)
        assert history.selection() == (first,) and history.focus() == first
        assert menu.entrycget(4, "state") == "disabled"
        menu.invoke(3)
        assert app._comparison_base == int(first)

        if aqua:
            popup.reset_mock()
            second_x, second_y, _, second_height = history.bbox(second)
            history.event_generate("<Control-Button-1>", x=second_x + 5, y=second_y + second_height // 2)
            popup.assert_called_once()
            assert history.selection() == (second,) and history.focus() == second

        history.selection_set(second)
        history.focus(second)
        popup.reset_mock()
        history.event_generate("<Shift-F10>")
        popup.assert_called_once()
        assert history.selection() == (second,) and history.focus() == second
        assert menu.entrycget(4, "state") == "normal"
        assert menu.entrycget(4, "label") == app.tr("compare_with_id", id=first)
        history.selection_set(first)
        menu.invoke(0)
        assert "message_inspector" not in root.children, "A posted action followed a different selection"

        history.selection_set(second)
        history.focus(second)
        if windowing_system == "x11":
            popup.reset_mock()
            history.event_generate("<Menu>")
            popup.assert_called_once()
        extra_rows = [history.insert("", "end") for _ in range(25)]
        try:
            history.yview_moveto(1)
            root.update()
            assert not history.bbox(second)
            popup.reset_mock()
            history.event_generate("<Shift-F10>")
            desktop.until(lambda: popup.call_count == 1, "keyboard row menu after scrolling selection into view")
            assert history.bbox(second) and history.selection() == (second,) and history.focus() == second
        finally:
            history.delete(*extra_rows)
            history.yview_moveto(0)
            root.update()

        language = app.language
        for tag in LANGUAGES:
            app._language.set(tag)
            history.event_generate("<Shift-F10>")
            labels = {menu.entrycget(index, "label") for index in (0, 1, 3, 5, 6)}
            assert labels == {app.tr(key) for key in (
                "inspect_exchange", "annotation", "compare_set_baseline", "evidence_preview", "http_tcp_open",
            )}
        app._language.set(language)

        window, tabs, _, _ = open_inspector(desktop, lambda: menu.invoke(0))
        tabs.event_generate("<Escape>")
        check_inspector_close(desktop, window, second)


def open_detached_preview(desktop: Desktop, key: str, inline: tk.Text) -> tuple[tk.Toplevel, tk.Text]:
    app = desktop.app
    action = inline.master.nametowidget("action")
    assert action.winfo_viewable() and action.cget("text") == app.tr("preview_detach")
    action.invoke()
    window = app.root.nametowidget(f"detached_{key}")
    desktop.until(window.winfo_viewable, f"visible detached {key} preview")
    text = window.nametowidget("content.text")
    desktop.until(lambda: desktop.root.focus_get() == text, f"detached {key} preview focused")
    assert window.title() == app.tr("preview_window", name=app.tr(key))
    dock_button = window.nametowidget("content.action")
    assert dock_button.cget("text") == app.tr("preview_dock")
    text.event_generate("<Tab>")
    desktop.until(lambda: desktop.root.focus_get() == dock_button, "Tab from the detached preview to Dock")
    dock_button.event_generate("<Shift-Tab>")
    desktop.until(lambda: desktop.root.focus_get() == text, "Shift+Tab returns to the detached preview text")
    assert action.cget("text") == app.tr("preview_show") and not inline.winfo_viewable()
    assert text.cget("state") == "disabled" and text.get("1.0", "end-1c") == inline.get("1.0", "end-1c")
    return window, text


def check_preview_redocked(desktop: Desktop, window: tk.Toplevel, inline: tk.Text) -> None:
    desktop.until(lambda: not window.winfo_exists() and inline.winfo_viewable(), "preview redocked")
    desktop.until(lambda: desktop.root.focus_get() == inline, "inline preview focus restored")
    assert inline.master.nametowidget("action").cget("text") == desktop.app.tr("preview_detach")


def check_detached_http_preview(desktop: Desktop, path: Path) -> None:
    app = desktop.app
    history, inline = app.history, app.request_text
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        app._open_button.invoke()
    desktop.search_with_keyboard("inventory-check", history, matches=True)
    second = history.get_children()[1]
    window, text = open_detached_preview(desktop, "request", inline)
    assert "history-entry-4" in text.get("1.0", "end-1c")

    history.focus_force()
    history.event_generate("<Down>")
    desktop.until(lambda: "history-entry-3" in text.get("1.0", "end-1c"), "detached request follows current row")
    assert history.selection() == (second,)
    inline.master.nametowidget("action").invoke()
    desktop.until(lambda: desktop.root.focus_get() == text, "existing detached request brought to focus")
    assert app.root.nametowidget("detached_request") is window
    window.withdraw()
    desktop.until(lambda: not window.winfo_viewable(), "separate window hidden by the window manager")
    app.root.focus_force()
    preview_menu = app._preview_menu
    preview_menu.invoke(preview_menu.index(app.tr("request")))
    desktop.until(lambda: window.winfo_viewable() and app.root.focus_get() == text,
                  "hidden preview recovered through the View menu")
    assert app.root.nametowidget("detached_request") is window

    desktop.search_with_keyboard("no-such-detached-preview-fixture", history, matches=False)
    assert text.get("1.0", "end-1c") == app.tr("inspector_empty")
    desktop.search_with_keyboard("inventory-check", history, matches=True)
    desktop.until(lambda: "history-entry-4" in text.get("1.0", "end-1c"), "detached request restored after search")

    sample = app._project.get(int(second))
    payload = b"".join(f"Synthetic line {index}\n".encode() for index in range(80))
    app._project.append(replace(sample, url="http://127.0.0.1/synthetic/dock-scroll",
                                request_preview=payload, request_bytes=len(payload)))
    desktop.search_with_keyboard("dock-scroll", history, matches=True)
    desktop.until(lambda: "Synthetic line 79" in text.get("1.0", "end-1c"), "long detached request")
    text.yview("24.0")
    text.mark_set("insert", "25.3")
    text.tag_add("sel", "25.0", "25.4")

    def view_state(preview: tk.Text) -> tuple[str, str, tuple[str, ...]]:
        return preview.index("@0,0"), preview.index("insert"), tuple(map(str, preview.tag_ranges("sel")))

    expected = view_state(text)
    assert expected == ("24.0", "25.3", ("25.0", "25.4"))
    window.nametowidget("content.action").invoke()
    check_preview_redocked(desktop, window, inline)
    assert view_state(inline) == expected
    window, text = open_detached_preview(desktop, "request", inline)
    assert view_state(text) == expected

    empty_project = path.with_name("empty-detached-preview.wiresift")
    with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(empty_project)):
        app._new_button.invoke()
    desktop.until(lambda: text.get("1.0", "end-1c") == app.tr("inspector_empty"), "detached preview cleared on project change")
    assert app.root.nametowidget("detached_request") is window
    assert window.winfo_viewable() and not inline.winfo_viewable()
    assert inline.get("1.0", "end-1c") == text.get("1.0", "end-1c")
    window.nametowidget("content.action").invoke()
    check_preview_redocked(desktop, window, inline)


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
        app._appearance_menu.invoke(1)
        assert desktop.root.tk.call(choices, "cget", "-background") == PALETTES["dark"].surface
        app._appearance_menu.invoke(0)
        assert desktop.root.tk.call(choices, "cget", "-background") == PALETTES["light"].surface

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


def open_inspector(desktop: Desktop, activate):
    activate()
    desktop.until(
        lambda: (window := desktop.root.children.get("message_inspector")) and window.winfo_viewable(),
        "visible HTTP message inspector",
    )
    window = desktop.root.nametowidget("message_inspector")
    messages = window.nametowidget("content.messages")
    request = messages.nametowidget("request")
    response = messages.nametowidget("response")
    assert window.title() == desktop.app.tr("inspect_exchange")
    assert messages.select() == str(request)
    desktop.until(lambda: desktop.root.focus_get() == messages, "message notebook keyboard focus")
    return window, messages, request, response


def check_inspector_close(desktop: Desktop, window, row: str):
    history = desktop.app.history
    desktop.until(lambda: not window.winfo_exists(), "HTTP message inspector closed")
    desktop.until(lambda: desktop.root.focus_get() == history, "HTTP history focus restored")
    assert history.focus() == row and history.selection() == (row,)


def drag_sash(panes, distance, *, check_bounds=False):
    horizontal = str(panes.cget("orient")) == "horizontal"
    x = panes.sashpos(0) + 2 if horizontal else panes.winfo_width() // 2
    y = panes.winfo_height() // 2 if horizontal else panes.sashpos(0) + 2
    end_x, end_y = (x + distance, y) if horizontal else (x, y + distance)
    assert str(panes.identify(x, y)) == "0"
    panes.event_generate("<Motion>", x=x, y=y)
    assert panes.cget("cursor"), "The splitter did not show a resize cursor"
    panes.event_generate("<ButtonPress-1>", x=x, y=y)
    panes.event_generate("<B1-Motion>", x=end_x, y=end_y)
    if check_bounds:
        panes.update_idletasks()
        for path in ("headers.content", "body.content"):
            preview = panes.nametowidget(path)
            assert preview.winfo_viewable() and preview.winfo_height() >= preview.winfo_reqheight() // 2, path
    panes.event_generate("<ButtonRelease-1>", x=end_x, y=end_y)


def check_traffic_resize(desktop: Desktop, history: ttk.Treeview, preview: tk.Text, companion: tk.Text) -> None:
    selected = history.selection()
    selected_text = preview.get("sel.first", "sel.last")
    stack, directions = history.master.master, preview.master.master
    desktop.root.focus_force()

    for panes, backward, forward in ((stack, "<Up>", "<Down>"), (directions, "<Left>", "<Right>")):
        horizontal = str(panes.cget("orient")) == "horizontal"
        first, second = map(panes.nametowidget, panes.panes())
        before = panes.tk_focusPrev()
        before.focus_set()
        desktop.until(lambda: desktop.root.focus_get() == before, "focus before the traffic divider")
        before.event_generate("<Tab>")
        desktop.until(lambda: desktop.root.focus_get() == panes and panes.instate(("focus",)),
                      "traffic divider keyboard focus")

        position = panes.sashpos(0)
        edge = second.winfo_x if horizontal else second.winfo_y
        assert edge() - position == SASH_THICKNESS
        panes.event_generate(backward)
        desktop.until(lambda: panes.sashpos(0) < position, "traffic divider resized with an arrow key")
        panes.event_generate(forward)
        desktop.until(lambda: panes.sashpos(0) == position, "traffic divider restored with an arrow key")
        drag_sash(panes, -16)
        desktop.until(lambda: panes.sashpos(0) < position, "traffic divider resized by dragging")
        assert desktop.root.focus_get() == panes

        for distance in (-10_000, 10_000):
            drag_sash(panes, distance)
            desktop.root.update_idletasks()
            assert first.winfo_viewable() and second.winfo_viewable()
            if horizontal:
                for body in (preview, companion):
                    assert body.master.winfo_width() >= body.winfo_reqwidth()
            else:
                assert history.winfo_height() >= int(ttk.Style(history).lookup("Treeview", "rowheight")) * 2
                assert preview.winfo_height() >= preview.winfo_reqheight() // 2
        drag_sash(panes, position - panes.sashpos(0))
        desktop.until(lambda: panes.sashpos(0) == position, "traffic divider restored by dragging")

        after = panes.tk_focusNext()
        panes.event_generate("<Tab>")
        desktop.until(lambda: desktop.root.focus_get() == after, "Tab leaves the traffic divider")

    companion.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == companion, "traffic preview keyboard focus")
    positions = stack.sashpos(0), directions.sashpos(0)
    companion.event_generate("<Down>")
    companion.event_generate("<Left>")
    assert (stack.sashpos(0), directions.sashpos(0)) == positions
    assert history.selection() == selected and preview.get("sel.first", "sel.last") == selected_text
    preview.focus_set()


def check_narrow_traffic_labels(desktop: Desktop) -> None:
    app = desktop.app
    history = app.history
    small = Exchange(0, 0, "POST", "http://127.0.0.1/synthetic/traffic-layout", 201, (), (), b"x", b"y", 1, 1)
    total = 123_456_789_000
    small_id = str(app._project.append(small))
    large_id = str(app._project.append(replace(small, request_bytes=total, response_bytes=total)))
    desktop.search_with_keyboard("traffic-layout", history, matches=True)
    width, height = desktop.root.minsize()
    original_geometry, original_language = desktop.root.geometry(), app.language
    desktop.root.geometry(f"{width}x{height}")
    desktop.until(lambda: (desktop.root.winfo_width(), desktop.root.winfo_height()) == (width, height),
                  "minimum traffic workspace geometry")
    directions = app.request_text.master.master
    try:
        for language in LANGUAGES:
            app._language.set(language)
            app._translate()
            for distance in (-width, width):
                history.selection_set(small_id)
                desktop.root.update()
                drag_sash(directions, distance)
                desktop.root.update_idletasks()
                history.selection_set(large_id)
                expected = app.tr("inspect_size", shown="1", total=number(language, total))
                desktop.until(lambda: app._response_size.cget("text") == expected,
                              f"large selected response caption in {language}")
                desktop.root.update_idletasks()
                for label in (app._request_label, app._request_size, app._response_label, app._response_size):
                    panel = label.master
                    assert label.winfo_width() >= label.winfo_reqwidth(), (language, label.cget("text"))
                    assert label.winfo_rootx() >= panel.winfo_rootx(), (language, label.cget("text"))
                    assert label.winfo_rootx() + label.winfo_width() <= panel.winfo_rootx() + panel.winfo_width(), (
                        language, label.cget("text"),
                    )
    finally:
        app._language.set(original_language)
        app._translate()
        desktop.root.geometry(original_geometry)


def traffic_layout_panes(desktop: Desktop, tab: int) -> tuple[ttk.Panedwindow, ttk.Panedwindow]:
    app = desktop.app
    history, preview = (app.relay_history, app.relay_client_text) if tab else (app.history, app.request_text)
    stack, directions = history.master.master, preview.master.master
    app._capture_tabs.select(tab)
    desktop.until(
        lambda: app._relay_active == bool(tab) and stack.winfo_viewable() and directions.winfo_viewable(),
        f"visible {'TCP' if tab else 'HTTP'} layout",
    )
    desktop.root.update_idletasks()
    return stack, directions


def traffic_sash_extent(pane: ttk.Panedwindow) -> int:
    horizontal = str(pane.cget("orient")) == "horizontal"
    return (pane.winfo_width() if horizontal else pane.winfo_height()) - SASH_THICKNESS


def reset_traffic_layout(desktop: Desktop) -> None:
    menu = desktop.app._view_menu
    command = menu.index("end")
    assert menu.entrycget(command, "label") == desktop.app.tr("reset_traffic_layout")
    assert menu.entrycget(command, "state") == "normal"
    menu.invoke(command)


@contextmanager
def movable_traffic_layout(desktop: Desktop):
    # The Details pane can consume all the available vertical slack on small desktops.
    # Use the normal toggle for the persistence exercise and test compact layout separately.
    app = desktop.app
    traffic_layout_panes(desktop, 0)
    restore_details = app._show_http_details.get()
    if restore_details:
        app._details_toggle.invoke()
    try:
        yield
    finally:
        if restore_details:
            traffic_layout_panes(desktop, 0)
            app._details_toggle.invoke()
            desktop.root.update_idletasks()


def record_traffic_layout(desktop: Desktop, path: Path) -> None:
    root, app = desktop.root, desktop.app
    desktop.inspect_exchange()
    response = app.response_text
    response.focus_set()
    desktop.until(lambda: root.focus_get() == response, "traffic preview focus before layout reset")
    response.tag_add("sel", "1.0", "1.4")
    selection, session = app.history.selection(), app._session
    assert session is not None and selection
    reset_traffic_layout(desktop)
    root.update_idletasks()
    assert app._session is session and app.history.selection() == selection
    assert root.focus_get() == response and response.get("sel.first", "sel.last") == "HTTP"

    observed = []
    with movable_traffic_layout(desktop):
        for tab, horizontal_target, presses in ((0, 670, 2), (1, 330, 1)):
            stack, directions = traffic_layout_panes(desktop, tab)
            root.focus_force()
            root.update()
            stack.focus_set()
            desktop.until(lambda: root.focus_get() == stack and stack.instate(("focus",)), "traffic history divider focus")
            vertical_before = stack.sashpos(0)
            for direction in ("<Up>", "<Down>"):
                for _ in range(presses):
                    stack.event_generate(direction)
                root.update()
                if stack.sashpos(0) != vertical_before:
                    break
            assert stack.sashpos(0) != vertical_before, (
                f"{'TCP' if tab else 'HTTP'} history divider did not move in either direction. "
                f"Window {root.geometry()}, screen {root.winfo_screenwidth()}x{root.winfo_screenheight()}, "
                f"sash {vertical_before} of {traffic_sash_extent(stack)}, focus {root.focus_get()}."
            )
            target = round(traffic_sash_extent(directions) * horizontal_target / 1000)
            drag_sash(directions, target - directions.sashpos(0))
            desktop.until(lambda: abs(directions.sashpos(0) - target) <= 2, "user moved the preview divider")
            observed.append([round(pane.sashpos(0) * 1000 / traffic_sash_extent(pane)) for pane in (stack, directions)])
    path.with_name("observed-layout.json").write_text(json.dumps(observed), encoding="utf-8")


def check_traffic_layout(desktop: Desktop, expected) -> None:
    with movable_traffic_layout(desktop):
        for tab, ratios in enumerate(expected):
            for pane, ratio in zip(traffic_layout_panes(desktop, tab), ratios, strict=True):
                desktop.until(
                    lambda: abs(pane.sashpos(0) - round(traffic_sash_extent(pane) * ratio / 1000)) <= 2,
                    f"{'TCP' if tab else 'HTTP'} {pane.cget('orient')} divider at the saved proportion",
                )
        traffic_layout_panes(desktop, 0)


def check_reopened_traffic_layout(desktop: Desktop, path: Path) -> None:
    expected = json.loads(path.with_name("observed-layout.json").read_text(encoding="utf-8"))
    settings = path.with_name("traffic-layout.json")
    saved = settings.read_bytes()
    check_traffic_layout(desktop, expected)
    root = desktop.root
    original = root.geometry()
    normal_width, normal_height = root.winfo_width(), root.winfo_height()
    min_width, min_height = root.minsize()
    root.geometry(f"{min_width}x{min_height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (min_width, min_height),
                  "minimum traffic workspace after restart")
    for tab in (1, 0):
        stack, _ = traffic_layout_panes(desktop, tab)
        first, second = map(stack.nametowidget, stack.panes())
        assert 0 < stack.sashpos(0) < traffic_sash_extent(stack)
        assert first.winfo_viewable() and second.winfo_viewable()
        used = first.winfo_height() + second.winfo_height()
        assert abs(used - traffic_sash_extent(stack)) <= 2
    assert desktop.app._http_details.winfo_viewable()
    assert settings.read_bytes() == saved, "A small window modified the preferred panel sizes"

    # Use the height already allowed by this desktop to avoid exceeding a runner's work area.
    middle_width = max(min_width + 1, normal_width - 40)
    root.geometry(f"{middle_width}x{normal_height}")
    desktop.until(lambda: root.winfo_width() == middle_width and root.winfo_height() > min_height,
                  "traffic workspace expanded after its minimum size")
    check_traffic_layout(desktop, expected)
    assert settings.read_bytes() == saved, "Expanding the window modified the preferred panel sizes"
    root.geometry(original)
    desktop.root.update()
    check_traffic_layout(desktop, expected)


def saved_detached_layout(path: Path) -> dict:
    settings = json.loads(path.with_name("traffic-layout.json").read_text(encoding="utf-8"))
    return settings.get("detached_v1", {})


def detached_windows(desktop: Desktop) -> dict[str, tk.Toplevel]:
    return {name.removeprefix("detached_"): window for name, window in desktop.root.children.items()
            if name.startswith("detached_")}


def record_detached_layout(desktop: Desktop) -> None:
    app = desktop.app
    for tab, (direction, inline) in enumerate((("request", app.request_text), ("relay_upstream", app.relay_upstream_text))):
        traffic_layout_panes(desktop, tab)
        action = inline.master.nametowidget("action")
        assert action.winfo_viewable() and action.cget("text") == app.tr("preview_detach")
        action.invoke()
        window = detached_windows(desktop)[direction]
        desktop.until(window.winfo_viewable, f"visible detached {direction} before changing its size")
        width, height = DETACHED_SIZES[direction]
        geometry = f"{width}x{height}"
        native_position = desktop.root.tk.call("tk", "windowingsystem") in ("aqua", "win32")
        if native_position:
            x, y = DETACHED_POSITIONS[direction]
            geometry += f"+{x}+{y}"
        window.geometry(geometry)
        desktop.until(lambda: (window.winfo_width(), window.winfo_height()) == (width, height),
                      f"detached {direction} at its new size")
        if native_position:
            desktop.until(lambda: window.wm_geometry() == geometry, f"detached {direction} moved to a verified screen point")
    window.withdraw()
    desktop.until(lambda: not window.winfo_viewable(), "one detached preview hidden before app close")
    assert set(detached_windows(desktop)) == set(DETACHED_SIZES)


def check_restored_previews(desktop: Desktop) -> dict[str, tk.Toplevel]:
    desktop.until(lambda: set(detached_windows(desktop)) == set(DETACHED_SIZES), "automatic restoration of detached previews")
    windows = detached_windows(desktop)
    backend = desktop.root.tk.call("tk", "windowingsystem")
    for direction, size in DETACHED_SIZES.items():
        window = windows[direction]
        desktop.until(lambda: window.winfo_viewable() and (window.winfo_width(), window.winfo_height()) == size,
                      f"restored {direction} at its saved size")
        if backend in ("aqua", "win32"):
            width, height = size
            x, y = DETACHED_POSITIONS[direction]
            desktop.until(lambda: window.wm_geometry() == f"{width}x{height}+{x}+{y}",
                          f"restored {direction} to its saved screen position")
        empty_key = "inspector_empty" if direction == "request" else "relay_inspector_empty"
        assert window.nametowidget("content.text").get("1.0", "end-1c") == desktop.app.tr(empty_key)
    assert not desktop.app.request_text.winfo_viewable()
    if backend == "aqua":
        desktop.until(lambda: (focused := desktop.root.focus_get()) is None or focused.winfo_toplevel() is desktop.root,
                      "restored previews leave startup keyboard focus in the workspace")
    return windows


def check_startup_preview_focus(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    if root.tk.call("tk", "windowingsystem") != "aqua":
        return
    workspace = app._search_entry
    workspace.focus_force()
    request, request_text = open_detached_preview(desktop, "request", app.request_text)
    response, response_text = open_detached_preview(desktop, "response", app.response_text)
    windows = (request, response)
    seen = []

    def observe(event: tk.Event) -> None:
        if event.widget in windows:
            seen.append(event.widget)

    for window in windows:
        window.bind("<FocusIn>", observe, add="+")

    def arm_after_mapping() -> None:
        workspace.focus_force()
        desktop.until(lambda: root.focus_get() == workspace, "workspace focus before startup activation")
        guard = app._startup_preview_focus = RestoredPreviewFocus(root)
        for window in windows:
            guard.watch(window)
        for window in windows:
            guard.mapped(window)
        root.update_idletasks()
        seen.clear()

    def observation_ended() -> bool:
        return RestoredPreviewFocus._tag not in root.bindtags()

    # Drive real native FocusIn after both windows have mapped and the initial idle check has run.
    arm_after_mapping()
    for window, text in ((request, request_text), (response, response_text)):
        text.focus_set()
        desktop.until(lambda: window in seen and root.focus_get() == workspace,
                      f"workspace regained focus after {window.winfo_name()} activated late")
    desktop.until(observation_ended, "startup focus observation expires")
    request_text.focus_set()
    desktop.until(lambda: root.focus_get() == request_text, "native focus after startup is left in the preview")

    # Input arrives after the native FocusIn handler has queued a correction and before its idle callback runs.
    arm_after_mapping()

    def click_preview(event: tk.Event) -> None:
        if event.widget is response:
            response_text.event_generate("<ButtonPress-1>", x=8, y=8)
            response_text.event_generate("<ButtonRelease-1>", x=8, y=8)

    click = response.bind("<FocusIn>", click_preview, add="+")
    response_text.focus_set()
    desktop.until(lambda: response in seen and observation_ended() and root.focus_get() == response_text,
                  "explicit preview interaction cancels the queued focus return")
    response.unbind("<FocusIn>", click)

    arm_after_mapping()
    app.request_text.master.nametowidget("action").invoke()
    desktop.until(lambda: observation_ended() and root.focus_get() == request_text,
                  "Show cancels startup focus observation")

    arm_after_mapping()
    for window, inline in ((request, app.request_text), (response, app.response_text)):
        window.nametowidget("content.action").invoke()
        check_preview_redocked(desktop, window, inline)
    assert observation_ended()


def dock_restored_previews(desktop: Desktop, path: Path, windows: dict[str, tk.Toplevel]) -> None:
    app = desktop.app
    assert detached_windows(desktop) == windows
    request = windows["request"].nametowidget("content.text")
    assert request.get("1.0", "end-1c") == app.request_text.get("1.0", "end-1c")
    assert REQUEST_PRETTY in request.get("1.0", "end-1c")
    for direction, inline in (("request", app.request_text), ("relay_upstream", app.relay_upstream_text)):
        window = windows[direction]
        window.nametowidget("content.action").invoke()
        check_preview_redocked(desktop, window, inline)
        expected = set(detached_windows(desktop))
        desktop.until(lambda: set(saved_detached_layout(path)) == expected, f"docking {direction} saved")
    traffic_layout_panes(desktop, 0)


def check_inspector_resize(desktop: Desktop, page):
    summary = page.nametowidget("summary")
    panes = page.nametowidget("panes")
    headers = panes.nametowidget("headers.content")
    body = panes.nametowidget("body.content")
    original_headers = headers.get("1.0", "end-1c")
    original_body = body.get("1.0", "end-1c")
    summary.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == summary, "message summary keyboard focus")
    summary.event_generate("<Tab>")
    desktop.until(
        lambda: desktop.root.focus_get() == panes and panes.instate(("focus",)),
        "message splitter keyboard focus",
    )
    assert panes.nametowidget("body").winfo_y() - panes.sashpos(0) == SASH_THICKNESS
    header_height, body_height = headers.winfo_height(), body.winfo_height()
    panes.event_generate("<Down>")
    desktop.until(
        lambda: headers.winfo_height() > header_height and body.winfo_height() < body_height,
        "message splitter moved down with the keyboard",
    )
    panes.event_generate("<Up>")
    desktop.until(
        lambda: headers.winfo_height() == header_height and body.winfo_height() == body_height,
        "message splitter moved back up with the keyboard",
    )
    drag_sash(panes, 16)
    desktop.until(
        lambda: headers.winfo_height() > header_height and body.winfo_height() < body_height,
        "message splitter changed pane sizes by dragging",
    )
    assert desktop.root.focus_get() == panes

    position = panes.sashpos(0)
    for panel in (headers, body):
        panel.focus_set()
        desktop.until(lambda: desktop.root.focus_get() == panel, "message text keyboard focus")
        panel.event_generate("<Down>")
        assert panes.sashpos(0) == position, "A text navigation key resized the panes"
    assert headers.get("1.0", "end-1c") == original_headers
    assert body.get("1.0", "end-1c") == original_body


def check_captured_inspector(desktop: Desktop, row: str):
    app = desktop.app
    window, messages, request, response = open_inspector(desktop, lambda: app._view_menu.invoke(1))
    style = ttk.Style(desktop.root)
    assert set(THEMES) == set(PALETTES)
    for name in (*THEMES, "light"):
        app._appearance_menu.invoke(THEMES.index(name))
        palette = PALETTES[name]
        assert desktop.root.cget("background") == window.cget("background") == palette.canvas
        assert app.response_text.cget("background") == request.nametowidget("panes.body.content").cget("background") == palette.surface
        assert style.lookup("Accent.TButton", "focuscolor", ("focus",)) == palette.accent_ink
        assert style.lookup("TCheckbutton", "indicatorforeground", ("selected",)) == palette.accent_ink
        assert style.lookup("TCombobox", "background", ("active",)) == palette.hover
        assert style.lookup("Treeview", "background", ("selected",)) == palette.selection
        assert style.lookup("Treeview", "foreground", ("selected",)) == palette.selection_ink
        assert style.lookup("Workspace.Toolbutton", "foreground", ("active",)) == palette.ink
        assert style.lookup("Treeview.Heading", "foreground", ("active",)) == palette.ink
        assert style.lookup("Workspace.Toolbutton", "bordercolor", ("selected",)) == palette.accent
        assert style.lookup("PreviewMode.Workspace.Toolbutton", "background", ("disabled", "selected")) == palette.canvas
        assert style.lookup("Workspace.Toolbutton", "bordercolor", ("focus", "selected")) == palette.accent
        assert style.lookup("TNotebook.Tab", "foreground", ("selected",)) == palette.accent
        if desktop.root.tk.call("tk", "windowingsystem") == "x11":
            assert str(app._view_menu.cget("background")) == palette.surface
            assert str(app._http_history_menu.cget("activebackground")) == palette.menu_active
            assert str(app._appearance_menu.cget("selectcolor")) == palette.ink
        sash_style = f"{request.nametowidget('panes').cget('style')}.Horizontal.Sash"
        grip_options = style.element_options("Sash.hgrip")
        if "gripcount" in grip_options:
            assert int(style.lookup(sash_style, "gripcount")) == 16
            colors = (("bordercolor", palette.muted, palette.accent),
                      ("lightcolor", palette.border, palette.accent_hover))
        else:
            assert "gripsize" in grip_options
            assert int(style.lookup(sash_style, "gripsize")) == 32
            colors = (("background", palette.muted, palette.accent),)
        for option, normal, focused in colors:
            assert option in grip_options
            assert style.lookup(sash_style, option) == normal
            assert style.lookup(sash_style, option, ("focus",)) == focused
        assert app.history.selection() == (row,)
    for page, direction, payload in ((request, "request", REQUEST_BODY), (response, "response", RESPONSE_BODY)):
        assert messages.tab(page, "text") == app.tr(direction)
        assert page.nametowidget("summary").instate(("readonly",))
        assert page.nametowidget("panes.headers.content").cget("state") == "disabled"
        mode = page.nametowidget("panes.body.mode")
        assert mode.instate(("readonly",)) and mode.current() == 0
        assert mode.cget("values") == (app.tr("message_text"), app.tr("message_hex"))
        body = page.nametowidget("panes.body.content")
        assert body.cget("state") == "disabled"
        assert body.get("1.0", "end-1c") == payload.decode()
        size = number(app.language, len(payload))
        assert page.nametowidget("panes.body.size").cget("text") == app.tr("inspect_size", shown=size, total=size)
    assert request.nametowidget("summary").get().startswith("POST ")
    assert request.nametowidget("summary").get().endswith(REQUEST_PATH)
    assert "history-entry-4" in request.nametowidget("panes.headers.content").get("1.0", "end")

    check_inspector_resize(desktop, request)
    headers = request.nametowidget("panes.headers.content")
    headers.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == headers, "request headers have focus")
    headers.event_generate("<Control-Tab>")
    desktop.until(lambda: messages.select() == str(response), "response tab selected from headers by Ctrl+Tab")
    assert response.nametowidget("summary").get() == f"{app.tr('status')} 201"
    check_inspector_resize(desktop, response)
    body = response.nametowidget("panes.body.content")
    body.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == body, "response body has focus")
    body.event_generate("<Control-Shift-Tab>")
    desktop.until(lambda: messages.select() == str(request), "request tab selected from body by Ctrl+Shift+Tab")
    desktop.root.update()
    messages.event_generate("<Escape>")
    check_inspector_close(desktop, window, row)
    desktop.inspect_exchange(select=False)


def check_binary_inspector(desktop: Desktop, source: str, path: Path):
    app = desktop.app
    original = app._project.get(int(source))
    prefix = b"A\xff\x00\x80"
    preview = prefix + b"z" * (PREVIEW_LIMIT - len(prefix))
    sample = replace(
        original, url="http://127.0.0.1:8000/synthetic/inspector-binary",
        request_headers=(("X-Repeat", "first"), ("X-Repeat", "second"), ("X-Empty", "")),
        request_preview=preview, request_bytes=PREVIEW_LIMIT + 17,
        response_headers=(), response_preview=b"", response_bytes=0,
    )
    oversized = replace(
        sample, url=sample.url + "/" + "x" * 8192,
        request_headers=(("X-Large", "x" * (512 * 1024)),), request_preview=b"", request_bytes=4,
    )
    other = str(app._project.append(oversized))
    row = str(app._project.append(sample))
    desktop.search_with_keyboard("inspector-binary", app.history, matches=True)
    window, messages, request, response = open_inspector(desktop, lambda: app.history.event_generate("<Return>"))
    headers = request.nametowidget("panes.headers.content").get("1.0", "end-1c")
    assert [line.rstrip() for line in headers.splitlines()] == ["X-Repeat: first", "X-Repeat: second", "X-Empty:"]
    assert request.nametowidget("panes.body.size").cget("text") == app.tr(
        "message_preview_truncated", shown=number(app.language, len(preview)),
        total=number(app.language, sample.request_bytes),
    )
    body = request.nametowidget("panes.body.content")
    escaped_prefix = r"A\xff\u0000\x80"
    assert body.get("1.0", f"1.{len(escaped_prefix)}") == escaped_prefix
    mode = request.nametowidget("panes.body.mode")
    mode.current(1)
    mode.event_generate("<<ComboboxSelected>>")
    hex_preview = body.get("1.0", "end-1c")
    assert hex_preview.startswith("41 ff 00 80 ") and bytes.fromhex(hex_preview) == preview
    assert all(len(line.split(" ")) == 16 for line in hex_preview.splitlines())
    assert body.cget("state") == "disabled"

    messages.event_generate("<Control-Tab>")
    desktop.until(lambda: messages.select() == str(response), "empty response tab selected by Ctrl+Tab")
    assert response.nametowidget("panes.headers.content").get("1.0", "end-1c") == app.tr("message_no_headers")
    assert response.nametowidget("panes.body.content").get("1.0", "end-1c") == app.tr("inspect_empty")
    assert response.nametowidget("panes.body.mode").instate(("disabled",))
    zero = number(app.language, 0)
    assert response.nametowidget("panes.body.size").cget("text") == app.tr("inspect_size", shown=zero, total=zero)
    app.history.selection_set(other)
    assert request.nametowidget("summary").get().endswith("inspector-binary")
    window.nametowidget("content.close").invoke()
    check_inspector_close(desktop, window, row)
    assert app._project.get(int(row)) == sample

    app.history.selection_set(other)
    window, _, request, _ = open_inspector(desktop, lambda: app._view_menu.invoke(1))
    width, height = window.minsize()
    window.geometry(f"{width}x{height}")
    desktop.until(
        lambda: (window.winfo_width(), window.winfo_height()) == (width, height), "minimum inspector geometry",
    )
    mode = request.nametowidget("panes.body.mode")
    size = request.nametowidget("panes.body.size")
    assert mode.winfo_rootx() + mode.winfo_width() <= size.winfo_rootx(), "Body toolbar controls overlap"
    assert request.nametowidget("summary_notice").cget("text") == app.tr("message_summary_truncated")
    assert request.nametowidget("panes.headers.content").get("1.0", "end-1c") == app.tr("message_headers_omitted")
    missing = app.tr("message_preview_missing", total=number(app.language, oversized.request_bytes))
    body = request.nametowidget("panes.body.content")
    assert body.get("1.0", "end-1c") == missing
    assert body.winfo_viewable() and body.winfo_height() >= 45, "Body preview clipped at minimum window size"
    assert request.nametowidget("panes.body.mode").instate(("disabled",))
    panes = request.nametowidget("panes")
    drag_sash(panes, panes.winfo_height(), check_bounds=True)
    drag_sash(panes, -panes.winfo_height(), check_bounds=True)
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        app._open_button.invoke()
    desktop.until(lambda: not window.winfo_exists(), "old inspector closed on project reopen")
    assert app._project.get(int(other)) == oversized


def check_saved_comparison(desktop: Desktop, path: Path):
    app = desktop.app
    history, menu = app.history, app._view_menu
    modifier = "Command" if sys.platform == "darwin" else "Control"
    desktop.search_with_keyboard("inspector-binary", history, matches=True)
    selected, baseline = history.get_children()
    assert menu.entrycget(5, "state") == "disabled"
    history.event_generate(f"<{modifier}-Shift-D>")
    assert "exchange_comparison" not in desktop.root.children
    history.selection_set(baseline)
    desktop.root.update()
    history.event_generate(f"<{modifier}-Shift-B>")
    assert menu.entrycget(5, "label") == app.tr("compare_with_id", id=baseline)
    assert menu.entrycget(5, "state") == "disabled"
    history.event_generate(f"<{modifier}-Shift-D>")
    assert "exchange_comparison" not in desktop.root.children
    history.selection_set(selected)
    desktop.root.update()
    assert menu.entrycget(5, "state") == "normal"
    app._capture_tabs.select(1)
    desktop.until(lambda: app._relay_active, "relay tab active")
    assert menu.entrycget(4, "state") == menu.entrycget(5, "state") == "disabled"
    app.relay_history.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == app.relay_history, "relay history focus")
    app.relay_history.event_generate(f"<{modifier}-Shift-B>")
    app.relay_history.event_generate(f"<{modifier}-Shift-D>")
    assert app._comparison_base == int(baseline) and "exchange_comparison" not in desktop.root.children
    app._capture_tabs.select(0)
    desktop.until(lambda: not app._relay_active, "HTTP tab active")
    desktop.search_with_keyboard("inspector-binary", history, matches=True)
    original = app._project.get(int(selected))
    history.event_generate(f"<{modifier}-Shift-D>")
    window = desktop.root.nametowidget("exchange_comparison")
    desktop.until(window.winfo_viewable, "saved comparison window visible")
    assert window.nametowidget("content.project").get().endswith(path.name)
    tabs = window.nametowidget("content.messages")
    request = tabs.nametowidget("request")
    left = request.nametowidget("panes.baseline.content")
    right = request.nametowidget("panes.selected.content")
    assert left.master.cget("text") == app.tr("compare_baseline_id", id=baseline)
    assert right.master.cget("text") == app.tr("compare_selected_id", id=selected)
    assert left.cget("state") == right.cget("state") == "disabled"
    assert app.tr("message_summary_truncated") in left.get("1.0", "end")
    assert app.tr("message_headers_omitted") in left.get("1.0", "end")
    assert app.tr("message_preview_missing", total=number(app.language, 4)) in left.get("1.0", "end")
    assert app.tr(
        "message_preview_truncated", shown=number(app.language, PREVIEW_LIMIT),
        total=number(app.language, original.request_bytes),
    ) in right.get("1.0", "end")
    assert request.nametowidget("results.compare_target").cget("text") == app.tr("compare_different")
    assert request.nametowidget("results.message_headers").cget("text") == app.tr("compare_incomplete")
    assert request.nametowidget("results.message_body").cget("text") == app.tr("compare_different")
    language = app.language
    header_label = app.tr("message_headers")
    app._language.set("fr" if language != "fr" else "en")
    app._translate()
    request.nametowidget("hex").invoke()
    hex_preview = right.get("1.0", "end")
    assert "41 ff 00 80" in hex_preview
    assert header_label in hex_preview and app.tr("message_headers") not in hex_preview
    app._language.set(language)
    app._translate()
    left.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == left, "comparison panel keyboard focus")
    left.event_generate("<Control-Tab>")
    response = tabs.nametowidget("response")
    desktop.until(lambda: tabs.select() == str(response), "response comparison selected by keyboard")
    assert response.nametowidget("results.message_body").cget("text") == app.tr("compare_match")
    desktop.until(lambda: desktop.root.focus_get() == tabs, "comparison notebook keyboard focus")
    desktop.root.update()
    tabs.event_generate("<Escape>")
    desktop.until(lambda: not window.winfo_exists(), "saved comparison closed by Escape")
    desktop.until(lambda: desktop.root.focus_get() == history, "history keyboard focus after comparison")
    assert history.selection() == (selected,) and history.focus() == selected
    assert app._project.get(int(selected)) == original
    check_comparison_layouts(desktop, selected)

    menu.invoke(5)
    window = desktop.root.nametowidget("exchange_comparison")
    other_path = path.with_name("comparison-second.wiresift")
    with closing(Project(other_path)) as other:
        for exchange_id in range(1, int(selected) + 1):
            assert other.append(original) == exchange_id
    actions = app._http_history_menu
    with patch.object(actions, "tk_popup") as popup:
        app._show_history_actions(0, 0)
        popup.assert_called_once()
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(other_path)):
        app._open_button.invoke()
    desktop.until(lambda: not window.winfo_exists(), "old comparison closed on project switch")
    history.selection_set(selected)
    desktop.root.update()
    actions.invoke(3)
    assert app._comparison_base is None, "A posted action followed the same row ID into another project"
    assert menu.entrycget(5, "state") == "disabled"
    assert menu.entrycget(5, "label") == app.tr("compare_with_baseline")


def check_large_comparison_ids(desktop: Desktop, path: Path):
    app = desktop.app
    history, menu = app.history, app._view_menu
    (selected,) = history.selection()
    exchange = app._project.get(int(selected))
    prefix = exchange.url + "/" + "x" * 8192
    fixture_path = path.with_name("comparison-large-ids.wiresift")
    with closing(Project(fixture_path)) as fixture:
        first = fixture.append(replace(exchange, url=prefix + "first"))
        second = fixture.append(replace(exchange, url=prefix + "second"))
    baseline, candidate = 2 ** 53, 2 ** 53 + 1
    with closing(sqlite3.connect(fixture_path)) as db, db:
        db.executemany("UPDATE exchanges SET id = ? WHERE id = ?", ((baseline, first), (candidate, second)))
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(fixture_path)):
        app._open_button.invoke()
    history.selection_set(str(baseline))
    desktop.root.update()
    menu.invoke(4)
    assert menu.entrycget(5, "label") == app.tr("compare_with_id", id=str(baseline))
    history.selection_set(str(candidate))
    desktop.root.update()
    menu.invoke(5)
    window = desktop.root.nametowidget("exchange_comparison")
    request = window.nametowidget("content.messages.request")
    assert request.nametowidget("panes.baseline").cget("text") == app.tr("compare_baseline_id", id=str(baseline))
    assert request.nametowidget("panes.selected").cget("text") == app.tr("compare_selected_id", id=str(candidate))
    assert request.nametowidget("results.compare_target").cget("text") == app.tr("compare_incomplete")
    window.nametowidget("content.close").invoke()
    assert history.selection() == (str(candidate),)


def check_comparison_layouts(desktop: Desktop, selected: str):
    app = desktop.app
    original_language = app.language
    for language in LANGUAGES:
        app._language.set(language)
        app._translate()
        app._view_menu.invoke(5)
        window = desktop.root.nametowidget("exchange_comparison")
        assert window.title() == app.tr("compare_title")
        width, height = window.minsize()
        window.geometry(f"{width}x{height}")
        desktop.until(
            lambda: window.winfo_viewable() and (window.winfo_width(), window.winfo_height()) == (width, height),
            f"minimum comparison window geometry in {language}",
        )
        tabs = window.nametowidget("content.messages")
        for direction in ("request", "response"):
            tabs.select(tabs.nametowidget(direction))
            desktop.root.update()
            page = tabs.nametowidget(direction)
            panels = [page.nametowidget(f"panes.{side}.content") for side in ("baseline", "selected")]
            assert all(panel.winfo_viewable() and panel.winfo_width() >= 120 for panel in panels)
            assert all(panel.winfo_height() >= 100 for panel in panels)
            assert panels[0].winfo_rootx() + panels[0].winfo_width() <= panels[1].winfo_rootx()
            results = page.nametowidget("results")
            for label in results.winfo_children():
                column = int(label.grid_info()["column"])
                assert label.winfo_reqwidth() <= results.grid_bbox(column, 0)[2]
        close = window.nametowidget("content.close")
        close.focus_set()
        desktop.until(lambda: desktop.root.focus_get() == close, "comparison Close button keyboard focus")
        close.event_generate("<KeyPress-space>")
        if close.winfo_exists():
            close.event_generate("<KeyRelease-space>")
        desktop.until(lambda: not window.winfo_exists(), "comparison closed by the focused button")
        desktop.until(lambda: desktop.root.focus_get() == app.history, "history focus after layout check")
        assert app.history.selection() == (selected,)
    app._language.set(original_language)
    app._translate()


def check_base64_transform(desktop: Desktop, path: Path):
    app = desktop.app
    (selected,) = app.history.selection()
    exchange = app._project.get(int(selected))
    payload = b"\x00\xff" + b"x" * (PREVIEW_LIMIT - 2)
    sample = replace(
        exchange, url="http://127.0.0.1:8000/synthetic/base64-complete",
        request_preview=payload, request_bytes=len(payload), response_preview=b"/wAB", response_bytes=4,
    )
    incomplete = replace(
        sample, url=sample.url + "-incomplete", request_bytes=len(payload) + 1,
        response_preview=b"", response_bytes=8,
    )
    noncanonical = replace(
        sample, url=sample.url + "-noncanonical", request_preview=b"Zh==", request_bytes=4,
    )
    fixture_path = path.with_name("base64-fixture.wiresift")
    with closing(Project(fixture_path)) as fixture:
        complete_id, incomplete_id, noncanonical_id = (
            str(fixture.append(record)) for record in (sample, incomplete, noncanonical)
        )
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(fixture_path)):
        app._open_button.invoke()

    def inspect(row: str):
        app.history.selection_set(row)
        desktop.root.update()
        return open_inspector(desktop, lambda: app._view_menu.invoke(1))

    def transform_window(inspector, row: str, direction: str):
        button = inspector.nametowidget("content.base64")
        button.invoke()
        window = inspector.nametowidget("base64_transform")
        desktop.until(window.winfo_viewable, "visible Base64 transform")
        assert window.title() == app.tr("base64_title")
        assert window.nametowidget("content.source").get() == app.tr(
            "base64_source", project=fixture_path.name, id=row, direction=app.tr(direction),
        )
        return window

    inspector, messages, _, response = inspect(complete_id)
    window = transform_window(inspector, complete_id, "request")
    result = window.nametowidget("content.result.content")
    assert result.cget("state") == "disabled" and result.get("1.0", "end-1c") == ""
    window.nametowidget("content.actions.encode").invoke()
    assert base64.b64decode(result.get("1.0", "end-1c"), validate=True) == payload
    window.nametowidget("content.actions.decode").invoke()
    assert result.get("1.0", "end-1c") == ""
    assert window.nametowidget("content.notice").cget("text") == app.tr("base64_invalid")
    assert window.nametowidget("content.result.mode").instate(("disabled",))
    close = window.nametowidget("content.close")
    close.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == close, "Base64 close focus")
    close.event_generate("<Escape>")
    desktop.until(lambda: not window.winfo_exists(), "Base64 window closed")
    button = inspector.nametowidget("content.base64")
    desktop.until(lambda: desktop.root.focus_get() == button, "inspector Base64 button focus restored")

    messages.select(response)
    window = transform_window(inspector, complete_id, "response")
    window.nametowidget("content.actions.decode").invoke()
    result = window.nametowidget("content.result.content")
    assert result.get("1.0", "end-1c") == r"\xff\u0000\u0001"
    mode = window.nametowidget("content.result.mode")
    mode.current(1)
    mode.event_generate("<<ComboboxSelected>>")
    assert result.get("1.0", "end-1c") == "ff 00 01"
    window.nametowidget("content.close").invoke()
    inspector.nametowidget("content.close").invoke()
    check_inspector_close(desktop, inspector, complete_id)
    assert app._project.get(int(complete_id)) == sample

    inspector, _, _, _ = inspect(noncanonical_id)
    window = transform_window(inspector, noncanonical_id, "request")
    window.nametowidget("content.actions.decode").invoke()
    assert window.nametowidget("content.notice").cget("text") == app.tr("base64_invalid")
    assert window.nametowidget("content.result.content").get("1.0", "end-1c") == ""
    window.nametowidget("content.close").invoke()
    inspector.nametowidget("content.close").invoke()
    check_inspector_close(desktop, inspector, noncanonical_id)

    inspector, messages, request, response = inspect(incomplete_id)
    for tab, direction, size_key, values in (
        (request, "request", "message_preview_truncated",
         {"shown": number(app.language, len(payload)), "total": number(app.language, len(payload) + 1)}),
        (response, "response", "message_preview_missing", {"total": number(app.language, 8)}),
    ):
        messages.select(tab)
        window = transform_window(inspector, incomplete_id, direction)
        assert window.nametowidget("content.original.size").cget("text") == app.tr(size_key, **values)
        assert window.nametowidget("content.notice").cget("text") == app.tr("base64_incomplete")
        for operation in ("encode", "decode"):
            assert window.nametowidget(f"content.actions.{operation}").instate(("disabled",))
        window.nametowidget("content.close").invoke()
        desktop.root.update()
    inspector.nametowidget("content.close").invoke()
    check_inspector_close(desktop, inspector, incomplete_id)

    original_language = app.language
    for language in LANGUAGES:
        app._language.set(language)
        app._translate()
        inspector, _, _, _ = inspect(noncanonical_id)
        width, height = inspector.minsize()
        inspector.geometry(f"{width}x{height}")
        desktop.until(
            lambda: (inspector.winfo_width(), inspector.winfo_height()) == (width, height),
            f"minimum inspector geometry with Base64 button in {language}",
        )
        base64_button = inspector.nametowidget("content.base64")
        close = inspector.nametowidget("content.close")
        assert base64_button.winfo_rootx() + base64_button.winfo_width() <= close.winfo_rootx()

        window = transform_window(inspector, noncanonical_id, "request")
        width, height = window.minsize()
        window.geometry(f"{width}x{height}")
        window.nametowidget("content.actions.decode").invoke()
        desktop.until(
            lambda: (window.winfo_width(), window.winfo_height()) == (width, height),
            f"minimum Base64 geometry in {language}",
        )
        for field in ("original.content", "notice", "result.content"):
            panel = window.nametowidget(f"content.{field}")
            assert panel.winfo_viewable() and panel.winfo_height() >= panel.winfo_reqheight() // 2
            assert panel.winfo_rootx() + panel.winfo_width() <= window.winfo_rootx() + width
        window.nametowidget("content.close").invoke()
        desktop.root.update()
        close.invoke()
        check_inspector_close(desktop, inspector, noncanonical_id)
    app._language.set(original_language)
    app._translate()


def check_history_columns(desktop: Desktop, path: Path) -> None:
    fixture = path.with_name("history-columns.wiresift")
    exchange = Exchange(time.time_ns(), 1000, "GET", "http://inventory.test/jobs?", 200, (), (), b"", b"", 0, 0)
    with closing(Project(fixture)) as project:
        valid = str(project.append(replace(exchange, response_bytes=2**63 - 1)))
        invalid = str(project.append(exchange))
        long = str(project.append(replace(exchange, url="http://inventory.test/" + "a" * 9000)))
        with project._db:
            project._db.execute("UPDATE exchanges SET url = ? WHERE id = ?", (b"http://inventory.test/old", invalid))
    app = desktop.app
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(fixture)):
        app._open_button.invoke()
    history = app.history
    desktop.until(lambda: history.get_children() == (long, invalid, valid), "bounded history columns from the reopened project")
    assert history.set(valid, "history_host") == "inventory.test"
    assert history.set(valid, "history_path") == "/jobs?"
    assert history.set(valid, "history_size") == number(app.language, 2**63 - 1)
    assert history.set(invalid, "history_path") == "—" and not history.set(invalid, "url")
    assert history.set(long, "history_host") == "inventory.test"
    for column in ("history_path", "url"):
        text = history.set(long, column)
        assert len(text) <= 8193 and text.endswith("…")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        restored = check_restored_previews(desktop)
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        check_reopened_traffic_layout(desktop, path)
        desktop.search_with_keyboard("no-such-fixture", desktop.app.history, matches=False)
        desktop.search_with_keyboard("inventory-check", desktop.app.history, matches=True)
        desktop.inspect_exchange(select=False)
        dock_restored_previews(desktop, path, restored)
        (selected,) = desktop.app.history.selection()
        check_captured_inspector(desktop, selected)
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
        check_binary_inspector(desktop, selected, path)
        check_saved_comparison(desktop, path)
        check_large_comparison_ids(desktop, path)
        check_base64_transform(desktop, path)
        check_narrow_traffic_labels(desktop)
        check_detached_http_preview(desktop, path)
        record_detached_layout(desktop)
        reset_traffic_layout(desktop)
        desktop.until(lambda: not detached_windows(desktop), "reset docks all previews")
        assert not saved_detached_layout(path)
        check_traffic_layout(desktop, DEFAULT_TRAFFIC_RATIOS)
        check_history_columns(desktop, path)
    print("Reopened the project, inspected, compared and transformed saved HTTP messages.")


def reopen_reset_layout(path: Path):
    with closing(Desktop()) as desktop:
        check_traffic_layout(desktop, DEFAULT_TRAFFIC_RATIOS)
        assert not detached_windows(desktop) and not saved_detached_layout(path)
        check_startup_preview_focus(desktop)
    print("Restored the default traffic layout after restarting.")


def run_phase(phase, path: Path, *, traceback_after: int = 20):
    faulthandler.dump_traceback_later(traceback_after)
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
    phases = {"record": record_project, "reopen": reopen_project, "reset-layout": reopen_reset_layout}
    if len(sys.argv) > 1:
        run_phase(phases[sys.argv[1]], Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-gui-") as temporary:
        project = Path(temporary) / "fixture.wiresift"
        for phase in phases:
            # Each UI wait has its own bound; the full reopen phase covers five locales.
            subprocess.run(
                [sys.executable, "-m", "tests.gui_smoke", phase, str(project)],
                check=True,
                timeout=60,
            )


if __name__ == "__main__":
    main()
