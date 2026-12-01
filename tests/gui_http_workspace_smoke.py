"""Exercise the single-window HTTP workspace with an owned synthetic project."""

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess
import sys

from tests.gui_smoke import Desktop, drag_sash, movable_traffic_layout, run_phase, traffic_sash_extent
from wiresift.l10n import LANGUAGES, TRAFFIC_SPLIT_SCALE, load_traffic_layout
from wiresift.model import Exchange
from wiresift.project import Project


_FIRST = "synthetic/workspace/first"
_SECOND = "synthetic/workspace/second"
_REQUEST = (("X-Fixture", "first request"), ("X-Fixture", "second request"))
_RESPONSE = (("Set-Cookie", "first=synthetic"), ("Set-Cookie", "second=fixture"))
_OTHER = (("X-Fixture", "different selection"),)
_OMITTED = (("X-Oversized-Fixture", "x" * (512 * 1024)),)


def seed_project(path: Path) -> None:
    with closing(Project(path)) as project:
        project.append(Exchange(
            1, 0, "POST", f"http://127.0.0.1/{_FIRST}", 201, _REQUEST, _RESPONSE,
            b"synthetic request", b"synthetic reply", 17, 15,
        ))
        project.append(Exchange(
            2, 0, "\x01" * 256, f"http://127.0.0.1/{_SECOND}", 503, _OMITTED, _OTHER, b"", b"", 0, 0,
        ))


def open_project(desktop: Desktop, path: Path) -> None:
    root, app = desktop.root, desktop.app
    native = {"darwin": "aqua", "win32": "win32"}.get(sys.platform, "x11")
    assert root.tk.call("tk", "windowingsystem") == native, "Use the platform's installed Tk desktop path"
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        app._open_button.invoke()
    desktop.until(lambda: app._path == path and len(app.history.get_children()) == 2, "real project history loads")
    assert root.title() == "WireSift"


def focus_by_tab(desktop: Desktop, widget) -> None:
    desktop.root.focus_force()
    previous = widget.tk_focusPrev()
    previous.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == previous, "focus before the target control")
    previous.event_generate("<Tab>")
    desktop.until(lambda: desktop.root.focus_get() == widget, "Tab reaches the target control")


def press_space(desktop: Desktop, widget) -> None:
    focus_by_tab(desktop, widget)
    widget.event_generate("<KeyPress-space>")
    widget.event_generate("<KeyRelease-space>")


def header_values(panel) -> tuple[tuple[str, str], ...]:
    return tuple((panel.headers.set(row, "name"), panel.headers.set(row, "value")) for row in panel.headers.get_children())


def check_headers(desktop: Desktop, direction: str, expected: tuple[tuple[str, str], ...]) -> None:
    details = desktop.app._http_details
    details.nametowidget(f"directions.{direction}").invoke()
    desktop.until(lambda: header_values(details) == expected, f"structured {direction} headers stay in recorded order")
    entry = details.nametowidget("selected.value")
    last = details.headers.get_children()[-1]
    details.headers.selection_set(last)
    desktop.until(lambda: entry.get() == expected[-1][1] and entry.instate(("readonly",)),
                  "selected header value is visible and read-only")


def check_http_geometry(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    target, http, tcp, settings = app._workspace_buttons.values()
    workspaces = (target, http, tcp, settings)
    assert all(button.winfo_viewable() for button in workspaces)
    assert target.winfo_rootx() < http.winfo_rootx() < tcp.winfo_rootx() < settings.winfo_rootx()
    proxy_controls = (app._http_view_label, app._details_toggle, app._proxy_settings_button)
    assert all(button.winfo_viewable() for button in proxy_controls)
    assert http.instate(("selected",)) and app._http_view_label.cget("text") == app.tr("history")
    assert max(button.winfo_rooty() + button.winfo_height() for button in workspaces) <= app._http_navigation.winfo_rooty()
    assert app._http_navigation.winfo_rooty() + app._http_navigation.winfo_height() <= app.start_button.winfo_rooty()
    assert app.start_button.grid_info()["row"] == app._client_button.grid_info()["row"] == 0
    assert app.start_button.winfo_rootx() + app.start_button.winfo_width() <= app._client_button.winfo_rootx()
    assert not app._client_source_label.winfo_viewable()
    history, request, response, details = app.history, app.request_text, app.response_text, app._http_details
    assert all(widget.winfo_viewable() and widget.winfo_toplevel() is root for widget in (history, request, response, details))
    table, lower = history.master, app._http_workbench
    assert table.winfo_rootx() == lower.winfo_rootx() and table.winfo_width() == lower.winfo_width()
    assert table.winfo_rooty() + table.winfo_height() <= lower.winfo_rooty() == details.winfo_rooty()
    assert request.winfo_rootx() < response.winfo_rootx() < details.winfo_rootx()
    assert history.winfo_rootx() + history.winfo_width() > details.winfo_rootx() + details.winfo_width() // 2


def check_narrow_locales(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    geometry, initial_language = root.geometry(), app.language
    width, height = root.minsize()
    assert width == 720
    root.geometry(f"{width}x{height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (width, height), "720 px workspace at minimum size")
    assert app._project_label.winfo_viewable() and int(app._project_label.cget("wraplength")) == 0
    try:
        for language in LANGUAGES:
            app._language.set(language)
            app._translate()
            root.update_idletasks()
            check_http_geometry(desktop)
            for button, key in (
                *zip(
                    app._workspace_buttons.values(),
                    ("target_workspace", "proxy_settings_section", "relay_tab", "settings"),
                    strict=True,
                ),
                (app._http_view_label, "history"),
                (app._details_toggle, "http_details"), (app._proxy_settings_button, "proxy_settings"),
                (app._client_button, "client_launch"),
            ):
                assert button.winfo_viewable() and button.cget("text") == app.tr(key), (language, key)
                assert button.winfo_width() >= button.winfo_reqwidth(), (language, key)
        assert app.language == "pt-BR"
        details = app._http_details
        for direction in ("request", "response"):
            button = details.nametowidget(f"directions.{direction}")
            assert button.cget("text") == app.tr(direction)
            assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth(), direction
            assert button.winfo_rootx() + button.winfo_width() <= details.winfo_rootx() + details.winfo_width(), direction
        check_headers(desktop, "request", _REQUEST)
        check_headers(desktop, "response", _RESPONSE)

        drag_sash(app.history.master.master, height)
        root.update_idletasks()
        desktop.search_with_keyboard(_SECOND, app.history, matches=True)
        (selected,) = app.history.selection()
        summary = details.nametowidget("summary")
        method = "\\u0001" * 4 + "…"
        desktop.until(lambda: summary.cget("text") == app.tr("http_details_summary", id=selected, method=method, status="503"),
                      "escaped method remains bounded in the narrow details pane")
        details.nametowidget("directions.request").invoke()
        notice = details.nametowidget("notice")
        desktop.until(lambda: notice.winfo_viewable() and notice.cget("text") == app.tr("message_headers_omitted"),
                      "omitted headers are explained after changing direction at the lower minimum")
        assert not details.headers.get_children()
        root.update_idletasks()
        assert notice.winfo_rooty() + notice.winfo_height() <= details.winfo_rooty() + details.winfo_height()
        check_headers(desktop, "response", _OTHER)
        root.update_idletasks()
        bounds = details.headers.bbox(details.headers.get_children()[0])
        assert bounds and bounds[1] + bounds[3] <= details.headers.winfo_height()
        for name in ("directions.request", "directions.response", "headers", "selected.value"):
            widget = details.nametowidget(name)
            assert widget.winfo_viewable() and widget.winfo_width() > 1 and widget.winfo_height() > 1, name
            assert widget.winfo_rootx() + widget.winfo_width() <= details.winfo_rootx() + details.winfo_width(), name
            assert widget.winfo_rooty() + widget.winfo_height() <= details.winfo_rooty() + details.winfo_height(), name
        desktop.search_with_keyboard(_FIRST, app.history, matches=True)
        check_headers(desktop, "response", _RESPONSE)
    finally:
        app._language.set(initial_language)
        app._translate()
        root.geometry(geometry)
        desktop.root.update()


def record_workspace(path: Path) -> None:
    seed_project(path)
    with closing(Desktop()) as desktop:
        root, app = desktop.root, desktop.app
        open_project(desktop, path)
        _, http, tcp, settings = app._workspace_buttons.values()
        assert http.instate(("selected",))
        tcp.invoke()
        desktop.until(lambda: app.relay_history.winfo_viewable() and tcp.instate(("selected",)), "TCP navigation opens in place")
        assert not app._http_details.winfo_viewable()
        press_space(desktop, http)
        desktop.until(lambda: app.history.winfo_viewable() and http.instate(("selected",)), "Space returns to HTTP history")

        desktop.search_with_keyboard(_FIRST, app.history, matches=True)
        (selected,) = app.history.selection()
        panel = app._http_details
        summary = panel.nametowidget("summary")
        desktop.until(lambda: summary.cget("text") == app.tr("http_details_summary", id=selected, method="POST", status="201"),
                      "summary follows the selected HTTP record")
        assert "synthetic request" in app.request_text.get("1.0", "end")
        assert "synthetic reply" in app.response_text.get("1.0", "end")
        check_headers(desktop, "request", _REQUEST)
        check_headers(desktop, "response", _RESPONSE)
        stack = app.history.master.master
        with movable_traffic_layout(desktop):
            try:
                desktop.until(lambda: abs(stack.sashpos(0) - round(traffic_sash_extent(stack) * 0.43)) <= 2,
                              "fresh HTTP history divider is at 43 percent")
            except AssertionError as error:
                raise AssertionError(
                    f"{error}. Window {root.geometry()}, sash {stack.sashpos(0)} of {traffic_sash_extent(stack)}."
                ) from error
        assert panel.winfo_viewable()
        check_narrow_locales(desktop)

        press_space(desktop, app._proxy_settings_button)
        desktop.until(lambda: app._settings_active and app._proxy_settings.winfo_viewable()
                      and settings.instate(("selected",)) and not app._capture_controls.winfo_viewable(),
                      "Proxy settings open directly in the same window and hide the traffic controls")
        assert app._proxy_settings.winfo_toplevel() is root
        http.invoke()
        desktop.until(lambda: not app._settings_active and app.history.winfo_viewable() and panel.winfo_viewable(),
                      "return to the HTTP workspace")
        assert app.history.selection() == (selected,) and app.search.get() == _FIRST
        assert header_values(panel) == _RESPONSE

        splitter = app._http_workbench
        focus_by_tab(desktop, splitter)
        before = splitter.sashpos(0)
        splitter.event_generate("<Left>")
        desktop.until(lambda: splitter.sashpos(0) < before, "keyboard resizes the HTTP details divider")
        saved = load_traffic_layout()["http_details"]
        assert abs(splitter.sashpos(0) - round(traffic_sash_extent(splitter) * saved / TRAFFIC_SPLIT_SCALE)) <= 2
        press_space(desktop, app._details_toggle)
        desktop.until(lambda: not panel.winfo_viewable() and len(splitter.panes()) == 1, "keyboard hides HTTP details")
        assert app.history.selection() == (selected,) and root.focus_get() == app._details_toggle
        x, y = splitter.winfo_width() // 2, splitter.winfo_height() // 2
        splitter.event_generate("<ButtonPress-1>", x=x, y=y)
        splitter.event_generate("<B1-Motion>", x=x + 12, y=y)
        splitter.event_generate("<ButtonRelease-1>", x=x + 12, y=y)
        root.update()
        assert not desktop.callback_errors, desktop.callback_errors
        assert len(splitter.panes()) == 1 and load_traffic_layout()["http_details"] == saved
        app._details_toggle.invoke()
        desktop.until(lambda: panel.winfo_viewable() and len(splitter.panes()) == 2, "toggle restores the details pane")
        assert app.history.selection() == (selected,) and header_values(panel) == _RESPONSE

        desktop.search_with_keyboard(_SECOND, app.history, matches=True)
        assert app.history.selection() != (selected,)
        check_headers(desktop, "response", _OTHER)
        desktop.search_with_keyboard("missing-workspace-fixture", app.history, matches=False)
        desktop.until(lambda: not panel.headers.get_children() and summary.cget("text") == app.tr("inspector_empty"),
                      "a search without results clears the details")
        entry = panel.nametowidget("selected.value")
        assert entry.instate(("disabled",)) and not entry.get()


def reopen_workspace(path: Path) -> None:
    with closing(Desktop()) as desktop:
        app = desktop.app
        open_project(desktop, path)
        splitter = app._http_workbench
        ratio = load_traffic_layout()["http_details"]
        desktop.until(lambda: abs(splitter.sashpos(0) - round(traffic_sash_extent(splitter) * ratio / TRAFFIC_SPLIT_SCALE)) <= 2,
                      "fresh desktop restores the saved HTTP details width")
        desktop.search_with_keyboard(_FIRST, app.history, matches=True)
        check_http_geometry(desktop)
        check_headers(desktop, "request", _REQUEST)
        check_headers(desktop, "response", _RESPONSE)
    print("The embedded HTTP workspace preserves selection, structured headers, and divider settings.")


def main() -> None:
    phases = {"record": record_workspace, "reopen": reopen_workspace}
    if len(sys.argv) > 1:
        run_phase(phases[sys.argv[1]], Path(sys.argv[2]))
        return
    with TemporaryDirectory(prefix="wiresift-http-workspace-gui-") as temporary:
        project = Path(temporary) / "fixture.wiresift"
        for phase in phases:
            subprocess.run([sys.executable, "-m", "tests.gui_http_workspace_smoke", phase, str(project)],
                           check=True, timeout=30)


if __name__ == "__main__":
    main()
