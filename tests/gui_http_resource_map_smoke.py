"""Browse recorded HTTP resources in the Target workspace."""

from contextlib import closing
from pathlib import Path
from sqlite3 import OperationalError
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.gui_http_workspace_smoke import press_space
from tests.gui_smoke import Desktop, drag_sash, run_phase, traffic_sash_extent
from wiresift.l10n import LANGUAGES, TRAFFIC_SPLIT_SCALE, load_traffic_layout
from wiresift.model import Exchange
from wiresift.project import Project
from wiresift.resource_map import HTTP_RESOURCE_PAGE_SIZE


ORIGIN = "http://127.0.0.1:8000"
PATH = "/synthetic/latest"
PRIMARY_BODY = b"latest-resource-response"
SECONDARY_BODY = b"replacement-resource-response"


def exchange(url: str, *, method: str = "GET", status: int = 200, body: bytes = b"") -> Exchange:
    headers = (("X-Local-Fixture", "resource-map"),)
    return Exchange(1, 0, method, url, status, headers, headers, b"", body, 0, len(body))


def seed_projects(path: Path, replacement: Path) -> tuple[int, int, int]:
    with closing(Project(path)) as project:
        project.append_http_batch([exchange(ORIGIN + "/synthetic/older/item")] * (HTTP_RESOURCE_PAGE_SIZE + 1))
        trailing = project.append(exchange(ORIGIN + PATH + "/"))
        grouped = project.append(exchange(ORIGIN + PATH + "?alternate=discarded"))
        latest = project.append(exchange(
            "http://synthetic-user:discarded-value@127.0.0.1:8000" + PATH + "?synthetic-query=discarded#fragment",
            method="POST", status=201, body=PRIMARY_BODY,
        ))
        project.append(exchange("relative-recorded-address"))
    with closing(Project(replacement)) as project:
        project.append(exchange(ORIGIN + "/replacement", body=SECONDARY_BODY))
    return latest, grouped, trailing


def open_project(desktop: Desktop, path: Path) -> None:
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        desktop.app._open_button.invoke()
    desktop.until(lambda: desktop.app._path == path and bool(desktop.app.history.get_children()), "recorded project open")


def first_observation(desktop: Desktop) -> int:
    panel = desktop.app._resource_map
    tree = panel.tree
    desktop.until(lambda: desktop.root.focus_get() == tree, "keyboard focus on the resource table")
    first_origin, *_ = tree.get_children()
    assert tree.focus() == first_origin and tree.selection() == (first_origin,)
    assert panel.selected_exchange is None
    for _ in range(12):
        previous = tree.focus()
        tree.event_generate("<Down>")
        desktop.root.update()
        desktop.until(lambda: tree.focus() != previous, "arrow moves to the next visible resource row")
        if panel.selected_exchange is not None:
            return panel.selected_exchange
    raise AssertionError("Arrow navigation did not reach a recorded observation")


def check_minimum_geometry(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    panel = app._resource_map
    previous_language = app.language
    width, height = root.minsize()
    details = app._http_details
    toggle = app._details_toggle
    # The preceding persistence check widens the resource tree. Give Details
    # room to start in the shared layout on desktops with smaller work areas.
    if app._narrow_target():
        drag_sash(app._http_workspace, -app._http_workspace.sashpos(0))
        root.update()
    if app._narrow_target() and root.winfo_width() < 1140:
        root.geometry(f"1140x{root.winfo_height()}")
        root.update()
    desktop.until(details.winfo_viewable, f"wide Target starts with Details visible ({root.geometry()}, "
                                         f"message area {app._http_workbench.winfo_width()} px)")
    previous_geometry = root.geometry()
    details.headers.focus_set()
    desktop.until(lambda: root.focus_get() == details.headers, "Details headers receive focus before narrowing")
    root.geometry(f"{width}x{height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (width, height), "minimum Target window size")
    desktop.until(
        lambda: app.request_text.winfo_viewable() and app.response_text.winfo_viewable() and not details.winfo_viewable(),
        "minimum Target shows both messages",
    )
    desktop.until(lambda: root.focus_get() == toggle, "minimum Target moves focus to the Details toggle")
    try:
        for language in LANGUAGES:
            app._language.set(language)
            app._translate()
            root.update()
            assert app._http_view_label.cget("text") == app.tr("site_map"), language
            assert app._http_view_label.winfo_viewable(), language
            for name in ("tree", "scope", "notice", "path", "actions.refresh", "actions.older", "actions.newer"):
                widget = panel.nametowidget(name)
                x = widget.winfo_rootx() - panel.winfo_rootx()
                y = widget.winfo_rooty() - panel.winfo_rooty()
                assert widget.winfo_viewable(), (language, name)
                assert 0 <= x and x + widget.winfo_width() <= panel.winfo_width(), (language, name, "width")
                assert 0 <= y and y + widget.winfo_height() <= panel.winfo_height(), (language, name, "height")
                if name.startswith("actions."):
                    assert widget.winfo_width() >= widget.winfo_reqwidth(), (language, name, "button clipped")
            for preview in (app.request_text, app.response_text):
                assert preview.winfo_viewable() and preview.winfo_height() > 1, language
                for mode in ("pretty", "raw", "hex"):
                    button = preview.master.nametowidget(f"modes.{mode}")
                    assert button.winfo_viewable() and button.instate(("!disabled",)), (language, mode)
                    assert button.winfo_width() >= button.winfo_reqwidth(), (language, mode)
                    used_width = button.winfo_rootx() + button.winfo_width() - preview.master.winfo_rootx()
                    available_width = preview.master.winfo_width()
                    assert used_width <= available_width, (language, mode, used_width, available_width)
            press_space(desktop, toggle)
            desktop.until(
                lambda: details.winfo_viewable() and not app.request_text.winfo_viewable()
                and not app.response_text.winfo_viewable() and root.focus_get() == toggle,
                "Details uses the right pane and its toggle keeps keyboard focus",
            )
            for direction in ("request", "response"):
                button = details.nametowidget(f"directions.{direction}")
                assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth(), (language, direction)
                assert button.winfo_rootx() + button.winfo_width() <= details.winfo_rootx() + details.winfo_width()
                button.invoke()
                value = details.nametowidget("selected.value")
                assert value.winfo_viewable() and value.instate(("readonly",)) and value.get() == "resource-map", language
                rows = details.headers.get_children()
                assert details.headers.bbox(rows[0]), (language, direction, "header row visible")
            press_space(desktop, toggle)
            desktop.until(
                lambda: app.request_text.winfo_viewable() and app.response_text.winfo_viewable()
                and not details.winfo_viewable() and root.focus_get() == toggle,
                "both messages return and keyboard focus stays on the toggle",
            )
            assert app._show_http_details.get(), "compact Target preference is independent"

        press_space(desktop, toggle)
        desktop.until(details.winfo_viewable, "open compact Details before widening")
        details.headers.focus_set()
        desktop.until(lambda: root.focus_get() == details.headers, "compact Details headers receive focus before widening")
        root.geometry(previous_geometry)
        desktop.until(
            lambda: app.request_text.winfo_viewable() and app.response_text.winfo_viewable(),
            "widening shows both messages alongside Details",
        )
        desktop.until(lambda: root.focus_get() == details.headers, "widening keeps focus inside Details")
        mode = app.response_text.master.nametowidget("modes.raw")
        mode.focus_set()
        desktop.until(lambda: root.focus_get() == mode, "message mode receives focus before narrowing")
        root.geometry(f"{width}x{height}")
        desktop.until(lambda: not mode.winfo_viewable() and details.winfo_viewable(), "narrowing restores the Details choice")
        desktop.until(lambda: root.focus_get() == toggle, "narrowing moves focus from the hidden mode to the Details toggle")
        press_space(desktop, toggle)
    finally:
        app._language.set(previous_language)
        app._translate()
        root.geometry(previous_geometry)
        root.update_idletasks()
    desktop.until(
        lambda: details.winfo_viewable() and app.request_text.winfo_viewable() and app.response_text.winfo_viewable(),
        "wide Target restores messages and Details side by side",
    )


def browse_resources(path: Path) -> None:
    replacement = path.with_name("replacement.wiresift")
    latest, grouped, trailing = seed_projects(path, replacement)
    with closing(Desktop()) as desktop:
        root, app = desktop.root, desktop.app
        history, panel = app.history, app._resource_map
        tree = panel.tree
        target, proxy, relay, settings = app._workspace_buttons.values()
        open_project(desktop, path)
        desktop.search_with_keyboard("synthetic", history, matches=True)
        app._status_filter.current(2)
        app._status_filter.event_generate("<<ComboboxSelected>>")
        app._older_button.invoke()
        desktop.until(lambda: app._newer_button.instate(("!disabled",)), "older filtered history page")
        selected = history.get_children()[0]
        history.selection_set(selected)
        history.focus(selected)
        history.focus_set()
        snapshot = history.get_children(), tuple(app._history_page.pages)

        press_space(desktop, target)
        desktop.until(lambda: app._resources_active and not history.winfo_viewable() and root.focus_get() == tree,
                      "Target workspace with keyboard focus on the resource table")
        assert target.instate(("selected",)) and not proxy.instate(("selected",))
        assert app._http_view_label.cget("text") == app.tr("site_map")
        assert not app._capture_controls.winfo_viewable() and not app._proxy_settings_button.winfo_viewable()
        workbench = app._http_workbench
        assert workbench.winfo_viewable() and workbench.winfo_toplevel() is root
        assert panel.winfo_rootx() + panel.winfo_width() < workbench.winfo_rootx()
        assert panel.winfo_rooty() == workbench.winfo_rooty()
        splitter = app._http_workspace
        splitter.focus_set()
        position = splitter.sashpos(0)
        splitter.event_generate("<Right>")
        desktop.until(lambda: splitter.sashpos(0) > position, "keyboard resizes the Target splitter")
        splitter.event_generate("<Left>")
        root.update()
        position = splitter.sashpos(0)
        x, y = position + 2, splitter.winfo_height() // 2
        assert splitter.identify(x, y) == 0
        splitter.event_generate("<ButtonPress-1>", x=x, y=y)
        splitter.event_generate("<B1-Motion>", x=x + 34, y=y)
        app._http_details.event_generate("<<HttpDetailsChanged>>", when="tail")
        root.update()
        assert splitter.sashpos(0) > position
        splitter.event_generate("<B1-Motion>", x=x + 52, y=y)
        root.update()
        splitter.event_generate("<ButtonRelease-1>", x=x + 52, y=y)
        root.update()
        ratio = round(splitter.sashpos(0) * TRAFFIC_SPLIT_SCALE / traffic_sash_extent(splitter))
        assert load_traffic_layout()["target_map"] == ratio, "mouse drag survives a Details relayout before release"
        panel.focus_tree()
        assert first_observation(desktop) == latest
        assert tree.parent(str(latest)) == tree.parent(str(grouped)) != tree.parent(str(trailing))
        assert tuple(tree.item(str(latest), "values")) == ("POST", "201")
        assert panel.nametowidget("path").get() == ORIGIN + PATH
        assert panel.nametowidget("notice").cget("text") == app.tr("http_resources_omitted", count="1")
        desktop.until(lambda: PRIMARY_BODY.decode() in app.response_text.get("1.0", "end"), "mapped response in shared preview")
        assert "X-Local-Fixture: resource-map" in app.request_text.get("1.0", "end")
        assert f"#{latest}" in app._http_details.nametowidget("summary").cget("text")
        assert history.selection() == (selected,) and app._selected_http_exchange() is None
        app._open_message_inspector()
        app._show_tls_details()
        app._edit_annotation()
        app._open_saved_history_filters()
        assert not {"message_inspector", "tls_details", "annotation", "saved_history_filters"} & root.children.keys()
        check_minimum_geometry(desktop)

        relay.invoke()
        desktop.until(lambda: app._relay_active and relay.instate(("selected",)), "open TCP Relay from Target")
        target.invoke()
        desktop.until(lambda: app._resources_active and root.focus_get() == tree, "return to Target from TCP Relay")
        assert panel.selected_exchange == latest and history.selection() == (selected,)

        settings.invoke()
        desktop.until(lambda: app._settings_active, "open integrated settings from Target")
        root.focus_get().event_generate("<Escape>")
        desktop.until(lambda: app._resources_active and target.instate(("selected",)) and root.focus_get() == tree,
                      "closing Settings restores Target and resource focus")
        assert panel.selected_exchange == latest and history.selection() == (selected,)

        older = panel.nametowidget("actions.older")
        with patch.object(app._project, "http_resource_page", side_effect=OperationalError("synthetic map read failure")):
            press_space(desktop, older)
        assert panel.selected_exchange == latest and tree.exists(str(latest))
        assert panel.nametowidget("notice").cget("text") == app.tr("history_error")
        press_space(desktop, older)
        assert first_observation(desktop) < latest and not tree.exists(str(latest))
        press_space(desktop, panel.nametowidget("actions.newer"))
        assert first_observation(desktop) == latest
        panel.nametowidget("actions.refresh").invoke()
        assert panel.selected_exchange == latest and tree.selection() == (str(latest),)

        settings.invoke()
        desktop.until(lambda: app._settings_active, "open integrated settings from Target")
        modifier = "Command" if sys.platform == "darwin" else "Control"
        root.focus_get().event_generate(f"<{modifier}-f>")
        desktop.until(lambda: not app._settings_active and not app._resources_active and root.focus_get() == app._search_entry,
                      "Find History restores the existing history and search focus")
        assert proxy.instate(("selected",)) and app._http_view_label.cget("text") == app.tr("history")
        assert app.search.get() == "synthetic" and app._status_filter.current() == 2
        assert snapshot == (history.get_children(), tuple(app._history_page.pages))
        assert history.selection() == (selected,) and history.focus() == selected
        assert app.annotation_button.instate(("!disabled",))

        app._newer_button.invoke()
        desktop.search_with_keyboard("synthetic", history, matches=True)
        selected = history.selection()
        press_space(desktop, target)
        desktop.until(lambda: panel.selected_exchange == latest and app._resources_active, "reopen same map selection")
        with closing(Project(path, create=False)) as writer:
            incoming = writer.append(exchange(ORIGIN + "/synthetic/incoming"))
        assert app._refresh_history(incoming=True)
        assert history.selection() == selected and not history.exists(str(incoming))
        assert panel.selected_exchange == latest
        press_space(desktop, proxy)
        desktop.show_new_history_with_keyboard(history)
        assert history.exists(str(incoming)) and history.selection() == selected

        press_space(desktop, target)
        desktop.until(lambda: panel.selected_exchange == latest and app._resources_active, "reopen same map selection")
        root.focus_get().event_generate(f"<{modifier}-f>")
        desktop.until(lambda: not app._resources_active and root.focus_get() == app._search_entry,
                      "Find History returns directly from the map to the search field")
        press_space(desktop, target)
        desktop.until(lambda: panel.selected_exchange == latest and app._resources_active, "map selection survives Find History")
        open_project(desktop, replacement)
        assert not tree.exists(str(latest)) and panel.selected_exchange is None
        assert PRIMARY_BODY.decode() not in app.response_text.get("1.0", "end")
        assert first_observation(desktop) == 1
        desktop.until(lambda: SECONDARY_BODY.decode() in app.response_text.get("1.0", "end"),
                      "replacement project resolves only current records")
    print("Resource map paging, keyboard selection, shared inspection and history restoration passed.")


def main() -> None:
    if len(sys.argv) > 1:
        run_phase(browse_resources, Path(sys.argv[1]))
        return
    with TemporaryDirectory(prefix="wiresift-resources-gui-") as temporary:
        subprocess.run([sys.executable, "-m", "tests.gui_http_resource_map_smoke", str(Path(temporary) / "fixture.wiresift")],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
