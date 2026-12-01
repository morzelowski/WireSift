"""Browse recorded HTTP resources in the existing desktop workspace."""

from contextlib import closing
from pathlib import Path
from sqlite3 import OperationalError
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.gui_http_workspace_smoke import press_space
from tests.gui_smoke import Desktop, run_phase
from wiresift.l10n import LANGUAGES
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
    previous_geometry, previous_language = root.geometry(), app.language
    width, height = root.minsize()
    root.geometry(f"{width}x{height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (width, height), "minimum HTTP workspace size")
    try:
        for language in LANGUAGES:
            app._language.set(language)
            app._translate()
            root.update()
            for name in ("tree", "scope", "notice", "path", "refresh", "older", "newer"):
                widget = panel.nametowidget(name)
                x = widget.winfo_rootx() - panel.winfo_rootx()
                y = widget.winfo_rooty() - panel.winfo_rooty()
                assert widget.winfo_viewable(), (language, name)
                assert 0 <= x and x + widget.winfo_width() <= panel.winfo_width(), (language, name, "width")
                assert 0 <= y and y + widget.winfo_height() <= panel.winfo_height(), (language, name, "height")
                if name in ("refresh", "older", "newer"):
                    assert widget.winfo_width() >= widget.winfo_reqwidth(), (language, name, "button clipped")
    finally:
        app._language.set(previous_language)
        app._translate()
        root.geometry(previous_geometry)
        root.update_idletasks()


def browse_resources(path: Path) -> None:
    replacement = path.with_name("replacement.wiresift")
    latest, grouped, trailing = seed_projects(path, replacement)
    with closing(Desktop()) as desktop:
        root, app = desktop.root, desktop.app
        history, panel = app.history, app._resource_map
        tree = panel.tree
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

        press_space(desktop, app._resources_toggle)
        desktop.until(lambda: app._resources_active and not history.winfo_viewable(), "one-workspace resource map")
        assert app._resources_toggle.instate(("selected",)) and not app._history_view_button.instate(("selected",))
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

        for workspace in (1, 0):
            app._workspace_buttons[workspace].invoke()
            desktop.until(lambda: app._capture_tabs.index("current") == workspace and app._relay_active == bool(workspace),
                          "workspace transition retains each history page")
        assert panel.selected_exchange == latest and history.selection() == (selected,)

        older = panel.nametowidget("older")
        with patch.object(app._project, "http_resource_page", side_effect=OperationalError("synthetic map read failure")):
            press_space(desktop, older)
        assert panel.selected_exchange == latest and tree.exists(str(latest))
        assert panel.nametowidget("notice").cget("text") == app.tr("history_error")
        press_space(desktop, older)
        assert first_observation(desktop) < latest and not tree.exists(str(latest))
        press_space(desktop, panel.nametowidget("newer"))
        assert first_observation(desktop) == latest
        panel.nametowidget("refresh").invoke()
        assert panel.selected_exchange == latest and tree.selection() == (str(latest),)

        app._workspace_buttons[2].invoke()
        desktop.until(lambda: app._settings_active, "open integrated settings from resources")
        modifier = "Command" if sys.platform == "darwin" else "Control"
        root.focus_get().event_generate(f"<{modifier}-f>")
        desktop.until(lambda: not app._settings_active and not app._resources_active and root.focus_get() == app._search_entry,
                      "Find History restores the existing history and search focus")
        assert app.search.get() == "synthetic" and app._status_filter.current() == 2
        assert snapshot == (history.get_children(), tuple(app._history_page.pages))
        assert history.selection() == (selected,) and history.focus() == selected
        assert app.annotation_button.instate(("!disabled",))

        app._newer_button.invoke()
        desktop.search_with_keyboard("synthetic", history, matches=True)
        selected = history.selection()
        press_space(desktop, app._resources_toggle)
        desktop.until(lambda: panel.selected_exchange == latest and app._resources_active, "reopen same map selection")
        with closing(Project(path, create=False)) as writer:
            incoming = writer.append(exchange(ORIGIN + "/synthetic/incoming"))
        assert app._refresh_history(incoming=True)
        assert history.selection() == selected and not history.exists(str(incoming))
        assert panel.selected_exchange == latest
        press_space(desktop, app._history_view_button)
        desktop.show_new_history_with_keyboard(history)
        assert history.exists(str(incoming)) and history.selection() == selected

        press_space(desktop, app._resources_toggle)
        desktop.until(lambda: panel.selected_exchange == latest and app._resources_active, "reopen same map selection")
        root.focus_get().event_generate(f"<{modifier}-f>")
        desktop.until(lambda: not app._resources_active and root.focus_get() == app._search_entry,
                      "Find History returns directly from the map to the search field")
        press_space(desktop, app._resources_toggle)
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
