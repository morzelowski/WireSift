"""Exercise project-owned HTTP history filters through the desktop controls."""

from contextlib import closing
from pathlib import Path
from sqlite3 import OperationalError
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from wiresift.l10n import LANGUAGES
from wiresift.model import Annotation, Exchange
from wiresift.project import Project


FILTER_NAME = "Revisão à noite"
QUERY = "synthetic/incidents"
STATUS_CLASS = 5
MATCH_URL = "http://127.0.0.1/synthetic/incidents/findme"
NEWER_MATCH_URL = "http://127.0.0.1/synthetic/incidents/later"
EMPTY_NAME = "À examiner"
EMPTY_QUERY = "寬" * 1000 + " — revisão"


def seed_project(path: Path) -> None:
    with closing(Project(path)) as project:
        # Each distractor differs by one criterion. Matching rows bookend the fixture.
        for suffix, status, bookmarked in (
            ("incidents/findme", 503, True), ("other/keyword", 503, True),
            ("incidents/healthy", 200, True), ("incidents/unmarked", 503, False),
            ("incidents/later", 503, True),
        ):
            exchange = Exchange(1, 0, "GET", f"http://127.0.0.1/synthetic/{suffix}", status, (), (), b"", b"", 0, 0)
            exchange_id = project.append(exchange)
            if bookmarked:
                project.save_annotation(exchange_id, Annotation(bookmarked=True))


def open_project(desktop: Desktop, path: Path) -> None:
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        desktop.app._open_button.invoke()
    desktop.until(lambda: desktop.app._path == path and len(desktop.app.history.get_children()) == 5,
                  "unfiltered synthetic project visible")


def set_filter_controls(desktop: Desktop) -> None:
    app = desktop.app
    desktop.search_with_keyboard(QUERY, app.history, matches=True)
    app._status_filter.current(STATUS_CLASS)
    app._status_filter.event_generate("<<ComboboxSelected>>")
    app._bookmark_filter.invoke()
    desktop.until(lambda: len(app.history.get_children()) == 2, "three active filter criteria narrow HTTP history")
    assert history_urls(app.history) == [NEWER_MATCH_URL, MATCH_URL]


def history_urls(tree) -> list[str]:
    return [tree.set(row, "url") for row in tree.get_children()]


def open_filters(desktop: Desktop):
    root = desktop.root
    button = desktop.app._saved_filters_button
    desktop.until(lambda: button.winfo_viewable() and button.instate(("!disabled",)), "available saved filters button")
    root.focus_force()
    before = button.tk_focusPrev()
    before.focus_set()
    desktop.until(lambda: root.focus_get() == before, "focus before the saved filters button")
    before.event_generate("<Tab>")
    desktop.until(lambda: root.focus_get() == button, "Tab reaches saved filters")
    button.event_generate("<KeyPress-space>")
    button.event_generate("<KeyRelease-space>")
    desktop.until(lambda: "saved_history_filters" in root.children, "saved history filters window opens by keyboard")
    window = root.nametowidget("saved_history_filters")
    desktop.until(lambda: window.winfo_viewable() and root.grab_current() == window, "modal saved filters window")
    return window, window.nametowidget("content.filters")


def names(tree) -> list[str]:
    return [tree.item(row, "text") for row in tree.get_children()]


def select_named_filter(tree, name: str) -> str:
    (row,) = (row for row in tree.get_children() if tree.item(row, "text") == name)
    tree.selection_set(row)
    tree.focus(row)
    tree.see(row)
    return row


def save_named_filter(desktop: Desktop, window, tree, name: str) -> None:
    entry = window.nametowidget("content.name")
    entry.delete(0, "end")
    entry.insert(0, name)
    window.nametowidget("content.save").invoke()
    desktop.until(lambda: bool(tree.selection()) and tree.item(tree.selection()[0], "text") == name,
                  "saved filter appears and is selected")
    assert entry.get() == "" and window.winfo_viewable()


def apply_with_keyboard(desktop: Desktop, tree, name: str) -> None:
    select_named_filter(tree, name)
    tree.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == tree, "filter list owns keyboard focus")
    tree.event_generate("<Return>")


def apply_filter(desktop: Desktop, window, tree, name: str) -> None:
    apply_with_keyboard(desktop, tree, name)
    desktop.until(lambda: not window.winfo_exists(), "Enter applies and closes the saved filters chooser")


def check_toolbar_layout(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    geometry, language = root.geometry(), app.language
    width, height = root.minsize()
    root.geometry(f"{width}x{height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (width, height), "minimum HTTP workspace size")
    try:
        for tag in LANGUAGES:
            app._language.set(tag)
            app._translate()
            root.update_idletasks()
            button, entry, status = app._saved_filters_button, app._search_entry, app._status_filter
            assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth(), f"{tag}: Filters clipped"
            assert status.winfo_width() >= status.winfo_reqwidth(), f"{tag}: Status clipped"
            assert entry.winfo_width() >= 80, f"{tag}: Search entry is only {entry.winfo_width()} px"
            assert entry.winfo_rootx() + entry.winfo_width() <= status.winfo_rootx(), tag
            assert status.winfo_rootx() + status.winfo_width() <= button.winfo_rootx(), tag
            assert button.winfo_rootx() + button.winfo_width() <= root.winfo_rootx() + root.winfo_width(), tag
    finally:
        app._language.set(language)
        app._translate()
        root.geometry(geometry)
        root.update_idletasks()


def check_chooser_layout(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    language = app.language
    try:
        for tag in LANGUAGES:
            app._language.set(tag)
            app._translate()
            app._saved_filters_button.invoke()
            window = root.nametowidget("saved_history_filters")
            width, height = window.minsize()
            window.geometry(f"{width}x{height}")
            desktop.until(lambda: (window.winfo_width(), window.winfo_height()) == (width, height),
                          f"minimum saved filters chooser size in {tag}")
            tree = window.nametowidget("content.filters")
            select_named_filter(tree, EMPTY_NAME)
            query = window.nametowidget("content.details.query")
            desktop.until(lambda: query.get() == EMPTY_QUERY, f"full saved search preview in {tag}")
            assert query.instate(("readonly",)), tag
            window.nametowidget("content.name").insert(0, EMPTY_NAME)
            window.nametowidget("content.save").invoke()
            notice = window.nametowidget("content.notice")
            desktop.until(lambda: notice.cget("text") == app.tr("saved_filters_duplicate"),
                          f"duplicate name notice in {tag}")
            tree.yview_moveto(0)
            root.update_idletasks()
            assert query.get() == EMPTY_QUERY and query.winfo_width() >= 80, tag
            rows = tree.get_children()
            assert len(rows) == 2, tag
            for row in rows:
                bounds = tree.bbox(row)
                assert bounds and 0 <= bounds[1] <= tree.winfo_height() - bounds[3], f"{tag}: filter row clipped"
            for name in ("filters", "details", "details.query", "name", "save", "apply", "remove", "notice", "close"):
                widget = window.nametowidget(f"content.{name}")
                x, y = widget.winfo_rootx() - window.winfo_rootx(), widget.winfo_rooty() - window.winfo_rooty()
                assert 0 <= x and x + widget.winfo_width() <= width, f"{tag}: {name} extends past chooser width"
                assert 0 <= y and y + widget.winfo_height() <= height, f"{tag}: {name} extends past chooser height"
                assert widget.winfo_viewable(), f"{tag}: {name} is hidden"
                if name != "filters":
                    assert widget.winfo_height() >= widget.winfo_reqheight(), f"{tag}: {name} is vertically clipped"
                if name in ("save", "apply", "remove", "close"):
                    assert widget.winfo_width() >= widget.winfo_reqwidth(), f"{tag}: {name} is horizontally clipped"
            window.nametowidget("content.close").invoke()
    finally:
        app._language.set(language)
        app._translate()


def record_filters(path: Path) -> None:
    seed_project(path)
    with closing(Desktop()) as desktop:
        app, root = desktop.app, desktop.root
        assert app._saved_filters_button.instate(("disabled",))
        open_project(desktop, path)
        check_toolbar_layout(desktop)
        set_filter_controls(desktop)
        window, tree = open_filters(desktop)
        assert not tree.get_children()
        window.nametowidget("content.name").insert(0, "   ")
        window.nametowidget("content.save").invoke()
        notice = window.nametowidget("content.notice")
        desktop.until(lambda: bool(notice.cget("text")) and notice.winfo_viewable(), "blank filter name rejected")
        assert not tree.get_children()
        save_named_filter(desktop, window, tree, FILTER_NAME)
        window.nametowidget("content.name").focus_set()
        desktop.until(lambda: root.focus_get() == window.nametowidget("content.name"), "name entry focused before Escape")
        window.nametowidget("content.name").event_generate("<Escape>")
        desktop.until(lambda: not window.winfo_exists() and root.focus_get() == app._saved_filters_button,
                      "Escape returns focus to the saved filters button")

        app._search_entry.delete(0, "end")
        app._search_entry.insert(0, EMPTY_QUERY)
        window, tree = open_filters(desktop)
        save_named_filter(desktop, window, tree, EMPTY_NAME)
        assert set(names(tree)) == {FILTER_NAME, EMPTY_NAME}
        window.nametowidget("content.close").invoke()
        desktop.until(lambda: root.focus_get() == app._saved_filters_button, "Close restores toolbar focus")
    print("Saved two exact filter snapshots through the desktop, including an empty result.")


def check_applied_filter(desktop: Desktop, expected_selection: str) -> str:
    app = desktop.app
    assert app.search.get() == QUERY and app._status_filter.current() == STATUS_CLASS and app.bookmarked_only.get()
    assert history_urls(app.history) == [NEWER_MATCH_URL, MATCH_URL]
    (matching,) = (row for row in app.history.get_children() if app.history.set(row, "url") == expected_selection)
    assert app.history.selection() == (matching,) and app.history.focus() == matching
    return matching


def reopen_filters(path: Path) -> None:
    another = path.with_name("other.wiresift")
    seed_project(another)
    with closing(Desktop()) as desktop:
        root, app = desktop.root, desktop.app
        open_project(desktop, path)
        assert app.search.get() == "" and app._status_filter.current() == 0 and not app.bookmarked_only.get()
        assert app.history.set(app.history.get_children()[-1], "url") == MATCH_URL
        app.history.selection_set(app.history.get_children()[-1])
        window, tree = open_filters(desktop)
        assert set(names(tree)) == {FILTER_NAME, EMPTY_NAME}
        apply_filter(desktop, window, tree, FILTER_NAME)
        desktop.until(lambda: root.focus_get() == app.history, "saved filter focuses the preserved HTTP row")
        previous = check_applied_filter(desktop, MATCH_URL)

        window, tree = open_filters(desktop)
        with patch.object(app._project, "history", side_effect=OperationalError("synthetic filter failure")) as read:
            apply_with_keyboard(desktop, tree, EMPTY_NAME)
            notice = window.nametowidget("content.notice")
            desktop.until(lambda: window.winfo_viewable() and bool(notice.cget("text")),
                          "failed Apply keeps the chooser open and explains the read error")
        read.assert_called_once()
        assert check_applied_filter(desktop, MATCH_URL) == previous
        apply_filter(desktop, window, tree, EMPTY_NAME)
        desktop.until(lambda: root.focus_get() == app._search_entry and not app.history.get_children(),
                      "retry applies the empty filter and returns keyboard focus to search")
        assert app.search.get() == EMPTY_QUERY and app._status_filter.current() == STATUS_CLASS
        assert app.bookmarked_only.get()

        window, tree = open_filters(desktop)
        apply_filter(desktop, window, tree, FILTER_NAME)
        desktop.until(lambda: root.focus_get() == app.history, "saved filter focuses the first matching HTTP row")
        matching = check_applied_filter(desktop, NEWER_MATCH_URL)
        check_chooser_layout(desktop)

        app._capture_tabs.select(1)
        desktop.until(lambda: not app._saved_filters_button.winfo_viewable(), "saved HTTP filters are hidden on TCP")
        app._capture_tabs.select(0)
        desktop.until(app._saved_filters_button.winfo_viewable, "saved filters return on the HTTP tab")
        window, tree = open_filters(desktop)
        select_named_filter(tree, FILTER_NAME)
        remove = window.nametowidget("content.remove")
        for accepted in (False, True):
            with patch("wiresift.history_filters_ui.messagebox.askyesno", return_value=accepted) as confirm:
                remove.invoke()
            confirm.assert_called_once()
            assert (FILTER_NAME in names(tree)) is not accepted
            assert check_applied_filter(desktop, NEWER_MATCH_URL) == matching

        select_named_filter(tree, EMPTY_NAME)
        with closing(Project(path, create=False)) as other_editor:
            (outdated,) = other_editor.history_filters()
            assert other_editor.delete_history_filter(outdated)
            replacement = other_editor.save_history_filter("Synthetic replacement", QUERY)
        with patch("wiresift.history_filters_ui.messagebox.askyesno", return_value=True):
            remove.invoke()
        assert names(tree) == [replacement.name]
        assert window.nametowidget("content.notice").cget("text") == app.tr("saved_filters_changed")
        assert check_applied_filter(desktop, NEWER_MATCH_URL) == matching

        with closing(Project(path, create=False)) as other_editor:
            assert other_editor.delete_history_filter(replacement)
            replacement = other_editor.save_history_filter("Synthetic replacement after refresh failure", QUERY)
        with (
            patch("wiresift.history_filters_ui.messagebox.askyesno", return_value=True),
            patch.object(app._project, "history_filters", side_effect=OperationalError("synthetic preset read failure")),
        ):
            remove.invoke()
        assert not names(tree) and window.nametowidget("content.apply").instate(("disabled",))
        assert window.nametowidget("content.notice").cget("text") == app.tr("history_error")
        assert check_applied_filter(desktop, NEWER_MATCH_URL) == matching

        open_project(desktop, another)
        desktop.until(lambda: not window.winfo_exists(), "project switch closes the previous filter chooser")
        other_window, other_tree = open_filters(desktop)
        assert not other_tree.get_children()
        assert other_window.nametowidget("content.apply").instate(("disabled",))
        other_window.nametowidget("content.close").invoke()

        open_project(desktop, path)
        final_window, final_tree = open_filters(desktop)
        assert names(final_tree) == [replacement.name]
        final_window.nametowidget("content.close").invoke()
    print("Reopened, applied and removed a named project filter, preserving the live controls and project boundaries.")



def check_search_enter_freshness(path: Path) -> None:
    path = path.with_name("history-enter.wiresift")
    seed_project(path)
    with closing(Desktop()) as desktop, closing(Project(path, create=False)) as writer:
        app, root = desktop.app, desktop.root
        open_project(desktop, path)
        entry, history, project = app._search_entry, app.history, app._project
        real_search = project.history

        def search(query: str) -> None:
            entry.delete(0, "end")
            entry.insert(0, query)
            desktop.until(lambda: app._search_job is None, "debounced HTTP history renders")

        def enter() -> None:
            root.focus_force()
            app._view_menu.invoke(0)
            desktop.until(lambda: root.focus_get() == entry, "HTTP search entry owns focus")
            entry.event_generate("<Return>")
            desktop.until(lambda: root.focus_get() == history, "Enter transfers focus to HTTP history")

        def append_match(suffix: str) -> str:
            return str(writer.append(Exchange(
                1, 0, "GET", f"http://127.0.0.1/{QUERY}/{suffix}", 503, (), (), b"", b"", 0, 0,
            )))

        search(QUERY)
        original = history.get_children()[-1]
        history.selection_set(original)
        with patch.object(project, "history", wraps=real_search) as read:
            enter()
            read.assert_not_called()
        assert history.selection() == (original,) and history.focus() == original

        committed = append_match("new-connection")
        assert not history.exists(committed)
        with patch.object(project, "history", wraps=real_search) as read:
            enter()
            read.assert_called_once()
        assert history.get_children()[0] == committed

        project.save_annotation(int(original), Annotation(bookmarked=False))
        with patch.object(project, "history", wraps=real_search) as read:
            enter()
            read.assert_called_once()
        assert not history.set(original, "bookmark")

        during_read = None

        def commit_during_search(*args, **kwargs):
            nonlocal during_read
            rows = real_search(*args, **kwargs)
            during_read = append_match("commit-during-scan")
            return rows

        with patch.object(project, "history", side_effect=commit_during_search) as read:
            search(QUERY + "/")
            read.assert_called_once()
        assert during_read is not None and not history.exists(during_read)
        with patch.object(project, "history", wraps=real_search) as read:
            enter()
            read.assert_called_once()
        assert history.get_children()[0] == during_read

        withheld = append_match("incoming-with-selection")
        assert history.selection() and app._refresh_history(incoming=True)
        assert not history.exists(withheld) and app._history_page.new_entries
        with patch.object(project, "history", wraps=real_search) as read:
            enter()
            read.assert_called_once()
        assert history.get_children()[0] == withheld and not app._history_page.new_entries
    print("Enter reused an unchanged history page and refreshed after commits or withheld arrivals.")


def main() -> None:
    phases = {"record": record_filters, "reopen": reopen_filters, "search-enter": check_search_enter_freshness}
    if len(sys.argv) > 1:
        run_phase(phases[sys.argv[1]], Path(sys.argv[2]))
        return
    with TemporaryDirectory(prefix="wiresift-saved-filters-gui-") as temporary:
        path = Path(temporary) / "fixture.wiresift"
        for phase in phases:
            subprocess.run([sys.executable, "-m", "tests.gui_saved_history_filters_smoke", phase, str(path)],
                           check=True, timeout=30)


if __name__ == "__main__":
    main()
