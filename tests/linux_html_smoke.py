"""Exercise the GTK/WebKit workspace with disposable local projects under Xvfb."""

from contextlib import closing
from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import GLib, Gtk, WebKit2

from wiresift.linux_html import DesktopWindow
from wiresift.model import Annotation, Exchange
from wiresift.project import Project


_RESPONSE = b'{"fixture":"inventory"}'
_EXCHANGE = Exchange(
    1, 0, "GET", "http://127.0.0.1/inventory?synthetic=1", 200, (("Accept", "application/json"),),
    (("Content-Type", "application/json"),), b"", _RESPONSE, 0, len(_RESPONSE),
)
_NOTE = Annotation("  Synthetic note żółć 🧪\n<review> & details  ", True)
_PASSPHRASE = "  Synthetic unlock żółć 🧪  "


def _descendants(widget):
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            yield child
            yield from _descendants(child)


class WorkspaceSmoke:
    def __init__(self, desktop: DesktopWindow) -> None:
        self.desktop = desktop
        self.context = GLib.MainContext.default()
        self.loaded = False
        desktop.web_view.connect("load-changed", self._load_changed)

    def _load_changed(self, _view, event) -> None:
        self.loaded = event == WebKit2.LoadEvent.FINISHED

    def wait(self, probe, description: str):
        deadline = monotonic() + 10
        while monotonic() < deadline:
            self.context.iteration(False)
            if value := probe():
                return value
            sleep(0.01)
        raise AssertionError(f"Timed out waiting for {description}")

    def js(self, expression: str):
        replies = []

        def finish(view, result, *_):
            try:
                value = view.evaluate_javascript_finish(result)
                replies.append(json.loads(value.to_string()))
            except Exception as error:
                replies.append(error)

        script = f"JSON.stringify(({expression}) ?? null)"
        self.desktop.web_view.evaluate_javascript(script, -1, None, None, None, finish, None)
        reply = self.wait(lambda: replies, "WebKit JavaScript evaluation")[0]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def wait_js(self, expression: str, description: str) -> None:
        self.wait(lambda: self.js(expression), description)

    def click(self, selector: str) -> None:
        self.wait_js(f"document.querySelector({json.dumps(selector)})?.matches(':enabled')",
                     f"enabled {selector}")
        self.js(f"document.querySelector({json.dumps(selector)}).click()")

    def _dialogs(self):
        return (
            window for window in Gtk.Window.list_toplevels()
            if isinstance(window, Gtk.Dialog) and window.get_visible()
            and window.get_transient_for() == self.desktop.window
        )

    def choose(self, path: Path | None, *, create: bool = False, passphrase: str | None = None) -> None:
        self.click("#new-project" if create else "#open-project")
        dialog = self.wait(
            lambda: next((window for window in self._dialogs() if window.get_name() == "project-chooser"), None),
            "native project chooser",
        )
        assert isinstance(dialog, Gtk.FileChooserDialog)
        assert dialog.get_action() == (Gtk.FileChooserAction.SAVE if create else Gtk.FileChooserAction.OPEN)
        if path is None:
            dialog.response(Gtk.ResponseType.CANCEL)
            self.wait_js("!document.querySelector('#open-project').disabled", "canceled project selection")
            return
        if create:
            assert dialog.set_current_folder(str(path.parent))
            dialog.set_current_name(path.name)
        else:
            assert dialog.set_filename(str(path))
        self.wait(lambda: dialog.get_filename() == str(path), "selected project filename")
        dialog.response(Gtk.ResponseType.ACCEPT)

        if passphrase is not None:
            challenge, entry = self.wait(
                lambda: next((
                    (window, child) for window in self._dialogs() for child in _descendants(window)
                    if isinstance(child, Gtk.Entry) and child.get_name() == "project-passphrase"
                ), None),
                "native passphrase dialog",
            )
            assert not entry.get_visibility()
            entry.set_text(passphrase)
            challenge.response(Gtk.ResponseType.ACCEPT)

    def wait_project(self, path: Path, rows: int) -> None:
        self.wait_js(
            f"document.querySelector('#project-name').textContent === {json.dumps(path.name)} && "
            f"document.querySelectorAll('#history-rows tr').length === {rows}",
            "project name and committed history rows",
        )

    def inspect(self, exchange_id: int) -> None:
        self.js("""(() => {
            const field = document.querySelector('#search');
            field.value = 'inventory';
            field.dispatchEvent(new Event('input', { bubbles: true }));
            field.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
        })()""")
        selector = f'#history-rows tr[data-row-id="{exchange_id}"] .row-button'
        self.wait_js(f"document.querySelectorAll('#history-rows tr').length === 1 && "
                     f"!!document.querySelector({json.dumps(selector)})", "filtered exchange")
        self.click(selector)
        self.wait_js("""document.querySelector('#response-message').textContent.includes('"fixture": "inventory"')
                     && !document.querySelector('#annotation-editor').hidden""",
                     "rendered response and annotation editor")

    def annotate(self) -> None:
        self.js(f"""(() => {{
            const editor = document.querySelector('#annotation-editor');
            if (!editor.open) editor.querySelector('summary').click();
            const note = document.querySelector('#annotation-note');
            note.value = {json.dumps(_NOTE.note)};
            note.dispatchEvent(new Event('input', {{ bubbles: true }}));
            document.querySelector('#annotation-bookmarked').click();
        }})()""")
        self.click("#annotation-save")
        self.wait_js(
            "document.querySelector('#annotation-status').textContent === "
            "window.wiresiftLocales[document.querySelector('#locale').value].annotationSaved",
            "annotation saved through the bridge",
        )

    def check_note(self) -> None:
        self.wait_js(
            f"document.querySelector('#annotation-note').value === {json.dumps(_NOTE.note)} && "
            "document.querySelector('#annotation-bookmarked').checked",
            "saved note and bookmark read back in the workspace",
        )

    def run(self, folder: Path) -> None:
        self.wait(lambda: self.loaded and self.desktop.web_view.get_mapped(), "mapped GTK WebKit workspace")
        assert self.js("location.href === 'wiresift://desktop/index.html'")
        assert self.js("typeof window.webkit?.messageHandlers?.wiresift?.postMessage === 'function'")
        assert self.js("typeof window.wiresiftLocales === 'object' && !!document.querySelector('#status-text').textContent"), (
            "The bundled workspace scripts did not initialize"
        )

        created = folder / "New inventory żółć.wiresift"
        self.choose(created, create=True)
        self.wait_project(created, 0)
        with closing(Project(created, create=False, read_only=True)) as project:
            assert project.history() == []
        assert set(folder.iterdir()) == {created}
        for new_project in (False, True):
            self.choose(None, create=new_project)
            self.wait_project(created, 0)
            assert set(folder.iterdir()) == {created}

        for suffix, password in ((".wiresift", None), (".wiresiftx", _PASSPHRASE)):
            path = folder / f"Inventory review żółć{suffix}"
            with closing(Project(path, password=password)) as project:
                exchange_id = project.append(_EXCHANGE)
                project.append(replace(_EXCHANGE, url="http://127.0.0.1/other"))
            files = set(folder.iterdir())
            before = path.read_bytes()
            if password is not None:
                previous_project = self.js("document.querySelector('#project-name').textContent")
                self.choose(path, passphrase=password.strip())
                self.wait_js(
                    "document.querySelector('#status-text').textContent === "
                    "window.wiresiftLocales[document.querySelector('#locale').value].unlock_failed", "wrong passphrase result",
                )
                assert self.js("document.querySelector('#project-name').textContent") == previous_project
                assert path.read_bytes() == before and set(folder.iterdir()) == files

            self.choose(path, passphrase=password)
            self.wait_project(path, 2)
            self.inspect(exchange_id)
            assert path.read_bytes() == before and set(folder.iterdir()) == files

            self.annotate()
            with closing(Project(path, create=False, read_only=True, password=password)) as reopened:
                assert reopened.annotation(exchange_id) == _NOTE
                assert reopened.get(exchange_id) == _EXCHANGE
            assert set(folder.iterdir()) == files
            if password is not None:
                encrypted = path.read_bytes()
                assert not encrypted.startswith(b"SQLite format 3\0")
                assert _NOTE.note.encode("utf-8") not in encrypted

            self.choose(path, passphrase=password)
            self.wait_project(path, 2)
            self.inspect(exchange_id)
            self.check_note()


def main() -> None:
    with TemporaryDirectory(prefix="wiresift-linux-html-smoke-") as directory:
        scratch = Path(directory).resolve()
        for name in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
            folder = scratch / name.lower()
            folder.mkdir(mode=0o700)
            os.environ[name] = str(folder)
        projects = scratch / "projects"
        projects.mkdir(mode=0o700)
        Gtk.init([])
        desktop = DesktopWindow()
        smoke = WorkspaceSmoke(desktop)
        failures = []

        def exercise() -> bool:
            try:
                smoke.run(projects)
            except Exception as error:
                failures.append(error)
            finally:
                desktop.window.destroy()
                if Gtk.main_level():
                    Gtk.main_quit()
            return GLib.SOURCE_REMOVE

        desktop.show()
        GLib.idle_add(exercise)
        Gtk.main()
        if failures:
            raise failures[0]
    print("GTK/WebKit created a project, opened plain and encrypted fixtures, and verified saved annotations.")


if __name__ == "__main__":
    main()
