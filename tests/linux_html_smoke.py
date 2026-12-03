"""Exercise the GTK/WebKit workspace with disposable local projects under Xvfb."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import replace
import errno
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from unittest.mock import patch

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import GLib, Gtk, WebKit2

from tests.http_fixture import (
    REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, NumericHTTPServer, SyntheticOrigin, request_through_proxy, serve_origin,
)
from wiresift.linux_html import DesktopWindow, _run_capture
from wiresift.model import Annotation, Exchange
from wiresift.project import Project, ProjectBusyError, closed_project_signature


_RESPONSE = b'{"fixture":"inventory"}'
_EXCHANGE = Exchange(
    1, 0, "GET", "http://127.0.0.1/inventory?synthetic=1", 200, (("Accept", "application/json"),),
    (("Content-Type", "application/json"),), b"", _RESPONSE, 0, len(_RESPONSE),
)
_NOTE = Annotation("  Synthetic note żółć 🧪\n<review> & details  ", True)
_PASSPHRASE = "  Synthetic unlock żółć 🧪  "
_LARGE_REQUEST = b'{"fixture":"large-live-request","padding":"' + b"q" * 9216 + b'"}'
_LARGE_RESPONSE = b'{"fixture":"large-live-response","padding":"' + b"r" * 9216 + b'"}'


class _LargeCaptureOrigin(SyntheticOrigin):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != REQUEST_PATH or length != len(_LARGE_REQUEST) or self.rfile.read(length) != _LARGE_REQUEST:
            self.send_error(400)
            return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(_LARGE_RESPONSE)))
        self.end_headers()
        self.wfile.write(_LARGE_RESPONSE)


@contextmanager
def _serve_large_capture_origin():
    with NumericHTTPServer(("127.0.0.1", 0), _LargeCaptureOrigin) as origin:
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{origin.server_port}"
        finally:
            origin.shutdown()
            worker.join()


def _request_large_capture(port: int, origin: str, marker: str) -> None:
    with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        client.request("POST", f"{origin}{REQUEST_PATH}", _LARGE_REQUEST,
                       {"Content-Type": "application/json", "X-Fixture": marker})
        with client.getresponse() as response:
            assert (response.status, response.read()) == (201, _LARGE_RESPONSE)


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
        self.js("document.querySelector('#project-menu-toggle').click()")
        self.wait_js("document.querySelector('#project-menu').open", "open project menu")
        action = "#new-project" if create else "#open-project"
        self.wait_js(f"document.querySelector({json.dumps(action)}).getClientRects().length > 0", "visible project action")
        self.click(action)
        dialog = self.wait(
            lambda: next((window for window in self._dialogs() if window.get_name() == "project-chooser"), None),
            "native project chooser",
        )
        assert isinstance(dialog, Gtk.FileChooserDialog)
        assert dialog.get_action() == (Gtk.FileChooserAction.SAVE if create else Gtk.FileChooserAction.OPEN)
        if path is None:
            dialog.response(Gtk.ResponseType.CANCEL)
            self.wait_js("!document.querySelector('#open-project').disabled", "canceled project selection")
            assert self.js("!document.querySelector('#project-menu').open")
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

    def scroll_history_older(self) -> None:
        self.js("""(() => {
            const history = document.querySelector('#history-scroll');
            history.scrollTop = history.scrollHeight;
            history.dispatchEvent(new Event('scroll'));
            return true;
        })()""")

    def inspect(self, exchange_id: int) -> None:
        self.search("inventory")
        selector = f'#history-rows tr[data-row-id="{exchange_id}"] .row-button'
        self.wait_js(f"document.querySelectorAll('#history-rows tr').length === 1 && "
                     f"!!document.querySelector({json.dumps(selector)})", "filtered exchange")
        self.click(selector)
        self.wait_js("""document.querySelector('#response-message').textContent.includes('"fixture": "inventory"')
                     && !document.querySelector('#annotation-editor').hidden""",
                     "rendered response and annotation editor")

    def search(self, query: str) -> None:
        self.js(f"""(() => {{
            const field = document.querySelector('#search');
            field.value = {json.dumps(query)};
            field.dispatchEvent(new Event('input', {{ bubbles: true }}));
            field.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true }}));
        }})()""")

    def annotate(self) -> None:
        self.click("#details-notes-view")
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
        self.click("#details-notes-view")
        self.wait_js(
            f"document.querySelector('#annotation-note').value === {json.dumps(_NOTE.note)} && "
            "document.querySelector('#annotation-bookmarked').checked && "
            "!document.querySelector('#details-notes').hidden",
            "saved note and bookmark read back in the workspace",
        )

    def run_comparison(self, folder: Path) -> None:
        self.desktop.window.resize(720, 480)
        self.wait_js("innerWidth === 720", "minimum-width comparison workspace")
        for suffix, password in ((".wiresift", None), (".wiresiftx", _PASSPHRASE)):
            path = folder / f"Compare saved exchanges{suffix}"
            selected = replace(_EXCHANGE, url="http://127.0.0.1/comparison/selected", status=201)
            reference = replace(
                _EXCHANGE, url="http://127.0.0.1/comparison/reference", response_preview=b"\x00\xffref", response_bytes=9,
            )
            long_target = "http://127.0.0.1/clipped-summary/" + "x" * 1200
            with closing(Project(path, password=password)) as project:
                selected_id = project.append(selected)
                project.append_http_batch([
                    replace(_EXCHANGE, url=f"http://127.0.0.1/comparison/{index}") for index in range(73)
                ])
                reference_id = project.append(reference)
                clipped_ids = [project.append(replace(_EXCHANGE, url=long_target + suffix)) for suffix in ("a", "b")]
            files = set(folder.iterdir())
            before = path.read_bytes()
            self.choose(path, passphrase=password)
            self.wait_project(path, 50)
            self.search("comparison")
            self.wait_js("!document.querySelector('#compare-set-baseline').disabled", "loaded comparison baseline")
            self.click("#compare-set-baseline")
            self.wait_js(f"document.querySelector('#compare-baseline').textContent.includes('{reference_id}')",
                         "announced baseline")
            assert self.js("document.querySelector('#older').hidden && document.querySelector('#newer').hidden")
            self.scroll_history_older()
            self.wait_project(path, 75)
            selected_button = f'#history-rows tr[data-row-id="{selected_id}"] .row-button'
            self.click(selected_button)
            self.wait_js("!document.querySelector('#compare-open').disabled", "loaded selected comparison exchange")
            history = self.js("""(() => {
                const table = document.querySelector('#history-scroll');
                table.scrollTop = table.scrollHeight;
                return table.scrollTop;
            })()""")
            assert history > 0
            assert self.js(f"""(() => {{
                const row = document.querySelector({json.dumps(selected_button)});
                row.focus({{ preventScroll: true }});
                return document.activeElement === row;
            }})()""")

            self.js("""(() => {
                document.querySelector('#compare-open').click();
                document.querySelector('#compare-back').dispatchEvent(new KeyboardEvent(
                    'keydown', { key: 'Escape', bubbles: true }));
            })()""")
            self.wait_js("document.querySelector('#comparison-panel').hidden", "cancelled comparison read")
            self.click("#compare-open")
            self.wait_js("""!document.querySelector('#comparison-pair').hidden &&
                         document.querySelector('#baseline-message').textContent.includes('/comparison/reference') &&
                         document.querySelector('#selected-message').textContent.includes('/comparison/selected')""",
                         "both saved requests in the comparison workspace")
            assert self.js("document.querySelector('#workspace-body').hidden && "
                           "document.activeElement.id === 'compare-back'")
            if password is None:
                self.click("#workspace-settings")
                self.wait_js("""!document.querySelector('#proxy-settings-panel').hidden &&
                             document.querySelector('#comparison-panel').hidden &&
                             document.querySelector('#workspace-settings').getAttribute('aria-current') === 'page' &&
                             document.querySelector('#settings-back').dataset.i18n === 'settingsBackHistory'""",
                             "global Settings replaces comparison in the same window")
                self.click("#settings-back")
                self.wait_js(f"""document.querySelector('#proxy-settings-panel').hidden &&
                             document.querySelector('#comparison-panel').hidden &&
                             document.querySelector('#workspace-proxy').getAttribute('aria-current') === 'page' &&
                             document.querySelector('#search').value === 'comparison' &&
                             document.querySelector('#history-scroll').scrollTop === {history} &&
                             !document.querySelector('#compare-open').disabled &&
                             document.activeElement === document.querySelector({json.dumps(selected_button)})""",
                             "global Settings restores comparison history, baseline and row focus")
                self.click("#compare-open")
                self.wait_js("!document.querySelector('#comparison-pair').hidden", "reopened comparison after Settings")
            self.click('[data-comparison-side="response"]')
            self.click('[data-comparison-mode="hex"]')
            assert self.js("""document.querySelector('#baseline-message').textContent.includes('00 ff 72 65 66') &&
                           document.querySelector('#selected-message').textContent.startsWith('HTTP 201') &&
                           !document.querySelector('#baseline-notice').hidden &&
                           document.querySelector('#selected-notice').hidden""")
            assert self.js("""(() => {
                const locale = document.querySelector('#locale');
                const original = locale.value;
                const set = value => {
                    locale.value = value;
                    locale.dispatchEvent(new Event('change', { bubbles: true }));
                };
                try {
                    return [...locale.options].every(({ value }) => {
                        set(value);
                        return document.querySelector('#workspace-title').textContent ===
                            window.wiresiftLocales[value].compareTitle &&
                            document.querySelector('#comparison-status').textContent ===
                            window.wiresiftLocales[value].compareDifferentPreview &&
                            document.querySelector('#comparison-pair').scrollWidth <= innerWidth;
                    });
                } finally {
                    set(original);
                }
            })()""")
            self.click("#compare-back")
            assert self.js(f"""document.querySelector('#comparison-panel').hidden &&
                            document.querySelector('#search').value === 'comparison' &&
                            document.querySelector('#history-scroll').scrollTop === {history} &&
                            document.querySelector('#newer').hidden &&
                            document.activeElement === document.querySelector({json.dumps(selected_button)})""")
            self.search("clipped-summary")
            self.wait_project(path, 2)
            self.wait_js("!document.querySelector('#compare-set-baseline').disabled", "first clipped request preview")
            self.click("#compare-set-baseline")
            self.click(f'#history-rows tr[data-row-id="{clipped_ids[0]}"] .row-button')
            self.wait_js("!document.querySelector('#compare-open').disabled", "second clipped request preview")
            self.click("#compare-open")
            self.wait_js("""!document.querySelector('#comparison-pair').hidden &&
                         document.querySelector('#comparison-status').textContent ===
                           window.wiresiftLocales[document.querySelector('#locale').value].compareIncomplete &&
                         !document.querySelector('#baseline-notice').hidden &&
                         !document.querySelector('#selected-notice').hidden""", "identical clipped requests are incomplete")
            self.click('[data-comparison-mode="hex"]')
            assert self.js("""document.querySelector('#comparison-status').textContent ===
                           window.wiresiftLocales[document.querySelector('#locale').value].compareIncomplete""")
            self.click("#compare-back")
            self.choose(path, passphrase=password)
            self.wait_project(path, 50)
            assert self.js("document.querySelector('#compare-baseline').hidden && "
                           "document.querySelector('#compare-open').disabled")
            assert path.read_bytes() == before and set(folder.iterdir()) == files
        self.desktop.window.resize(1200, 780)

    def check_narrow_details(self) -> None:
        self.desktop.window.resize(720, 480)
        self.wait_js("innerWidth === 720", "minimum-width workspace")
        assert self.js("""(() => {
            const locale = document.querySelector('#locale');
            const initialLocale = locale.value;
            const button = document.querySelector('#details-toggle');
            const panel = document.querySelector('#response-panel');
            const handles = ['#resource-divider', '#work-area > .splitter', '#message-area > .splitter', '#message-pair > .splitter'];
            const size = document.querySelector('#response-size');
            const previousSize = size.textContent;
            const key = value => new KeyboardEvent('keydown', { key: value, bubbles: true });
            const setLocale = value => {
                locale.value = value;
                locale.dispatchEvent(new Event('change', { bubbles: true }));
            };
            document.querySelector('#workspace-target').click();
            try {
                for (const language of [...locale.options].map(option => option.value)) {
                    setLocale(language);
                    size.textContent = '1024 bytes';
                    for (const side of ['Home', 'End']) {
                        for (const handle of handles) document.querySelector(handle).dispatchEvent(key(side));
                        const rect = button.getBoundingClientRect();
                        const bounds = panel.getBoundingClientRect();
                        if (!rect.width || rect.left < bounds.left || rect.right > bounds.right ||
                            rect.top < bounds.top || rect.bottom > bounds.bottom) return false;
                    }
                }
                return true;
            } finally {
                size.textContent = previousSize;
                setLocale(initialLocale);
                for (const handle of handles) document.querySelector(handle).dispatchEvent(key('Home'));
                document.querySelector('#workspace-proxy').click();
            }
        })()"""), "Response Details must remain visible for every locale and splitter extreme"
        self.desktop.window.resize(1200, 780)

    def run(self, folder: Path) -> None:
        self.wait(lambda: self.loaded and self.desktop.web_view.get_mapped(), "mapped GTK WebKit workspace")
        assert self.js("location.href === 'wiresift://desktop/index.html'")
        assert self.js("typeof window.webkit?.messageHandlers?.wiresift?.postMessage === 'function'")
        assert self.js("typeof window.wiresiftLocales === 'object' && !!document.querySelector('#status-text').textContent"), (
            "The bundled workspace scripts did not initialize"
        )
        assert self.js("document.querySelector('#response-panel').contains(document.querySelector('#details-toggle'))")
        assert self.js("""(() => {
            const toggle = document.querySelector('#project-menu-toggle');
            toggle.click();
            const open = document.querySelector('#open-project');
            open.focus();
            if (document.activeElement !== open) return false;
            open.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            return true;
        })()""")
        self.wait_js("!document.querySelector('#project-menu').open && document.activeElement.id === 'project-menu-toggle'",
                     "Escape closes the project menu and restores focus")
        self.check_narrow_details()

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
            if password is None:
                self.check_global_settings_from_target()

    def check_global_settings_from_target(self) -> None:
        self.click("#workspace-target")
        self.wait_js("!document.querySelector('#resource-search').disabled", "loaded Target before Settings")
        assert self.js("""(() => {
            const search = document.querySelector('#resource-search');
            search.value = 'inventory';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            search.focus();
            return document.activeElement === search;
        })()""")
        self.wait_js("""!!document.querySelector('#resource-tree [aria-selected=true]') &&
                     !!document.querySelector('#history-rows tr[data-selected=true]')""",
                     "filtered Target resource and exchange before Settings")
        target_selection = """[document.querySelector('#resource-search').value,
                             document.querySelector('#resource-tree [aria-selected=true]').dataset.resourceKey,
                             document.querySelector('#history-rows tr[data-selected=true]').dataset.rowId]"""
        before = self.js(target_selection)
        self.click("#workspace-settings")
        self.wait_js("""!document.querySelector('#settings-appearance').closest('[hidden]') &&
                     document.querySelector('#workspace-settings').getAttribute('aria-current') === 'page' &&
                     document.querySelector('#settings-back').dataset.i18n === 'settingsBackTarget' &&
                     document.querySelector('#workspace-body').hidden && document.activeElement.id === 'settings-theme'""",
                     "Target opens same-window global Settings and Appearance focus")
        self.js("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))")
        self.wait_js("""document.querySelector('#proxy-settings-panel').hidden &&
                     document.querySelector('#workspace-target').getAttribute('aria-current') === 'page' &&
                     !document.querySelector('#workspace-body').hidden &&
                     document.activeElement.id === 'resource-search'""",
                     "Escape restores the Target filter focus")
        assert self.js(target_selection) == before
        self.click("#workspace-proxy")

    def history_selection(self):
        return self.js("""[document.querySelector('#search').value,
                         document.querySelector('#history-rows tr[data-selected=true]')?.dataset.rowId]""")

    def check_proxy_settings(self) -> None:
        history_before = self.history_selection()
        self.desktop.window.resize(720, 480)
        self.wait_js("innerWidth === 720", "minimum-width Proxy settings")
        self.click("#proxy-settings-toggle")
        self.wait_js("""(() => {
            const nav = document.querySelector('#settings-nav').getBoundingClientRect();
            const page = document.querySelector('#settings-listeners').getBoundingClientRect();
            return nav.width > 0 && nav.right <= page.left && page.right <= innerWidth &&
                document.querySelector('#settings-listeners-nav').getAttribute('aria-current') === 'page' &&
                document.querySelectorAll('#proxy-listeners tbody tr').length === 1 &&
                document.querySelector('#history-controls').hidden;
        })()""", "listener table beside the category navigation")
        assert self.js("""(() => {
            const locale = document.querySelector('#locale');
            const initial = locale.value;
            const set = (value) => {
                locale.value = value;
                locale.dispatchEvent(new Event('change', { bubbles: true }));
            };
            const controls = ['#settings-listeners-nav', '#settings-appearance-nav', '#capture-host', '#capture-port'];
            try {
                return [...locale.options].every(({ value }) => {
                    set(value);
                    return controls.every(selector => {
                        const bounds = document.querySelector(selector).getBoundingClientRect();
                        return bounds.width > 0 && bounds.left >= 0 && bounds.right <= innerWidth;
                    });
                });
            } finally { set(initial); }
        })()"""), "Settings controls fit the minimum width in every locale"
        self.click("#capture-edit")
        self.wait_js("document.querySelector('#capture-editor').hidden", "collapsed inline listener editor")
        self.click("#capture-edit")
        self.wait_js("""!document.querySelector('#capture-editor').hidden &&
                     document.querySelector('#capture-edit').getAttribute('aria-expanded') === 'true'""",
                     "expanded inline listener editor")
        self.js("""(() => {
            const port = document.querySelector('#capture-port');
            port.value = '65536';
            port.dispatchEvent(new Event('input', { bubbles: true }));
        })()""")
        self.click("#capture-edit")
        self.wait_js("""document.activeElement.id === 'capture-port' &&
                     document.querySelector('#capture-port').getAttribute('aria-invalid') === 'true' &&
                     !document.querySelector('#capture-port-error').hidden""",
                     "invalid listener port stays in the editor and receives focus")
        self.js("""(() => {
            const port = document.querySelector('#capture-port');
            port.value = '49163';
            port.dispatchEvent(new Event('input', { bubbles: true }));
        })()""")
        self.click("#capture-edit")
        self.wait_js("""document.querySelector('#capture-editor').hidden &&
                     document.querySelector('#listener-port').textContent === '49163'""",
                     "the listener row shows the corrected port after Done")
        self.click("#settings-appearance-nav")
        self.wait_js("""!document.querySelector('#settings-appearance').hidden &&
                     document.querySelector('#settings-listeners').hidden &&
                     document.querySelector('#settings-appearance-nav').getAttribute('aria-current') === 'page'""",
                     "Appearance category replaces the listener panel")
        assert self.js("""(() => {
            const menu = document.querySelector('#settings-theme');
            const initial = menu.value;
            const set = (value) => {
                menu.value = value;
                menu.dispatchEvent(new Event('change', { bubbles: true }));
            };
            const next = initial === 'light' ? 'graphite' : 'light';
            try {
                set(next);
                return document.body.dataset.theme === next && document.querySelector('#theme').value === next;
            } finally { set(initial); }
        })()"""), "Appearance applies and synchronizes the real theme preference"
        assert self.js("""(() => {
            const theme = document.querySelector('#settings-theme');
            theme.focus();
            if (document.activeElement !== theme) return false;
            theme.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            return true;
        })()""")
        self.wait_js("""document.querySelector('#proxy-settings-panel').hidden &&
                     !document.querySelector('#history-controls').hidden &&
                     document.activeElement.id === 'proxy-settings-toggle'""",
                     "Escape returns to filtered history and restores toggle focus")
        assert self.history_selection() == history_before
        self.desktop.window.resize(1200, 780)

    def check_running_proxy_settings(self, port: int) -> None:
        history_before = self.history_selection()
        self.click("#proxy-settings-toggle")
        self.wait_js(f"""!document.querySelector('#settings-listeners').hidden &&
                     document.querySelector('#listener-endpoint').textContent.trim() === '127.0.0.1:{port}' &&
                     document.querySelector('#listener-endpoint').getClientRects().length > 0 &&
                     document.querySelector('#listener-state').dataset.state === 'running' &&
                     document.querySelector('#capture-status').dataset.state === 'running' &&
                     ['#capture-host', '#capture-port', '#capture-edit'].every(
                         selector => document.querySelector(selector).disabled
                     ) &&
                     document.querySelector('#capture-port').getClientRects().length > 0 &&
                     !document.querySelector('#capture-settings-locked').hidden""",
                     "the real listening endpoint and read-only configuration are visible during capture")
        self.click("#proxy-settings-toggle")
        self.wait_js("""document.querySelector('#proxy-settings-panel').hidden &&
                     !document.querySelector('#capture-stop').disabled""", "return to running capture controls")
        assert self.history_selection() == history_before
        self.js("document.querySelector('#capture-stop').focus()")
        self.click("#workspace-settings")
        self.wait_js(f"""document.querySelector('#workspace-settings').getAttribute('aria-current') === 'page' &&
                     !document.querySelector('#settings-listeners').closest('[hidden]') &&
                     document.querySelector('#listener-endpoint').textContent.trim() === '127.0.0.1:{port}' &&
                     document.querySelector('#capture-edit').disabled""",
                     "global Settings exposes the same read-only running listener")
        self.click("#settings-back")
        self.wait_js("""document.querySelector('#proxy-settings-panel').hidden &&
                     document.querySelector('#capture-status').dataset.state === 'running' &&
                     document.activeElement.id === 'capture-stop'""", "global Settings restores active capture focus")
        assert self.history_selection() == history_before

    def start_capture(self) -> int:
        assert self.js("window.wiresiftCapabilities?.capture === true")
        assert self.js("!document.querySelector('#capture-controls').hidden")
        history_before = self.history_selection()
        self.click("#proxy-settings-toggle")
        self.wait_js("!document.querySelector('#proxy-settings-panel').hidden && "
                     "document.querySelector('#capture-host').getClientRects().length > 0 && "
                     "document.querySelector('#capture-port').getClientRects().length > 0", "visible listener settings")
        self.js("""(() => {
            document.querySelector('#capture-host').value = '127.0.0.1';
            document.querySelector('#capture-port').value = '0';
        })()""")
        self.click("#proxy-settings-toggle")
        self.wait_js("document.querySelector('#proxy-settings-panel').hidden", "return to HTTP history")
        assert self.history_selection() == history_before
        self.click("#capture-start")
        self.wait_js("['running', 'error'].includes(document.querySelector('#capture-status').dataset.state)",
                     "Rust capture start result")
        assert self.js("document.querySelector('#capture-status').dataset.state") == "running", self.js(
            "document.querySelector('#capture-error').textContent || document.querySelector('#status-text').textContent",
        )
        address = self.js("document.querySelector('#capture-address').textContent")
        host, port = address.split(":")
        assert host == "127.0.0.1" and 1 <= int(port) <= 65535
        assert self.js("""!document.querySelector('#search').disabled &&
                       ['#open-project', '#new-project'].every(selector => document.querySelector(selector).disabled) &&
                       ['#workspace-target', '#workspace-proxy'].every(selector => !document.querySelector(selector).disabled)""")
        return int(port)

    def wait_saved(self, count: int) -> None:
        self.wait_js(f"""(() => {{
            const copy = window.wiresiftLocales[document.querySelector('#locale').value].captureCounts;
            const expected = copy.replace('{{saved}}', '{count}').replace('{{skipped}}', '0').replace('{{failed}}', '0');
            return document.querySelector('#capture-counts').textContent === expected;
        }})()""", f"{count} committed exchanges without drops or failures")

    def wait_capture_closed(self, path: Path, port: int) -> None:
        def closed():
            with socket.socket() as client:
                client.settimeout(0.2)
                if client.connect_ex(("127.0.0.1", port)) != errno.ECONNREFUSED:
                    return False
            try:
                return closed_project_signature(path)
            except ProjectBusyError:
                return False

        self.wait(closed, "released Rust listener and settled project")

    def verify_capture(
        self, path: Path, expected: tuple[tuple[str, str, bytes, bytes], ...], *, password: str | None = None,
    ) -> str:
        with closing(Project(path, create=False, read_only=True, password=password)) as project:
            rows = project.history(REQUEST_PATH)
            assert len(rows) == len(expected)
            for row, (origin, marker, request_body, response_body) in zip(reversed(rows), expected, strict=True):
                assert (row.method, row.status, row.url) == ("POST", 201, origin + REQUEST_PATH)
                exchange = project.get(row.id)
                assert exchange is not None
                assert (exchange.request_preview, exchange.response_preview) == (request_body, response_body)
                assert ("x-fixture", marker) in tuple((name.lower(), value) for name, value in exchange.request_headers)
        return str(rows[0].id)

    def check_history_scrolling(self, folder: Path) -> None:
        path = folder / "Continuous history.wiresift"
        with closing(Project(path)) as project:
            project.append_http_batch([
                replace(_EXCHANGE, url=f"http://fixture.invalid/scroll/{number}") for number in range(1, 306)
            ])
        self.choose(path)
        self.wait_project(path, 50)
        assert self.js("document.querySelector('#older').hidden && document.querySelector('#newer').hidden")
        assert self.js("document.querySelector('#page-count').textContent === ''")
        self.js("""(() => {
            const last = document.querySelector('#history-rows tr:last-child .row-button');
            last.focus();
            last.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
            return true;
        })()""")
        self.wait_js("document.querySelector('#history-rows tr[data-selected=true]')?.dataset.rowId === '255'",
                     "keyboard movement across loaded history rows")

        def bounds():
            return self.js("""(() => {
                const rows = [...document.querySelectorAll('#history-rows tr[data-row-id]')];
                return [rows[0]?.dataset.rowId, rows.at(-1)?.dataset.rowId, rows.length];
            })()""")

        maximum = 0
        for _ in range(10):
            first, last, count = bounds()
            maximum = max(maximum, count)
            if last == "1":
                break
            self.scroll_history_older()
            self.wait(lambda: bounds()[1] != last, "older history rows while scrolling")
        else:
            raise AssertionError("The oldest captured request was not reachable by scrolling")
        assert maximum <= 200
        self.click('#history-rows tr[data-row-id="1"] .row-button')
        self.wait_js("document.querySelector('#request-message').textContent.includes('/scroll/1')", "oldest request details")

        for _ in range(10):
            first, last, count = bounds()
            maximum = max(maximum, count)
            if first == "305":
                break
            self.js("""(() => {
                const history = document.querySelector('#history-scroll');
                history.scrollTop = 0;
                history.dispatchEvent(new Event('scroll'));
                return true;
            })()""")
            self.wait(lambda: bounds()[0] != first, "newer history rows while scrolling back")
        else:
            raise AssertionError("The newest captured request was not reachable by reverse scrolling")
        assert maximum <= 200
        assert self.js("document.querySelector('#request-message').textContent.includes('/scroll/1')")

    def check_live_paging(self, folder: Path) -> None:
        path = folder / "Paged capture.wiresift"
        with closing(Project(path)) as project:
            project.append_http_batch((_EXCHANGE,) * 51)

        self.choose(path)
        self.wait_project(path, 50)
        with serve_origin() as origin:
            port = self.start_capture()
            self.scroll_history_older()
            self.wait_project(path, 51)
            self.click('#history-rows tr[data-row-id="1"] .row-button')
            assert self.history_selection() == ["", "1"]

            marker = "capture-while-viewing-older"
            assert request_through_proxy(port, origin, fixture=marker) == (201, RESPONSE_BODY)
            self.wait_saved(1)
            assert self.js("!document.querySelector('#show-latest-history')")
            assert self.js("document.querySelector('#show-latest-resources').hidden")
            assert self.history_selection() == ["", "1"]
            assert self.js("document.querySelector('#history-rows tr').dataset.rowId === '51'")
            self.js("""(() => {
                const history = document.querySelector('#history-scroll');
                history.scrollTop = 0;
                history.dispatchEvent(new Event('scroll'));
                return true;
            })()""")
            self.wait_js(
                "document.querySelector('#history-rows tr').dataset.rowId === '52' && "
                "document.querySelector('#history-scroll').scrollTop === 0",
                "latest history entries loaded automatically on return to the top",
            )
            assert self.history_selection() == ["", "1"]
            self.wait_js("document.querySelector('#request-message').textContent.includes('/inventory')",
                         "older selection and inspector remain available after live catch-up")

            def defer_live_search(client, selection, fields):
                if fields["action"] == "history" and fields["query"] == REQUEST_PATH:
                    return {"ok": False, "error": "busy"}, True
                return _run_capture(client, selection, fields)

            with patch("wiresift.linux_html._run_capture", side_effect=defer_live_search):
                self.search(REQUEST_PATH)
                self.wait_js(
                    """document.querySelector('#status-text').textContent ===
                    window.wiresiftLocales[document.querySelector('#locale').value].captureSearchBusy""",
                    "live history search is deferred",
                )
            selection = self.history_selection()
            assert selection == [REQUEST_PATH, "1"], f"Deferred search changed the selected row: {selection!r}"
            visible_rows = self.js("document.querySelectorAll('#history-rows tr').length")
            assert visible_rows == 52, f"Deferred search changed the visible history window: {visible_rows}"
            self.click('#history-rows tr[data-row-id="51"] .row-button')
            self.wait_js(
                """document.querySelector('#history-rows tr[data-selected=true]').dataset.rowId === '51' &&
                document.querySelector('#status-text').textContent ===
                window.wiresiftLocales[document.querySelector('#locale').value].captureSearchBusy""",
                "deferred filter notice survives inspection of an older exchange",
            )

            def delay_stop(client, selection, fields):
                if fields["action"] == "captureStop":
                    sleep(0.25)
                return _run_capture(client, selection, fields)

            with patch("wiresift.linux_html._run_capture", side_effect=delay_stop):
                self.js("""(() => {
                    const search = document.querySelector('#search');
                    search.value = "inventory-check";
                    search.dispatchEvent(new Event('input'));
                    document.querySelector('#capture-stop').click();
                })()""")
                self.wait_js("document.querySelector('#capture-status').dataset.state === 'stopped'", "slow Stop completed")
            self.wait_capture_closed(path, port)
            self.wait_project(path, 1)
            assert self.history_selection() == ["inventory-check", "52"]
            self.verify_capture(path, ((origin, marker, REQUEST_BODY, RESPONSE_BODY),))

    def run_capture(self, folder: Path, *, include_encrypted: bool = True) -> None:
        for password in ((None, _PASSPHRASE) if include_encrypted else (None,)):
            encrypted = password is not None
            path = folder / ("Encrypted capture.wiresiftx" if encrypted else "New capture.wiresift")
            initial_id = None
            if encrypted:
                with closing(Project(path, password=password)) as project:
                    initial_id = str(project.append(_EXCHANGE))
            self.choose(path, create=not encrypted, passphrase=password)
            self.wait_project(path, int(encrypted))
            if initial_id is not None:
                self.inspect(int(initial_id))
                self.check_proxy_settings()

            with serve_origin() as first, _serve_large_capture_origin() as second:
                fixtures = (
                    (first, "capture-one", REQUEST_BODY, RESPONSE_BODY),
                    (second, "capture-two", _LARGE_REQUEST, _LARGE_RESPONSE),
                )
                port = self.start_capture()
                assert request_through_proxy(port, first, fixture="capture-one") == (201, RESPONSE_BODY)
                self.wait_saved(1)
                self.wait_project(path, 1 + int(encrypted))
                if encrypted:
                    assert self.history_selection() == ["inventory", initial_id]
                else:
                    self.check_running_proxy_settings(port)

                self.search("synthetic-live-no-match")
                self.wait_project(path, 0)
                self.search("inventory")
                self.wait_project(path, 1 + int(encrypted))
                first_id = self.js("document.querySelector('#history-rows tr').dataset.rowId")
                first_row = f'#history-rows tr[data-row-id="{first_id}"] .row-button'
                self.click(first_row)
                self.wait_js("document.querySelector('#request-message').textContent.includes('capture-one')",
                             "first live request available before Stop")
                self.js(f"document.querySelector({json.dumps(first_row)}).focus()")
                assert self.js(f"document.activeElement.matches({json.dumps(first_row)})")
                selection = self.history_selection()
                assert selection == ["inventory", first_id]

                _request_large_capture(port, second, "capture-two")
                self.wait_saved(2)
                self.wait_project(path, len(fixtures) + int(encrypted))
                captured_id = self.js("document.querySelector('#history-rows tr').dataset.rowId")
                assert captured_id != first_id
                assert self.history_selection() == selection
                assert self.js(f"document.activeElement.matches({json.dumps(first_row)})")
                assert self.js("document.querySelector('#request-message').textContent.includes('capture-one')")

                row = f'#history-rows tr[data-row-id="{captured_id}"] .row-button'
                self.click(row)
                large_exchange = """document.querySelector('#request-message').textContent.includes('capture-two') &&
                    document.querySelector('#request-message').textContent.includes('large-live-request') &&
                    document.querySelector('#request-message').textContent.includes('q'.repeat(9216)) &&
                    document.querySelector('#response-message').textContent.includes('large-live-response') &&
                    document.querySelector('#response-message').textContent.includes('r'.repeat(9216))"""
                self.wait_js(f"document.querySelector('#capture-status').dataset.state === 'running' && {large_exchange}",
                             "large request and response shown while the listener is still running")
                assert self.history_selection() == ["inventory", captured_id]
                assert self.js("""document.querySelector('#annotation-note').readOnly &&
                               document.querySelector('#annotation-bookmarked').disabled &&
                               document.querySelector('#annotation-save').disabled""")

                self.click("#workspace-target")
                self.wait_js("""document.querySelector('#workspace-target').getAttribute('aria-current') === 'page' &&
                    [...document.querySelectorAll('#resource-tree button[data-resource-kind="origin"]')]
                        .some(button => button.dataset.resourceLabel.includes('127.0.0.1:'))""", "live Target site map")
                self.click("#workspace-proxy")
                self.wait_js(large_exchange, "return to the selected exchange during live capture")
                assert self.history_selection() == ["inventory", captured_id]

                self.click("#capture-stop")
                self.wait_js("document.querySelector('#capture-status').dataset.state === 'stopped'", "capture stopped")
                self.wait_capture_closed(path, port)
                self.wait_project(path, len(fixtures) + int(encrypted))
                self.wait_js("""['#new-project', '#open-project', '#workspace-target', '#annotation-bookmarked'].every(
                             selector => !document.querySelector(selector).disabled) &&
                             !document.querySelector('#annotation-note').readOnly""", "closed project controls")
                assert self.history_selection() == ["inventory", captured_id]
                self.wait_js(large_exchange, "selected live exchange retained in the closed project")
                assert self.verify_capture(path, fixtures, password=password) == captured_id
                if encrypted:
                    data = path.read_bytes()
                    assert RESPONSE_BODY not in data and b"large-live-response" not in data

            self.choose(path, passphrase=password)
            self.wait_project(path, len(fixtures) + int(encrypted))
            self.click(row)
            self.wait_js(large_exchange, "the captured exchange is present after a fresh project open")

        self.check_history_scrolling(folder)
        self.check_live_paging(folder)

        shutdown = folder / "Close while capturing.wiresift"
        self.choose(shutdown, create=True)
        self.wait_project(shutdown, 0)
        with serve_origin() as origin:
            port = self.start_capture()
            marker = "capture-before-window-close"
            assert request_through_proxy(port, origin, fixture=marker) == (201, RESPONSE_BODY)
            self.wait_saved(1)
            self.desktop.window.close()
            self.wait_capture_closed(shutdown, port)
            self.verify_capture(shutdown, ((origin, marker, REQUEST_BODY, RESPONSE_BODY),))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", action="store_true", help="also exercise the installed Rust capture companion")
    parser.add_argument("--capture-only", action="store_true", help="run the focused live capture flow")
    parser.add_argument("--plain-only", action="store_true", help="skip encrypted projects when SQLCipher is not installed")
    args = parser.parse_args()
    if args.capture_only and not args.capture:
        parser.error("--capture-only requires --capture")
    if args.plain_only and not args.capture_only:
        parser.error("--plain-only requires --capture-only")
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
                if args.capture_only:
                    smoke.wait(lambda: smoke.loaded and desktop.web_view.get_mapped(), "mapped GTK WebKit workspace")
                else:
                    smoke.run(projects)
                    smoke.run_comparison(projects)
                if args.capture:
                    smoke.run_capture(projects, include_encrypted=not args.plain_only)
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
    project_types = "plain" if args.plain_only else "plain and encrypted"
    if not args.capture_only:
        print(f"GTK/WebKit created a project and verified annotations and read-only comparison in {project_types} fixtures.")
    if args.capture:
        print(f"GTK/WebKit inspected live loopback exchanges in {project_types} projects, reopened them, and released capture on close.")


if __name__ == "__main__":
    main()
