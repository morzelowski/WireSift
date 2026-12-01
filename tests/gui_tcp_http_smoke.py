"""Find recorded HTTP messages from an archived TCP SYN and return to it."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import font, ttk
from unittest.mock import patch

from tests.gui_http_tcp_smoke import _check_acceptance_time, _request, _write_capture
from tests.gui_packet_smoke import _import_capture, _open_packet_browser, _select_capture
from tests.gui_smoke import Desktop, run_phase
from tests.http_fixture import REQUEST_BODY, RESPONSE_BODY, serve_origin
from wiresift.l10n import LANGUAGES
from wiresift.project import Project


def _select_frame(desktop: Desktop, browser, number: str) -> None:
    tree = browser.packet_tree
    browser.window.focus_force()
    tree.focus_set()
    tree.selection_set(number)
    tree.focus(number)
    desktop.until(lambda: desktop.root.focus_get() is tree, "packet table keyboard focus")
    desktop.root.update()


def _packet_view(browser) -> tuple:
    return (
        browser.source_tree.selection(), browser.source_tree.get_children(),
        browser.packet_tree.selection(), browser.packet_tree.get_children(), tuple(browser._packet_cursors),
        browser.search.get(), browser._pair_view,
        browser._summary.cget("text"), browser.details.get("1.0", "end-1c"),
    )


def _complete_import(project: Path, capture: Path, browser, name: str) -> str:
    alternate = capture.with_name(name)
    alternate.write_bytes(capture.read_bytes())
    with closing(Project(project, create=False)) as writer:
        imported = writer.packet_archive.import_capture(alternate)
    browser.refresh(source_id=imported.source_id)
    return str(imported.source_id)


def _check_toolbar_at_minimum(desktop: Desktop, browser) -> None:
    app, window = desktop.app, browser.window
    original_language, original_geometry = app.language, window.geometry()
    width, height = window.minsize()
    window.geometry(f"{width}x{height}")
    desktop.until(lambda: (window.winfo_width(), window.winfo_height()) == (width, height),
                  "minimum Packet Captures geometry")
    for language in LANGUAGES:
        app._language.set(language)
        app._translate()
        desktop.root.update_idletasks()
        for button in (browser.import_button, browser._find_exchange, browser._stream_button, browser._close_button):
            name = button.cget("text")
            assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth(), (language, name)
            x = button.winfo_rootx() - window.winfo_rootx()
            y = button.winfo_rooty() - window.winfo_rooty()
            assert 0 <= x and x + button.winfo_width() <= width, (language, name)
            assert 0 <= y and y + button.winfo_height() <= height, (language, name)
    window.geometry(original_geometry)
    app._language.set(original_language)
    app._translate()


def _check_inspector(desktop: Desktop, browser, exchange_id: str, request: bytes, response: bytes, before: tuple) -> None:
    app = desktop.app
    inspector = browser.window.nametowidget("message_inspector")
    desktop.until(inspector.winfo_viewable, "visible HTTP inspector opened from the selected SYN")
    context = inspector.nametowidget("content.packet_context")
    assert context.cget("text") == app.tr("tcp_http_context", id=exchange_id, frame="2")
    messages = inspector.nametowidget("content.messages")
    for direction, expected in (("request", request), ("response", response)):
        page = messages.nametowidget(direction)
        messages.select(page)
        body = page.nametowidget("panes.body.content")
        desktop.until(body.winfo_viewable, f"visible stored HTTP {direction}")
        assert body.cget("state") == "disabled" and body.get("1.0", "end-1c") == expected.decode()

    back = inspector.nametowidget("content.close")
    assert back.cget("text") == app.tr("tcp_http_back")
    back.invoke()
    tree = browser.packet_tree
    desktop.until(lambda: not inspector.winfo_exists() and desktop.root.focus_get() is tree,
                  "Back restores keyboard focus in the packet table")
    assert tree.selection() == ("2",) and tree.focus() == "2"
    assert _packet_view(browser) == before


def _check_tcp_to_http(path: Path) -> None:
    with closing(Desktop()) as desktop, serve_origin() as origin, ThreadPoolExecutor(max_workers=1) as clients:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        app.origin.set(origin)
        app.start_button.invoke()
        desktop.until(lambda: app.bound_port is not None, "loopback HTTP capture listener")
        captured = clients.submit(_request, app.bound_port, origin)
        desktop.until(captured.done, "synthetic HTTP response")
        source, target, started, ended = captured.result()
        desktop.until(lambda: app._status.saved == 1, "saved HTTP exchange from the capture engine")
        desktop.inspect_exchange()
        (exchange_id,) = app.history.selection()
        project = app._project
        accepted = project.get_http_client_socket(int(exchange_id))
        assert accepted is not None
        assert (accepted.client_endpoint, accepted.listener_endpoint) == (source, target)
        _check_acceptance_time(accepted.accepted_ns, started, ended)
        assert accepted.accepted_ns <= project.get(int(exchange_id)).started_ns
        app.start_button.invoke()
        desktop.until(lambda: app._session is None and not app._stopping, "closed listener before importing metadata")

        capture = path.with_suffix(".pcapng")
        _write_capture(capture, accepted, duplicate=False)
        browser = _open_packet_browser(desktop)
        _import_capture(desktop, browser, capture, "packets_imported")
        button = browser._find_exchange
        assert button.winfo_viewable() and button.cget("text") == app.tr("tcp_http_find")
        _select_frame(desktop, browser, "3")
        assert button.instate(("disabled",)), "SYN/ACK must not initiate the reverse lookup"

        browser.search.set("127.0.0.1")
        browser.apply_search()
        _select_frame(desktop, browser, "2")
        assert button.instate(("!disabled",))
        _check_toolbar_at_minimum(desktop, browser)
        before = _packet_view(browser)
        button.invoke()
        assert "http_candidates" not in browser.window.children
        inspector = browser.window.nametowidget("message_inspector")
        desktop.until(inspector.winfo_viewable, "visible inspector before another import commits")
        newest = _complete_import(path, capture, browser, "completed-during-inspector.pcapng")
        assert _packet_view(browser) == before
        _check_inspector(desktop, browser, exchange_id, REQUEST_BODY, RESPONSE_BODY, before)
        assert browser._source_newer.instate(("!disabled",))
        browser._source_newer.invoke()
        assert browser.source_tree.get_children()[0] == newest
        _select_capture(desktop, browser, capture.name)
        _select_frame(desktop, browser, "2")

        browser._pair_button.invoke()
        assert browser.packet_tree.selection() == ("2",) and browser._pair_view is not None
        candidate_request = b"synthetic second request"
        candidate_response = b"synthetic second response"
        original = project.get(int(exchange_id))
        appended = project.append(replace(
            original, request_preview=candidate_request, request_bytes=len(candidate_request),
            response_preview=candidate_response, response_bytes=len(candidate_response),
            client_socket=replace(accepted, accepted_ns=accepted.accepted_ns + 1),
        ))
        second_id = "9223372036854775806"
        with project._db:
            project._db.execute("UPDATE exchanges SET id = ? WHERE id = ?", (int(second_id), appended))
        before = _packet_view(browser)
        with patch.object(project, "get_exchange_preview", wraps=project.get_exchange_preview) as preview:
            button.invoke()
            picker = browser.window.nametowidget("http_candidates")
            desktop.until(picker.winfo_viewable, "visible HTTP candidate chooser")
            assert "message_inspector" not in browser.window.children
            preview.assert_not_called()
            (content,) = picker.winfo_children()
            (table,) = (child for panel in content.winfo_children() for child in panel.winfo_children()
                        if isinstance(child, ttk.Treeview))
            assert tuple(table.cget("columns")) == ("tcp_http_id", "tcp_http_accepted")
            assert table.get_children() == (exchange_id, second_id)
            assert str(table.item(second_id, "values")[0]) == second_id
            text_width = font.nametofont("TkDefaultFont", root=picker).measure(second_id)
            assert table.column("tcp_http_id", "width") > text_width
            assert table.selection() == (exchange_id,)
            desktop.until(lambda: desktop.root.focus_get() is table, "candidate chooser keyboard focus")
            newest = _complete_import(path, capture, browser, "completed-during-chooser.pcapng")
            assert _packet_view(browser) == before and table.selection() == (exchange_id,)
            table.selection_set(second_id)
            table.focus(second_id)
            table.event_generate("<Return>")
            assert not picker.winfo_exists()
            preview.assert_called_once_with(int(second_id))
            _check_inspector(desktop, browser, second_id, candidate_request, candidate_response, before)
        assert browser._source_newer.instate(("!disabled",))
        browser._source_newer.invoke()
        assert browser.source_tree.get_children()[0] == newest

        unmatched = path.with_name("unmatched.pcapng")
        _write_capture(unmatched, replace(accepted, accepted_ns=accepted.accepted_ns + 10_000_000_000), duplicate=False)
        _import_capture(desktop, browser, unmatched, "packets_imported")
        _select_frame(desktop, browser, "2")
        button.invoke()
        assert browser._notice_label.cget("text") == app.tr("tcp_http_no_match")
        assert not {"message_inspector", "http_candidates"} & browser.window.children.keys()
        assert browser.packet_tree.selection() == ("2",)

        _select_capture(desktop, browser, capture.name)
        _select_frame(desktop, browser, "2")
        button.invoke()
        picker = browser.window.nametowidget("http_candidates")
        desktop.until(picker.winfo_viewable, "chooser before changing projects")
        picker.tk.call(picker.protocol("WM_DELETE_WINDOW"))
        empty_project = path.with_name("empty-project.wiresift")
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(empty_project)):
            app._new_button.invoke()
        desktop.root.update()
        desktop.until(lambda: not browser.window.winfo_exists(), "project switch closes the previous archive browser")
        replacement = _open_packet_browser(desktop)
        assert replacement is not browser and not replacement.source_tree.get_children()
        assert replacement._find_exchange.instate(("disabled",))
    print("Opened the recorded HTTP exchange from a SYN, chose a second candidate, and restored packet focus.")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="wiresift-tcp-http-gui-") as temporary:
        run_phase(_check_tcp_to_http, Path(temporary) / "fixture.wiresift")
