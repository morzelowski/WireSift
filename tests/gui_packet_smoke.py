"""Exercise the queued packet importer and a fresh desktop project reopen."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
from sqlite3 import OperationalError
from struct import pack
import subprocess
import sys
import tempfile
from threading import Event
from tkinter import ttk
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from tests.test_pcap import enhanced_packet, interface, ipv4, ipv6, option, section_header, tcp_segment
from wiresift.l10n import LANGUAGES, number
from wiresift.packet_archive import _WRITE_BATCH
from wiresift.packet_ui import PacketWindow
from wiresift.pcap import CaptureError, read_capture


_IPV6_ENDPOINT = "[2001:db8::1]:32170"
_PAIR_FIRST = "192.0.2.10:32170"
_PAIR_SECOND = "192.0.2.20:4000"


def _write_fixtures(project: Path) -> tuple[Path, Path, Path, Path]:
    prefix = section_header("<") + interface("<", 101)
    ipv4_packet = enhanced_packet("<", 0, 100, ipv4())
    syn = ipv4(segment=tcp_segment(flags=0x02, payload=b""))
    reverse = ipv4(reverse=True)
    segment = tcp_segment()
    other_destination = ipv4(segment=segment[:2] + pack("!H", 4001) + segment[4:])
    short_payload = ipv4(segment=tcp_segment(flags=0x18))[:-5]
    boundary_packets = (
        enhanced_packet("<", 0, 1, syn)
        + enhanced_packet("<", 0, 2, reverse)
        + enhanced_packet("<", 0, 3, other_destination)
        + enhanced_packet("<", 1, 4, ipv4())
        + enhanced_packet("<", 0, 5, ipv4(protocol=17))
        + enhanced_packet("<", 0, 6, short_payload)
    )
    ipv6_packet = enhanced_packet(
        "<", 0, 101, ipv6(), options=option("<", 2, pack("<I", 2)) + option("<", 4, pack("<Q", 9)),
    )
    capture = project.with_suffix(".pcapng")
    capture.write_bytes(prefix + interface("<", 101) + boundary_packets + ipv4_packet * 102 + prefix + ipv4_packet + ipv6_packet)
    separate = project.with_suffix(".separate.pcapng")
    separate.write_bytes(prefix + enhanced_packet("<", 0, 10, reverse))
    batch = ipv4_packet * (_WRITE_BATCH + 4)
    corrupted = project.with_suffix(".damaged.pcapng")
    corrupted.write_bytes(prefix + batch + ipv6_packet[:-1])
    cancellable = project.with_suffix(".cancellable.pcapng")
    cancellable.write_bytes(prefix + batch + ipv6_packet)
    return capture, separate, corrupted, cancellable


def _open_packet_browser(desktop: Desktop) -> PacketWindow:
    app = desktop.app
    app._project_menu.invoke(3)
    browser = app._packet_window
    assert browser is not None, "Project menu did not open the packet browser"
    desktop.until(browser.window.winfo_viewable, "visible packet captures window")
    return browser


def _import_capture(desktop: Desktop, browser: PacketWindow, path: Path, outcome: str) -> None:
    with patch("wiresift.packet_ui.filedialog.askopenfilename", return_value=str(path)):
        browser.import_button.invoke()
    assert browser.import_button.instate(("disabled",))
    desktop.until(
        lambda: desktop.app._packet_results is None and browser.import_button.instate(("!disabled",)),
        f"finished packet import ({outcome})",
    )
    assert browser._notice == (outcome, {}), browser._notice


def _select_capture(desktop: Desktop, browser: PacketWindow, capture_name: str) -> str:
    source, = (
        iid for iid in browser.source_tree.get_children()
        if browser.source_tree.set(iid, "packets_capture_source") == capture_name
    )
    browser.source_tree.selection_set(source)
    desktop.until(
        lambda: browser._active_source is not None and str(browser._active_source.source_id) == source,
        "selected capture source",
    )
    return source


def _inspect_history(desktop: Desktop, browser: PacketWindow, capture_name: str) -> None:
    _select_capture(desktop, browser, capture_name)
    tree = browser.packet_tree
    assert tree.get_children() == tuple(map(str, range(110, 10, -1)))
    browser._packet_older.invoke()
    assert tree.get_children() == tuple(map(str, range(10, 0, -1)))
    tree.selection_set("5")
    desktop.root.update()
    assert browser._pair_button.instate(("disabled",))
    browser._packet_newer.invoke()
    assert tree.get_children() == tuple(map(str, range(110, 10, -1)))
    assert tree.selection() == ("110",)
    assert tree.set("110", "packets_source") == _IPV6_ENDPOINT
    assert tree.set("110", "packets_direction") == desktop.app.tr("packets_outbound")
    drop_summary = desktop.app.tr(
        "packets_drop_reports", count=number(desktop.app.language, 9), reports=number(desktop.app.language, 1),
    )
    assert drop_summary in browser._summary.cget("text")

    browser._endpoint_button.invoke()
    desktop.until(lambda: tree.get_children() == ("110",), "IPv6 endpoint filter returned only frame 110")
    assert browser.search.get() == _IPV6_ENDPOINT
    assert "FIN ACK" in browser.details.get("1.0", "end")


def _check_details_focus(desktop: Desktop, browser: PacketWindow) -> None:
    keys = ["<Shift-Tab>"]
    if browser.window.tk.call("tk", "windowingsystem") == "x11":
        keys.append("<ISO_Left_Tab>")
    browser.window.focus_force()
    for key in keys:
        browser.details.focus_set()
        desktop.until(lambda: browser.window.focus_get() == browser.details, "packet details keyboard focus")
        previous = browser.details.tk_focusPrev()
        assert previous is not None and previous != browser.details
        browser.details.event_generate(key)
        desktop.until(lambda: browser.window.focus_get() == previous, f"packet details traverse backward with {key}")


def _retry_packet_load(browser: PacketWindow, button: ttk.Button) -> None:
    tree = browser.packet_tree
    rows, selected = tree.get_children(), tree.selection()
    old_query, old_cursors = browser._query, tuple(browser._packet_cursors)
    with patch.object(browser._archive, "packets", side_effect=OperationalError("synthetic packet page error")):
        button.invoke()
    assert browser._notice == ("history_error", {})
    assert tree.get_children() == rows and tree.selection() == selected
    assert browser._query == old_query and tuple(browser._packet_cursors) == old_cursors
    button.invoke()


def _check_pair_layouts(desktop: Desktop, browser: PacketWindow) -> None:
    original_geometry = browser.window.geometry()
    original_language = desktop.app.language
    width, height = browser.window.minsize()
    browser.window.geometry(f"{width}x{height}")
    desktop.until(lambda: browser.window.winfo_width() == width and browser.window.winfo_height() == height,
                  "minimum packet window size")
    try:
        for language in LANGUAGES:
            desktop.app._language.set(language)
            desktop.app._translate()
            desktop.root.update_idletasks()
            button = browser._pair_button
            assert button.cget("text") == desktop.app.tr("packets_clear_pair")
            assert desktop.app.tr("packets_pair_limit") in browser._summary.cget("text")
            assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth(), language
            tree = browser.packet_tree
            assert tree.bbox(tree.selection()[0]), (
                language, tree.selection(), tree.yview(), tree.winfo_height(), browser._notice_label.winfo_height(),
                browser._summary.winfo_height(), browser.details.winfo_height(),
            )
            assert (browser.details.winfo_rooty() + browser.details.winfo_height()
                    <= browser.window.winfo_rooty() + height), language
            reconstruct = browser._stream_button
            assert reconstruct.cget("text") == desktop.app.tr("tcp_stream_open")
            assert reconstruct.winfo_viewable() and reconstruct.winfo_width() >= reconstruct.winfo_reqwidth(), (
                language, reconstruct.winfo_width(), reconstruct.winfo_reqwidth(),
                reconstruct.winfo_height(), reconstruct.winfo_reqheight(), browser.details.winfo_height(),
            )
            assert reconstruct.winfo_rootx() + reconstruct.winfo_width() <= browser.window.winfo_rootx() + width, language
            notice = browser._notice
            for key in ("packets_import_error", "tcp_stream_engine_required"):
                browser.show_notice(key)
                desktop.root.update_idletasks()
                label = browser._notice_label
                assert label.winfo_viewable() and label.winfo_width() >= label.winfo_reqwidth(), (language, key)
                assert label.winfo_height() >= label.winfo_reqheight(), (language, key)
            if notice is None:
                browser.show_notice()
            else:
                browser.show_notice(notice[0], **notice[1])
    finally:
        desktop.app._language.set(original_language)
        desktop.app._translate()
        browser.window.geometry(original_geometry)


def _inspect_pair(desktop: Desktop, browser: PacketWindow, capture_name: str, *, check_layouts: bool = False) -> None:
    source = _select_capture(desktop, browser, capture_name)
    tree = browser.packet_tree
    browser.search.set(_PAIR_FIRST)
    browser._search_button.invoke()
    browser._packet_older.invoke()
    original_page = tree.get_children()
    assert "6" in original_page
    tree.selection_set("6")
    tree.focus("6")
    desktop.root.update()

    browser.window.focus_force()
    browser._pair_button.focus_set()
    desktop.until(lambda: browser.window.focus_get() == browser._pair_button, "keyboard focus on Show TCP pair")
    browser._pair_button.event_generate("<KeyPress-space>")
    browser._pair_button.event_generate("<KeyRelease-space>")
    desktop.until(lambda: tree.get_children() == tuple(map(str, range(108, 8, -1))), "first TCP pair page")
    assert browser.window.focus_get() == tree
    assert browser.search.get() == ""
    assert browser._endpoint_button.instate(("disabled",))

    def counts(direction: str, frames: int, captured: int) -> str:
        return desktop.app.tr(
            "packets_pair_page", direction=desktop.app.tr(direction), frames=number(desktop.app.language, frames),
            captured=number(desktop.app.language, captured),
        )

    summary = browser._summary.cget("text")
    assert desktop.app.tr(
        "packets_pair_scope", source=source, section="0", interface="0", first=_PAIR_FIRST, second=_PAIR_SECOND,
    ) in summary
    assert browser._active_source is not None and browser._pair_view is not None
    large_source = replace(browser._active_source, source_id=2**53 + 1)
    assert "9007199254740993" in browser._pair_summary(large_source, browser._pair_view.pair)
    assert counts("packets_pair_forward", 100, 700) in summary
    assert counts("packets_pair_reverse", 0, 0) in summary
    first_page = tree.get_children()
    _retry_packet_load(browser, browser._packet_older)
    assert tree.get_children() == ("8", "7", "6", "2", "1")
    _retry_packet_load(browser, browser._packet_newer)
    assert tree.get_children() == first_page
    browser._packet_older.invoke()
    browser.search.set(_PAIR_SECOND)
    _retry_packet_load(browser, browser._search_button)
    assert tree.get_children() == first_page and browser._query == _PAIR_SECOND
    browser._packet_older.invoke()
    assert tree.get_children() == ("8", "7", "6", "2", "1")
    assert tree.set("2", "packets_source") == _PAIR_SECOND
    assert tree.set("2", "packets_destination") == _PAIR_FIRST
    summary = browser._summary.cget("text")
    assert counts("packets_pair_forward", 4, 16) in summary
    assert counts("packets_pair_reverse", 1, 7) in summary
    tree.selection_set("6")
    desktop.root.update()
    details = browser.details.get("1.0", "end")
    assert desktop.app.tr("packets_tcp", flags="PSH ACK", sequence="912", acknowledgment="432", captured="2", total="7") in details
    assert desktop.app.tr("packets_truncated") not in details
    _check_details_focus(desktop, browser)
    if check_layouts:
        _check_pair_layouts(desktop, browser)

    browser.window.focus_force()
    browser.search_entry.focus_set()
    desktop.until(lambda: browser.window.focus_get() == browser.search_entry, "keyboard focus on the active pair search")
    browser.search_entry.event_generate("<Escape>")
    desktop.until(lambda: tree.get_children() == original_page, "clearing the TCP pair restores the original page")
    assert tree.selection() == ("6",) and tree.focus() == "6"
    assert browser.window.focus_get() == tree
    assert browser.search.get() == _PAIR_FIRST
    assert browser._endpoint_button.instate(("!disabled",))


def _check_pair_source_switch(desktop: Desktop, browser: PacketWindow, first: str, second: str) -> None:
    _select_capture(desktop, browser, first)
    browser._search_button.invoke()
    tree = browser.packet_tree
    tree.selection_set("108")
    desktop.root.update()
    browser._pair_button.invoke()
    assert tree.get_children() == tuple(map(str, range(108, 8, -1)))
    source = _select_capture(desktop, browser, second)
    assert browser._pair_view is None
    assert browser.search.get() == _PAIR_FIRST
    assert tree.get_children() == ("1",)
    browser._pair_button.invoke()
    summary = browser._summary.cget("text")
    assert desktop.app.tr(
        "packets_pair_scope", source=source, section="0", interface="0", first=_PAIR_SECOND, second=_PAIR_FIRST,
    ) in summary
    assert tree.get_children() == ("1",)
    browser.search.set("no matching frame")
    browser._search_button.invoke()
    assert not tree.get_children()
    assert browser._pair_button.instate(("!disabled",))
    browser._pair_button.invoke()
    assert browser.search.get() == _PAIR_FIRST
    assert tree.get_children() == tree.selection() == ("1",)
    _select_capture(desktop, browser, first)


def _close_during_import(desktop: Desktop, browser: PacketWindow, path: Path) -> None:
    waiting = Event()
    resume = Event()

    def pause_after_packet_batch(source, *, limits):
        for index, event in enumerate(read_capture(source, limits=limits)):
            if index == _WRITE_BATCH + 2:
                waiting.set()
                if not resume.wait(8):
                    raise CaptureError(0, "Synthetic import fixture timed out")
            yield event

    with patch("wiresift.packet_archive.read_capture", side_effect=pause_after_packet_batch):
        try:
            with patch("wiresift.packet_ui.filedialog.askopenfilename", return_value=str(path)):
                browser.import_button.invoke()
            desktop.until(waiting.is_set, "packet importer paused inside its transaction")
            command = desktop.root.protocol("WM_DELETE_WINDOW")
            desktop.root.tk.call(command)
            assert desktop.app._packet_cancel.is_set()
            assert desktop.root.tk.call("info", "commands", ".")
        finally:
            resume.set()
        desktop.until(lambda: not desktop.root.tk.call("info", "commands", "."), "cancelled import and window close")


def record_project(path: Path) -> None:
    capture, separate, corrupted, cancellable = _write_fixtures(path)
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            desktop.app._new_button.invoke()
        browser = _open_packet_browser(desktop)
        assert not browser.source_tree.get_children()
        _import_capture(desktop, browser, capture, "packets_imported")
        _inspect_history(desktop, browser, capture.name)
        _inspect_pair(desktop, browser, capture.name, check_layouts=True)
        _import_capture(desktop, browser, separate, "packets_imported")
        _check_pair_source_switch(desktop, browser, capture.name, separate.name)
        sources = browser.source_tree.get_children()
        visible = browser.packet_tree.get_children()
        _import_capture(desktop, browser, corrupted, "packets_import_error")
        assert browser.source_tree.get_children() == sources
        assert browser.packet_tree.get_children() == visible
        assert browser._notice_label.cget("text") == desktop.app.tr("packets_import_error")
        _close_during_import(desktop, browser, cancellable)
    print("Imported two captures, paged metadata, scoped TCP pairs, and handled failure and cancellation.")


def reopen_project(path: Path) -> None:
    capture = path.with_suffix(".pcapng")
    separate = path.with_suffix(".separate.pcapng")
    assert not capture.exists() and not separate.exists(), "The capture fixtures must be removed before reopen"
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        browser = _open_packet_browser(desktop)
        _inspect_history(desktop, browser, capture.name)
        _inspect_pair(desktop, browser, capture.name)
        _check_pair_source_switch(desktop, browser, capture.name, separate.name)
    print("Reopened the project in a fresh desktop process and retrieved packet metadata without the source file.")


def main() -> None:
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-packet-gui-") as directory:
        project = Path(directory) / "packets.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_packet_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )
            if phase == "record":
                project.with_suffix(".pcapng").unlink()
                project.with_suffix(".separate.pcapng").unlink()


if __name__ == "__main__":
    main()
