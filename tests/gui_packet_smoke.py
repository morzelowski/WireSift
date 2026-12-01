"""Exercise the queued packet importer and a fresh desktop project reopen."""

from contextlib import closing
from pathlib import Path
from struct import pack
import subprocess
import sys
import tempfile
from threading import Event
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from tests.test_pcap import enhanced_packet, interface, ipv4, ipv6, option, section_header
from wiresift.l10n import number
from wiresift.packet_archive import _WRITE_BATCH
from wiresift.packet_ui import PacketWindow
from wiresift.pcap import CaptureError, read_capture


_IPV6_ENDPOINT = "[2001:db8::1]:32170"


def _write_fixtures(project: Path) -> tuple[Path, Path, Path]:
    prefix = section_header("<") + interface("<", 101)
    ipv4_packet = enhanced_packet("<", 0, 100, ipv4())
    ipv6_packet = enhanced_packet(
        "<", 0, 101, ipv6(), options=option("<", 2, pack("<I", 2)) + option("<", 4, pack("<Q", 9)),
    )
    capture = project.with_suffix(".pcapng")
    capture.write_bytes(prefix + ipv4_packet * 109 + ipv6_packet)
    batch = ipv4_packet * (_WRITE_BATCH + 4)
    corrupted = project.with_suffix(".damaged.pcapng")
    corrupted.write_bytes(prefix + batch + ipv6_packet[:-1])
    cancellable = project.with_suffix(".cancellable.pcapng")
    cancellable.write_bytes(prefix + batch + ipv6_packet)
    return capture, corrupted, cancellable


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


def _inspect_history(desktop: Desktop, browser: PacketWindow, capture_name: str) -> None:
    source, = browser.source_tree.get_children()
    assert browser.source_tree.set(source, "packets_capture_source") == capture_name
    tree = browser.packet_tree
    assert tree.get_children() == tuple(map(str, range(110, 10, -1)))
    browser._packet_older.invoke()
    assert tree.get_children() == tuple(map(str, range(10, 0, -1)))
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
    capture, corrupted, cancellable = _write_fixtures(path)
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            desktop.app._new_button.invoke()
        browser = _open_packet_browser(desktop)
        assert not browser.source_tree.get_children()
        _import_capture(desktop, browser, capture, "packets_imported")
        _inspect_history(desktop, browser, capture.name)
        sources = browser.source_tree.get_children()
        visible = browser.packet_tree.get_children()
        _import_capture(desktop, browser, corrupted, "packets_import_error")
        assert browser.source_tree.get_children() == sources
        assert browser.packet_tree.get_children() == visible
        assert browser._notice_label.cget("text") == desktop.app.tr("packets_import_error")
        _close_during_import(desktop, browser, cancellable)
    print("Imported 110 frames, paged their metadata, filtered an endpoint, and handled failure and cancellation.")


def reopen_project(path: Path) -> None:
    capture = path.with_suffix(".pcapng")
    assert not capture.exists(), "The source fixture must be removed before reopen"
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        browser = _open_packet_browser(desktop)
        _inspect_history(desktop, browser, capture.name)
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


if __name__ == "__main__":
    main()
