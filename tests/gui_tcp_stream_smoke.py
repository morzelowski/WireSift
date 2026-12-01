"""Verify offline TCP reconstruction and navigation in the native-enabled desktop."""

from contextlib import closing
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from tests.gui_packet_smoke import _import_capture, _open_packet_browser
from tests.gui_smoke import Desktop, run_phase
from tests.test_pcap import enhanced_packet, interface, ipv4, section_header, tcp_segment
from wiresift.l10n import translate
from wiresift.packet_archive import PacketImportCancelled
from wiresift.tcp_reconstruction import reconstruction_available
from wiresift.tcp_stream_ui import _ACTIVE_RECONSTRUCTION


def _frame(seq: int, ack: int, flags: int, data: bytes = b"", *, reverse: bool = False) -> bytes:
    segment = tcp_segment(seq=seq, flags=flags, payload=data, reverse=reverse)
    return ipv4(reverse=reverse, segment=segment[:8] + pack("!I", ack) + segment[12:])


def _write_capture(path: Path) -> None:
    truncated = _frame(103, 201, 0x18, b"cdEF")
    frames = [
        _frame(100, 0, 0x02),
        _frame(200, 101, 0x12, reverse=True),
        _frame(101, 201, 0x10),
        _frame(101, 201, 0x18, b"ab"),
        _frame(101, 201, 0x18, b"ab"),
        truncated[:-2],
        _frame(108, 201, 0x18, b"z"),
        _frame(108, 201, 0x18, b"X"),
        _frame(109, 201, 0x11),
        *[_frame(201, 110, 0x10, reverse=True)] * 100,
        _frame(201, 110, 0x18, b"ok", reverse=True),
        _frame(110, 203, 0x10),
    ]
    path.write_bytes(section_header("<") + interface("<", 101) + b"".join(
        enhanced_packet("<", 0, number, frame, original=len(truncated) if number == 6 else None)
        for number, frame in enumerate(frames, 1)
    ))


def record(path: Path) -> None:
    capture = path.with_suffix(".pcapng")
    _write_capture(capture)
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            desktop.app._new_button.invoke()
        _import_capture(desktop, _open_packet_browser(desktop), capture, "packets_imported")


def _open_stream(desktop: Desktop, browser, capture: Path):
    browser.window.focus_force()
    browser.packet_tree.focus_set()
    with patch("wiresift.packet_ui.filedialog.askopenfilename", return_value=str(capture)):
        browser.packet_tree.event_generate("<Return>")
    window = browser.window.children["tcp_stream"]
    desktop.until(window.winfo_viewable, "visible TCP reconstruction window")
    return window


def _check_cancel(desktop: Desktop, browser, capture: Path) -> None:
    entered, release, cancellation = Event(), Event(), Event()

    def blocked(*_args, cancelled):
        entered.set()
        release.wait(timeout=5)
        if cancelled():
            cancellation.set()
        raise PacketImportCancelled()

    with patch("wiresift.tcp_stream_ui.reconstruct_tcp_pair", side_effect=blocked):
        cancelled = _open_stream(desktop, browser, capture)
        try:
            desktop.until(entered.is_set, "reconstruction worker started")
            cancelled.nametowidget("content.close").invoke()
            assert "tcp_stream" not in browser.window.children
            busy = _open_stream(desktop, browser, capture)
            assert busy.nametowidget("content.status").cget("text") == desktop.app.tr("tcp_stream_busy")
            busy.nametowidget("content.close").invoke()
        finally:
            release.set()
        desktop.until(cancellation.is_set, "closed dialog cancelled its worker")
        desktop.until(lambda: not _ACTIVE_RECONSTRUCTION.locked(), "worker released the reconstruction slot")


def reopen(path: Path) -> None:
    assert reconstruction_available(), "Build the Rust extension before running this smoke."
    capture = path.with_suffix(".pcapng")
    changed = path.with_name("altered.pcapng")
    changed.write_bytes(capture.read_bytes()[:-1])
    original = path.read_bytes()
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            app._open_button.invoke()
        browser = _open_packet_browser(desktop)
        browser.search.set("192.0.2.10")
        browser.apply_search()
        tree = browser.packet_tree
        assert tree.selection() == ("111",) and not tree.exists("4")

        rejected = _open_stream(desktop, browser, changed)
        status = rejected.nametowidget("content.status")
        desktop.until(lambda: status.cget("text") == app.tr("tcp_stream_mismatch"), "different capture rejected")
        assert "directions" not in rejected.nametowidget("content").children
        rejected.nametowidget("content.close").invoke()
        assert tree.selection() == ("111",)

        with patch("wiresift.tcp_stream_ui.reconstruct_tcp_pair", side_effect=RuntimeError("test bridge failure")):
            failed = _open_stream(desktop, browser, capture)
            status = failed.nametowidget("content.status")
            desktop.until(lambda: status.cget("text") == app.tr("tcp_stream_failed"), "worker failure reported")
        failed.nametowidget("content.close").invoke()
        _check_cancel(desktop, browser, capture)

        stream = _open_stream(desktop, browser, capture)
        content = stream.nametowidget("content")
        stream_language = app.language
        app._language.set("fr" if stream_language != "fr" else "en")
        app._translate()
        desktop.until(lambda: "directions" in content.children, "verified directional reconstruction")
        assert stream.title() == translate(stream_language, "tcp_stream_title")
        assert translate(stream_language, "tcp_stream_complete") in content.children["status"].cget("text")
        app._language.set(stream_language)
        app._translate()
        assert app.tr("tcp_stream_complete") in content.children["status"].cget("text")
        tabs = content.children["directions"]
        forward = tabs.children["forward"]
        reverse = tabs.children["reverse"]
        spans = forward.nametowidget("ranges.spans")
        observed = [tuple(map(str, spans.item(iid, "values"))) for iid in spans.get_children()]
        assert observed == [
            ("0", "2", app.tr("tcp_stream_known"), "4"),
            ("2", "4", app.tr("tcp_stream_known"), "6"),
            ("4", "6", app.tr("tcp_stream_truncated"), "6"),
            ("6", "7", app.tr("tcp_stream_missing"), ""),
            ("7", "8", app.tr("tcp_stream_conflict"), "7, 8"),
        ], observed
        assert tuple(map(str, reverse.nametowidget("ranges.spans").item("0", "values"))) == (
            "0", "2", app.tr("tcp_stream_known"), "110",
        )
        tabs.select(reverse)
        desktop.root.update()
        assert reverse.nametowidget("payload.content").get("1.0", "end-1c") == "6f 6b"
        tabs.select(forward)
        spans.selection_set("4")
        desktop.root.update()
        assert forward.nametowidget("payload.content").get("1.0", "end-1c") == app.tr("tcp_stream_no_bytes")
        assert forward.nametowidget("actions.other_witness").winfo_viewable()
        spans.selection_set("0")
        desktop.root.update()
        assert forward.nametowidget("payload.content").get("1.0", "end-1c") == "61 62"
        forward.nametowidget("actions.witness").invoke()
        desktop.until(lambda: not stream.winfo_exists() and tree.selection() == ("4",), "jump to an older witness frame")
        desktop.until(lambda: desktop.root.focus_get() == tree, "keyboard focus restored in packet history")
        assert browser._packet_newer.cget("text") == app.tr("tcp_stream_latest")
        browser._packet_newer.invoke()
        assert tree.selection() == ("111",)
        tree.event_generate("<Escape>")
        desktop.until(lambda: tree.selection() == ("111",), "return to the original search and frame")
        assert browser.search.get() == "192.0.2.10"
    assert path.read_bytes() == original
    print("Reconstructed observed TCP bytes, truncation, a gap and a conflict; returned to the original frame and search.")


def main() -> None:
    if len(sys.argv) > 1:
        run_phase({"record": record, "reopen": reopen}[sys.argv[1]], Path(sys.argv[2]))
        return
    with TemporaryDirectory(prefix="wiresift-tcp-stream-gui-") as directory:
        project = Path(directory) / "stream.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_tcp_stream_smoke", phase, str(project)],
                check=True, timeout=30,
            )


if __name__ == "__main__":
    main()
