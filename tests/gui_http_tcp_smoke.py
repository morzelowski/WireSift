"""Follow a captured loopback HTTP exchange to a synthetic archived TCP opening."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import time_ns
from unittest.mock import patch

from tests.gui_packet_smoke import _import_capture, _select_capture
from tests.gui_smoke import Desktop, run_phase
from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, serve_origin
from tests.test_pcap import enhanced_packet, interface, ipv4, option, section_header
from wiresift.model import HttpClientSocket
from wiresift.tcp_reconstruction import reconstruction_available


def _request(port: int, origin: str) -> tuple[str, str, int, int]:
    with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        started = time_ns()
        client.connect()
        assert client.sock is not None
        source_ip, source_port = client.sock.getsockname()
        target_ip, target_port = client.sock.getpeername()
        client.request("POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY, {"Content-Type": "application/json"})
        with client.getresponse() as response:
            assert (response.status, response.read()) == (201, RESPONSE_BODY)
        return f"{source_ip}:{source_port}", f"{target_ip}:{target_port}", started, time_ns()


def _write_capture(path: Path, client_socket: HttpClientSocket, *, duplicate: bool) -> None:
    client_ip, client_port = client_socket.client_endpoint.split(":")
    listener_ip, listener_port = client_socket.listener_endpoint.split(":")
    client = IPv4Address(client_ip).packed, int(client_port)
    listener = IPv4Address(listener_ip).packed, int(listener_port)

    def frame(seq: int, ack: int, flags: int, payload: bytes = b"", *, reverse: bool = False) -> bytes:
        source, target = (listener, client) if reverse else (client, listener)
        segment = pack("!HHIIHHHH", source[1], target[1], seq, ack, (5 << 12) | flags, 128, 0, 0) + payload
        packet = ipv4(segment=segment)
        return packet[:12] + source[0] + target[0] + packet[20:]

    accepted = client_socket.accepted_ns
    nanoseconds = option("<", 9, b"\x09")
    capture = section_header("<") + interface("<", 101, options=nanoseconds) * 2
    opening = frame(100, 0, 0x02)
    control = frame(101, 201, 0x10)
    capture += b"".join(enhanced_packet("<", interface_id, accepted + offset, packet) for interface_id, offset, packet in (
        (0, -8, control), (1, -7, opening), (1, -6, frame(200, 101, 0x12, reverse=True)),
        (1, -5, control), (1, -4, frame(101, 201, 0x18, b"client")),
        (1, -3, frame(201, 107, 0x18, b"reply", reverse=True)),
    ))
    if duplicate:
        capture += enhanced_packet("<", 1, accepted + 1, opening)
    # Same endpoints in another section are outside the chosen opening's packet scope.
    capture += section_header("<") + interface("<", 101, options=nanoseconds)
    capture += enhanced_packet("<", 0, accepted + 2, control)
    path.write_bytes(capture)


def _check_stream(desktop: Desktop, browser, original: Path) -> None:
    app = desktop.app
    button = browser._stream_button
    assert button.winfo_viewable() and button.instate(("!disabled",))
    if not reconstruction_available():
        button.invoke()
        assert browser._notice_label.cget("text") == app.tr("tcp_stream_engine_required")
        return
    with patch("wiresift.packet_ui.filedialog.askopenfilename", return_value=str(original)):
        button.invoke()
    window = browser.window.nametowidget("tcp_stream")
    content = window.nametowidget("content")
    desktop.until(lambda: window.winfo_viewable() and "directions" in content.children,
                  "verified TCP reconstruction of the linked opening")
    assert content.children["status"].cget("text") == app.tr(
        "tcp_stream_frames", first="2", last="6", opening=app.tr("tcp_stream_complete"),
    )
    preview = window.nametowidget("content.directions.forward.payload.content")
    assert preview.get("1.0", "end-1c") == b"client".hex(" ")
    assert browser.packet_tree.selection() == ("2",)


def _check_candidate_layout(desktop: Desktop, browser) -> None:
    app, window = desktop.app, browser.window
    language, geometry = app.language, window.geometry()
    width, height = window.minsize()
    app._language.set("fr")
    app._translate()
    window.geometry(f"{width}x{height}")
    desktop.until(lambda: (window.winfo_width(), window.winfo_height()) == (width, height),
                  "minimum Packet Captures geometry in French")
    desktop.root.update_idletasks()
    for control in (browser._http_choices, browser._http_open_choice, browser._http_back):
        assert control.winfo_viewable()
        x = control.winfo_rootx() - window.winfo_rootx()
        y = control.winfo_rooty() - window.winfo_rooty()
        assert 0 <= x and x + control.winfo_width() <= width
        assert 0 <= y and y + control.winfo_height() <= height
    window.geometry(geometry)
    app._language.set(language)
    app._translate()


def _check_http_to_tcp(path: Path) -> None:
    with closing(Desktop()) as desktop, serve_origin() as origin, ThreadPoolExecutor(max_workers=1) as clients:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        app.origin.set(origin)
        app.start_button.invoke()
        desktop.until(lambda: app.bound_port is not None, "loopback HTTP capture listener")

        captured = clients.submit(_request, app.bound_port, origin)
        desktop.until(captured.done, "first synthetic HTTP response")
        source, target, started, ended = captured.result()
        desktop.until(lambda: app._status.saved == 1, "first committed HTTP exchange")
        desktop.inspect_exchange()
        (original_row,) = app.history.selection()
        client_socket = app._project.get_http_client_socket(int(original_row))
        assert client_socket is not None
        assert (client_socket.client_endpoint, client_socket.listener_endpoint) == (source, target)
        assert started <= client_socket.accepted_ns <= ended

        captured = clients.submit(_request, app.bound_port, origin)
        desktop.until(captured.done, "second synthetic HTTP response")
        other_source, other_target, _, _ = captured.result()
        assert other_source != source and other_target == target
        desktop.until(lambda: app._status.saved == 2, "second committed HTTP exchange")
        app.start_button.invoke()
        desktop.until(lambda: app._session is None and not app._stopping, "capture stopped before import")
        desktop.root.focus_force()
        app._view_menu.invoke(0)
        search = app._search_entry
        desktop.until(lambda: desktop.root.focus_get() == search, "HTTP history search focus")
        search.insert(0, "inventory-check")
        search.event_generate("<Return>")
        desktop.until(lambda: len(app.history.get_children()) == 2, "both captured exchanges in the HTTP history")
        other_row, first_row = app.history.get_children()
        assert first_row == original_row
        app.history.selection_set(original_row)
        desktop.root.update()

        menu, entry = app._view_menu, app._http_tcp_menu_index
        assert menu.entrycget(entry, "label") == app.tr("http_tcp_open")
        assert menu.entrycget(entry, "state") == "normal"
        menu.invoke(entry)
        browser = app._packet_window
        assert browser is not None
        desktop.until(browser._http_panel.winfo_viewable, "HTTP socket context in Packet Captures")
        label = browser._http_label.cget("text")
        assert source in label and target in label
        assert browser._http_find.instate(("disabled",))

        original = path.with_name("single-opening.pcapng")
        duplicate = path.with_name("duplicate-opening.pcapng")
        for capture, repeated in ((original, False), (duplicate, True)):
            _write_capture(capture, client_socket, duplicate=repeated)
            _import_capture(desktop, browser, capture, "packets_imported")

        tree = browser.packet_tree
        _select_capture(desktop, browser, duplicate.name)
        before = tree.selection()
        assert before and before != ("2",)
        browser._http_find.invoke()
        assert browser._notice_label.cget("text") == app.tr("http_tcp_multiple")
        assert tree.selection() == before and browser._pair_view is None
        choices = browser._http_choices
        desktop.until(choices.winfo_viewable, "visible TCP opening choices")
        assert choices.instate(("readonly",)) and len(choices.tk.splitlist(choices.cget("values"))) == 2
        _check_candidate_layout(desktop, browser)
        choices.current(1)
        choices.event_generate("<<ComboboxSelected>>")
        browser._http_open_choice.invoke()
        assert tree.selection() == ("7",) and tree.focus() == "7"

        source_id = _select_capture(desktop, browser, original.name)
        assert browser._pair_view is None and not choices.winfo_viewable()
        assert browser._http_find.instate(("!disabled",))
        browser._http_find.invoke()
        assert browser._notice_label.cget("text") == app.tr("http_tcp_candidate", frame="2")
        assert tree.selection() == ("2",) and tree.focus() == "2"
        expected_scope = app.tr("packets_pair_scope", source=source_id, section="0", interface="1", first=source, second=target)
        assert expected_scope in browser._summary.cget("text")
        browser._packet_newer.invoke()
        assert tree.get_children() == ("6", "5", "4", "3", "2")
        browser._http_find.invoke()
        assert tree.selection() == ("2",)
        _check_stream(desktop, browser, original)

        desktop.search_with_keyboard("no-matching-http-tcp-fixture", app.history, matches=False)
        browser._http_back.invoke()
        desktop.until(lambda: not browser.window.winfo_viewable() and app.history.selection() == (original_row,),
                      "Back returned to the original HTTP exchange")
        assert "tcp_stream" not in browser.window.children
        assert app.search.get() == "inventory-check"
        assert app.history.exists(other_row)
        assert app.history.focus() == original_row
        desktop.until(lambda: desktop.root.focus_get() is app.history, "HTTP history widget focus after Back")
        assert REQUEST_BODY.decode() in app.request_text.get("1.0", "end-1c")

        app.history.selection_set(other_row)
        desktop.root.update()
        menu.invoke(entry)
        desktop.until(browser._http_panel.winfo_viewable, "another HTTP exchange opens the same packet window")
        assert app._packet_window is browser
        assert browser.source_tree.selection() == (source_id,)
        assert other_source in browser._http_label.cget("text")
        assert browser._pair_view is None
        assert browser._notice_label.cget("text") == app.tr("http_tcp_select_capture")
        assert not choices.winfo_viewable() and tree.exists("1") and tree.exists("7")
        desktop.until(lambda: desktop.root.focus_get() is browser.source_tree, "capture source tree has keyboard focus")
        browser.source_tree.event_generate("<Return>")
        desktop.until(lambda: browser._notice_label.cget("text") == app.tr("http_tcp_no_opening"),
                      "no archived opening for the replacement exchange")
        assert browser._pair_view is None and browser.source_tree.selection() == (source_id,)
    print("Followed archived TCP candidates, returned to the HTTP row, and cleared the pair for another exchange.")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="wiresift-http-tcp-gui-") as temporary:
        run_phase(_check_http_to_tcp, Path(temporary) / "fixture.wiresift")
