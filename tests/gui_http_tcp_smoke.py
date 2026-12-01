"""Follow a captured loopback HTTP exchange to a synthetic archived TCP opening."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from http.client import HTTPConnection
from ipaddress import IPv4Address
from math import ceil
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import get_clock_info, time_ns
from tkinter import ttk
from unittest.mock import patch

from tests.gui_packet_smoke import _import_capture, _select_capture
from tests.gui_smoke import Desktop, REQUEST_PRETTY, run_phase
from tests.http_fixture import REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, serve_origin
from tests.test_pcap import enhanced_packet, interface, ipv4, option, section_header
from wiresift.model import HttpClientSocket, HttpTimelineTiming
from wiresift.tcp_reconstruction import reconstruction_available


# Frame order and clock order deliberately disagree in this synthetic archive.
_FRAME_TIMES = {2: -7, 3: -6, 4: -9, 5: 4, 6: -3}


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


def _check_acceptance_time(accepted_ns: int, started_ns: int, ended_ns: int) -> None:
    # On Windows, CPython 3.12 can sample a coarser clock than Rust SystemTime.
    clock_tick_ns = ceil(get_clock_info("time").resolution * 1_000_000_000)
    assert started_ns - clock_tick_ns <= accepted_ns <= ended_ns + clock_tick_ns, (
        f"Accepted at {accepted_ns}, client bounds {started_ns}–{ended_ns}, "
        f"wall clock tick {clock_tick_ns} ns."
    )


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
        (0, -8, control), (1, _FRAME_TIMES[2], opening), (1, _FRAME_TIMES[3], frame(200, 101, 0x12, reverse=True)),
        (1, _FRAME_TIMES[4], control), (1, _FRAME_TIMES[5], frame(101, 201, 0x18, b"client")),
        (1, _FRAME_TIMES[6], frame(201, 107, 0x18, b"reply", reverse=True)),
    ))
    if duplicate:
        capture += enhanced_packet("<", 1, accepted + 1, opening)
    # Same endpoints in another section are outside the chosen opening's packet scope.
    capture += section_header("<") + interface("<", 101, options=nanoseconds)
    capture += enhanced_packet("<", 0, accepted + 2, control)
    path.write_bytes(capture)


def _check_stream(desktop: Desktop, browser, original: Path, selected: str):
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
    assert browser.packet_tree.selection() == (selected,)
    return window


def _timeline_widgets(desktop: Desktop, window):
    tabs = window.nametowidget("content.directions")
    timeline = tabs.nametowidget("timeline")
    tabs.select(timeline)
    (events,) = (child for frame in timeline.winfo_children() for child in frame.winfo_children()
                 if isinstance(child, ttk.Treeview))
    desktop.until(lambda: events.winfo_viewable() and events.get_children(), "visible timeline observations")
    return timeline, events


def _timeline_summary(timeline) -> str:
    return timeline.nametowidget("summary").cget("text")


def _check_linked_timeline(desktop: Desktop, browser, window, exchange_id: str, timing: HttpTimelineTiming) -> None:
    app = desktop.app
    timeline, events = _timeline_widgets(desktop, window)
    frames = tuple(f"tcp_{frame}" for frame in _FRAME_TIMES)
    assert events.get_children() == (*frames, "http_accept", "http_start")
    assert tuple(events.cget("displaycolumns")) == ("frame", "event", "time")
    assert all(events.set(row, "offset") == "" for row in events.get_children())
    assert events.selection() == ("tcp_2",)
    for frame, direction, flags, length in (
        (2, "forward", "SYN", 0), (3, "reverse", "SYN ACK", 0),
        (4, "forward", "ACK", 0), (5, "forward", "PSH ACK", 6), (6, "reverse", "PSH ACK", 5),
    ):
        row = f"tcp_{frame}"
        assert events.set(row, "frame") == str(frame)
        assert events.set(row, "event") == app.tr(
            "timeline_tcp_observation", direction=app.tr(f"tcp_stream_{direction}"), flags=flags, bytes=str(length),
        )
    assert events.set("http_accept", "event") == app.tr("timeline_http_accept")
    assert timing.duration_ns is not None and timing.accepted_ns is not None and timing.started_ns is not None
    seconds, fraction = divmod(timing.accepted_ns, 1_000_000_000)
    instant = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    accepted_time = f"{instant}.{fraction:09d}Z"
    assert events.set("http_accept", "time") == accepted_time
    seconds, fraction = divmod(timing.duration_ns, 1_000_000_000)
    duration = app.tr("timeline_elapsed", value=f"{seconds}.{fraction:09d}")
    assert events.set("http_start", "event") == f"{app.tr('timeline_http_start')} · {duration}"
    assert all(events.set(row, "frame") == "" for row in ("http_accept", "http_start"))

    notice = app.tr("timeline_http_candidate", id=exchange_id, frame="2")
    assert _timeline_summary(timeline) == f"{notice} · {app.tr('timeline_separate_order')}"
    align = timeline.nametowidget("align_clocks")
    assert align.winfo_viewable() and align.instate(("!selected",))
    events.selection_set("http_accept")
    desktop.root.update()
    (open_frame,) = (child for frame in timeline.winfo_children() for child in frame.winfo_children()
                     if child.winfo_name() == "open_frame")
    detail = open_frame.master.nametowidget("event_detail")
    assert detail.winfo_viewable() and detail.instate(("readonly",)) and accepted_time in detail.get()
    assert open_frame.instate(("disabled",))
    events.selection_set("tcp_5")
    events.focus("tcp_5")
    align.invoke()
    assert events.selection() == ("tcp_5",) and events.focus() == "tcp_5"
    assert tuple(events.cget("displaycolumns")) == ("frame", "event", "time", "offset")
    observed_times = {f"tcp_{frame}": timing.accepted_ns + offset for frame, offset in _FRAME_TIMES.items()}
    observed_times.update(http_accept=timing.accepted_ns, http_start=timing.started_ns)
    assert events.get_children() == tuple(sorted(observed_times, key=observed_times.__getitem__))
    assert events.set("tcp_2", "offset") == "0.000000000"
    assert events.set("tcp_4", "offset") == "−0.000000002"
    assert events.set("tcp_5", "offset") == "+0.000000011"
    assert events.set("http_accept", "offset") == "+0.000000007"
    assert _timeline_summary(timeline) == f"{notice} · {app.tr('timeline_offsets_from', frame='2')}"
    assert f"{app.tr('timeline_relative')} +0.000000011" in detail.get()
    events.xview_moveto(1)
    desktop.root.update_idletasks()
    left, _, cell_width, _ = events.bbox("tcp_5", "time")
    assert 0 <= left and left + cell_width <= events.winfo_width()

    assert open_frame.instate(("!disabled",))
    window.focus_force()
    events.focus_set()
    desktop.until(lambda: desktop.root.focus_get() is events, "timeline event table keyboard focus")
    events.event_generate("<Return>")
    tree = browser.packet_tree
    desktop.until(lambda: not window.winfo_exists() and tree.selection() == ("5",), "timeline Open Frame returns to packet 5")
    assert tree.focus() == "5"
    desktop.until(lambda: desktop.root.focus_get() is tree, "keyboard focus returned to the scoped packet table")


def _check_tcp_only_timeline(desktop: Desktop, window, summary_key: str) -> None:
    timeline, events = _timeline_widgets(desktop, window)
    assert events.get_children() == tuple(f"tcp_{frame}" for frame in _FRAME_TIMES)
    assert tuple(events.cget("displaycolumns")) == ("frame", "event", "time")
    assert "align_clocks" not in timeline.children
    assert _timeline_summary(timeline) == desktop.app.tr(summary_key)


def _check_explicit_http_candidate(desktop: Desktop, browser, original: Path, exchange_id: str) -> None:
    app, tree = desktop.app, browser.packet_tree
    stored = app._project.get(int(exchange_id))
    response = b"synthetic second candidate"
    second_id = str(app._project.append(replace(
        stored, url="http://127.0.0.1/synthetic/second-candidate", duration_ns=1_234_567_890,
        response_headers=(("Content-Length", str(len(response))),), response_preview=response, response_bytes=len(response),
    )))
    desktop.until(lambda: browser._find_exchange.instate(("!disabled",)), "Find HTTP enabled for the selected SYN")
    browser._find_exchange.invoke()
    picker = browser.window.nametowidget("http_candidates")
    (content,) = picker.winfo_children()
    (table,) = (child for panel in content.winfo_children() for child in panel.winfo_children()
                if isinstance(child, ttk.Treeview))
    desktop.until(lambda: table.winfo_viewable() and desktop.root.focus_get() is table, "HTTP candidate chooser focus")
    assert table.get_children() == (exchange_id, second_id)
    table.selection_set(second_id)
    table.focus(second_id)
    table.event_generate("<Return>")
    inspector = browser.window.nametowidget("message_inspector")
    desktop.until(inspector.winfo_viewable, "HTTP inspector for the explicitly selected second candidate")
    assert inspector.nametowidget("content.packet_context").cget("text") == app.tr(
        "tcp_http_context", id=second_id, frame="2",
    )
    messages = inspector.nametowidget("content.messages")
    messages.select(messages.nametowidget("response"))
    assert inspector.nametowidget("content.messages.response.panes.body.content").get("1.0", "end-1c") == response.decode()
    inspector.nametowidget("content.close").invoke()
    desktop.until(lambda: not inspector.winfo_exists() and desktop.root.focus_get() is tree,
                  "return to the same SYN after opening the second candidate")
    assert tree.selection() == ("2",) and browser._http_context.exchange_id == int(exchange_id)

    stream = _check_stream(desktop, browser, original, "2")
    timeline, events = _timeline_widgets(desktop, stream)
    notice = app.tr("timeline_http_candidate", id=second_id, frame="2")
    duration = app.tr("timeline_elapsed", value="1.234567890")
    assert _timeline_summary(timeline) == f"{notice} · {app.tr('timeline_separate_order')}"
    assert events.set("http_start", "event") == f"{app.tr('timeline_http_start')} · {duration}"
    assert browser._http_context.exchange_id == int(exchange_id)
    stream.nametowidget("content.close").invoke()
    browser._http_find.invoke()


def _check_timelines(
    desktop: Desktop, browser, original: Path, exchange_id: str, socket: HttpClientSocket, timing: HttpTimelineTiming,
) -> None:
    project = desktop.app._project
    tree = browser.packet_tree
    with (
        patch.object(project, "get_http_timeline_timing", wraps=project.get_http_timeline_timing) as timing_read,
        patch.object(project, "get_exchange_preview") as preview_read,
        patch.object(project, "get") as full_read,
    ):
        linked = _check_stream(desktop, browser, original, "2")
        if linked is None:
            timing_read.assert_not_called()
        else:
            _check_linked_timeline(desktop, browser, linked, exchange_id, timing)
            timing_read.assert_called_once_with(int(exchange_id), socket)

            browser._http_find.invoke()
            stale = _check_stream(desktop, browser, original, "2")
            destroyed = []
            stale.bind("<Destroy>", lambda event: destroyed.append(event.widget) if event.widget is stale else None, add="+")
            tree.selection_set("5")
            tree.focus("5")
            desktop.root.update()
            ordinary = _check_stream(desktop, browser, original, "5")
            assert ordinary is not stale and destroyed == [stale]
            _check_tcp_only_timeline(desktop, ordinary, "timeline_http_unavailable")
            assert timing_read.call_count == 2
            ordinary.nametowidget("content.close").invoke()

            unchanged_capture = original.read_bytes()
            cached_syn = socket.accepted_ns + _FRAME_TIMES[2] + 1
            with project._db:
                project._db.execute("UPDATE offline_packets SET timestamp_ns = ? WHERE source_id = ? AND number = 2",
                                    (str(cached_syn), browser._active_source.source_id))
            browser._pair_button.invoke()
            browser._http_find.invoke()
            assert browser._selected_packet().timestamp_ns == cached_syn and tree.selection() == ("2",)
            mismatched = _check_stream(desktop, browser, original, "2")
            _check_tcp_only_timeline(desktop, mismatched, "timeline_opening_mismatch")
            assert timing_read.call_count == 3 and original.read_bytes() == unchanged_capture
        preview_read.assert_not_called()
        full_read.assert_not_called()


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
        _check_acceptance_time(client_socket.accepted_ns, started, ended)
        stored = app._project.get(int(original_row))
        assert client_socket.accepted_ns <= stored.started_ns
        timing = HttpTimelineTiming(client_socket.accepted_ns, stored.started_ns, stored.duration_ns)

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
        if reconstruction_available():
            _check_explicit_http_candidate(desktop, browser, original, original_row)
        _check_timelines(desktop, browser, original, original_row, client_socket, timing)
        assert expected_scope in browser._summary.cget("text")

        desktop.search_with_keyboard("no-matching-http-tcp-fixture", app.history, matches=False)
        browser._http_back.invoke()
        desktop.until(lambda: not browser.window.winfo_viewable() and app.history.selection() == (original_row,),
                      "Back returned to the original HTTP exchange")
        assert "tcp_stream" not in browser.window.children
        assert app.search.get() == "inventory-check"
        assert app.history.exists(other_row)
        assert app.history.focus() == original_row
        desktop.until(lambda: desktop.root.focus_get() is app.history, "HTTP history widget focus after Back")
        assert REQUEST_PRETTY in app.request_text.get("1.0", "end-1c")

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
