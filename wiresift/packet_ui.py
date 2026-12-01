"""Desktop view of metadata imported from PCAP and PCAPNG files."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
import sqlite3
import sys
import tkinter as tk
from tkinter import filedialog, ttk

from .l10n import translate
from .model import HttpClientSocket
from .packet_archive import (
    HTTP_CLIENT_OPENING_LIMIT, ImportSummary, PacketArchive, PacketRow, TcpEndpointPair, _QUERY_LENGTH,
)
from .tcp_reconstruction import reconstruction_available
from .tcp_stream_ui import TcpStreamWindow


_SOURCE_PAGE = 40
_PACKET_PAGE = 100
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TCP_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
_SOURCE_COLUMNS = ("packets_capture_source", "packets_count")
_PACKET_COLUMNS = (
    "packets_frame", "diag_time", "packets_source", "packets_destination",
    "packets_direction", "packets_captured_bytes",
)


@dataclass(frozen=True, slots=True)
class _PairView:
    pair: TcpEndpointPair
    previous_query: str
    previous_search: str
    previous_cursors: tuple[int | None, ...]
    previous_frame: str


@dataclass(frozen=True, slots=True)
class _HttpContext:
    exchange_id: int
    socket: HttpClientSocket
    return_to_http: Callable[[], None]


class PacketWindow:
    """Browse archived metadata on the desktop connection."""

    def __init__(
        self, parent: tk.Misc, archive: PacketArchive,
        start_import: Callable[[Path], None], language: Callable[[], str],
        *, number: Callable[[int], str] = str,
        database_errors: tuple[type[Exception], ...] = (sqlite3.Error,),
    ) -> None:
        self.window = tk.Toplevel(parent)
        self._parent = parent
        self.window.geometry("1120x665")
        self.window.minsize(775, 460)
        self._archive = archive
        self._start_import = start_import
        self._language = language
        self._number = number
        self._database_errors = database_errors
        self.search = tk.StringVar(self.window)
        self._query = ""
        self._notice: tuple[str, dict[str, str]] | None = None
        self._source_cursors: list[int | None] = [None]
        self._packet_cursors: list[int | None] = [None]
        self._packet_jump: int | None = None
        self._packet_visibility_task: str | None = None
        self._older_source: int | None = None
        self._older_packet: int | None = None
        self._source_rows: dict[str, ImportSummary] = {}
        self._packet_rows: dict[str, PacketRow] = {}
        self._active_source: ImportSummary | None = None
        self._pair_view: _PairView | None = None
        self._http_context: _HttpContext | None = None
        self._http_candidates: list[PacketRow] = []
        self._http_pair_view: _PairView | None = None
        self._build()
        self.retranslate()
        self.refresh()

    def _tr(self, key: str, **values: str) -> str:
        return translate(self._language(), key, **values)

    def _build(self) -> None:
        root = ttk.Frame(self.window, padding=12)
        root.pack(fill=tk.BOTH, expand=True)
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(3, weight=1)

        actions = ttk.Frame(root)
        actions.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.import_button = ttk.Button(actions, command=self._choose_capture)
        self.import_button.pack(side=tk.LEFT)
        self._stream_button = ttk.Button(actions, name="reconstruct", command=self._open_tcp_stream)
        self._close_button = ttk.Button(actions, command=self.window.destroy)
        self._close_button.pack(side=tk.RIGHT)
        self._stream_button.pack(side=tk.RIGHT, padx=(0, 6))
        self._http_panel = ttk.Frame(root)
        self._http_panel.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self._http_panel.grid_remove()
        self._http_panel.columnconfigure(1, weight=1)
        self._http_label = ttk.Label(self._http_panel)
        self._http_label.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 4))
        self._http_find = ttk.Button(self._http_panel, command=self._find_http_opening, name="find_opening")
        self._http_find.grid(row=1, column=0, sticky="w")
        self._http_back = ttk.Button(self._http_panel, command=self._return_to_http, name="back_to_http")
        self._http_back.grid(row=1, column=2, sticky="e")
        self._http_picker = ttk.Frame(self._http_panel)
        self._http_picker.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(5, 0))
        self._http_picker.grid_remove()
        self._http_picker.columnconfigure(1, weight=1)
        self._http_picker_label = ttk.Label(self._http_picker)
        self._http_picker_label.grid(row=0, column=0, sticky="w")
        self._http_choices = ttk.Combobox(self._http_picker, state="readonly", name="candidate_openings")
        self._http_choices.grid(row=0, column=1, sticky="ew", padx=6)
        self._http_open_choice = ttk.Button(self._http_picker, command=self._open_http_choice, name="open_candidate")
        self._http_open_choice.grid(row=0, column=2, sticky="e")
        self._notice_label = ttk.Label(root)
        self._notice_label.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self._notice_label.grid_remove()
        root.bind("<Configure>", self._wrap_header)

        panes = ttk.Panedwindow(root, orient=tk.HORIZONTAL)
        panes.grid(row=3, column=0, sticky="nsew")
        self._source_panel = ttk.LabelFrame(panes, padding=(6, 4))
        self._packet_panel = ttk.LabelFrame(panes, padding=(8, 4))
        panes.add(self._source_panel, weight=0)
        panes.add(self._packet_panel, weight=1)
        self._source_panel.columnconfigure(0, weight=1)
        self._source_panel.rowconfigure(0, weight=1)
        self.source_tree = self._tree(self._source_panel, _SOURCE_COLUMNS, (165, 70), 0)
        self.source_tree.bind("<<TreeviewSelect>>", lambda _event: self._source_selected())
        self.source_tree.bind("<Return>", self._find_http_opening_from_source)
        self.source_tree.bind("<KP_Enter>", self._find_http_opening_from_source)
        self._source_newer, self._source_older = self._pager(
            self._source_panel, 1, self._newer_sources, self._older_sources,
        )

        self._packet_panel.columnconfigure(0, weight=1)
        self._packet_panel.rowconfigure(2, weight=3)
        self._packet_panel.rowconfigure(4, weight=1)
        self._summary = ttk.Label(self._packet_panel, justify=tk.LEFT, wraplength=690)
        self._summary.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        self._packet_panel.bind(
            "<Configure>", lambda event: self._summary.configure(wraplength=max(200, event.width - 22)),
        )
        filters = ttk.Frame(self._packet_panel)
        filters.grid(row=1, column=0, sticky="ew", pady=(3, 5))
        filters.columnconfigure(1, weight=1)
        self._search_label = ttk.Label(filters)
        self._search_label.grid(row=0, column=0, padx=(0, 6))
        self.search_entry = ttk.Entry(filters, textvariable=self.search, width=1)
        self.search_entry.grid(row=0, column=1, sticky="ew")
        self.search_entry.bind("<Return>", self.apply_search)
        self._search_button = ttk.Button(filters, command=self.apply_search)
        self._search_button.grid(row=0, column=2, padx=(6, 0))
        self._pair_button = ttk.Button(filters, command=self._toggle_pair_view)
        self._pair_button.grid(row=0, column=3, padx=(6, 0))

        self.packet_tree = self._tree(self._packet_panel, _PACKET_COLUMNS, (62, 190, 149, 149, 98, 102), 2)
        self.packet_tree.bind("<<TreeviewSelect>>", lambda _event: self._packet_selected())
        self.packet_tree.bind("<Configure>", self._schedule_frame_visibility)
        self.packet_tree.bind("<Destroy>", self._cancel_frame_visibility)
        self.packet_tree.bind("<Return>", self._open_tcp_stream)
        self.packet_tree.bind("<KP_Enter>", self._open_tcp_stream)
        self._packet_newer, self._packet_older = self._pager(
            self._packet_panel, 3, self._newer_packets, self._older_packets,
        )
        self._endpoint_button = ttk.Button(self._packet_panel, command=self._search_source_endpoint)
        self._endpoint_button.grid(row=3, column=0, sticky="e", pady=(4, 0))
        detail_frame = ttk.Frame(self._packet_panel)
        detail_frame.grid(row=4, column=0, sticky="nsew", pady=(6, 0))
        detail_frame.rowconfigure(0, weight=1)
        detail_frame.columnconfigure(0, weight=1)
        self.details = tk.Text(detail_frame, height=4, wrap=tk.WORD, state=tk.DISABLED, takefocus=True)
        self.details.grid(row=0, column=0, sticky="nsew")
        for key in ("<Shift-Tab>", "<ISO_Left_Tab>"):
            self.details.bind(key, self._focus_before_details)
        detail_scroll = ttk.Scrollbar(detail_frame, orient=tk.VERTICAL, command=self.details.yview)
        detail_scroll.grid(row=0, column=1, sticky="ns")
        self.details.configure(yscrollcommand=detail_scroll.set)

        modifier = "Command" if sys.platform == "darwin" else "Control"
        self.window.bind(f"<{modifier}-f>", self._focus_search)
        self.window.bind("<Escape>", self._clear_pair_view)
        self.import_button.focus_set()

    @staticmethod
    def _tree(parent: ttk.LabelFrame, columns: Sequence[str], widths: Sequence[int], row: int) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.grid(row=row, column=0, sticky="nsew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", height=6)
        tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        for column, width in zip(columns, widths):
            tree.column(column, width=width, minwidth=42, stretch=column in {
                "packets_capture_source", "packets_source", "packets_destination",
            })
        return tree

    @staticmethod
    def _pager(parent: ttk.LabelFrame, row: int, newer, older) -> tuple[ttk.Button, ttk.Button]:
        pane = ttk.Frame(parent)
        pane.grid(row=row, column=0, sticky="w", pady=(4, 0))
        first = ttk.Button(pane, command=newer, width=9)
        first.pack(side=tk.LEFT)
        second = ttk.Button(pane, command=older, width=9)
        second.pack(side=tk.LEFT, padx=(5, 0))
        return first, second

    def retranslate(self) -> None:
        if not self.window.winfo_exists():
            return
        self.window.title(self._tr("packets_window"))
        self._source_panel.configure(text=self._tr("packets_capture_sources"))
        self._packet_panel.configure(text=self._tr("packets_count"))
        for widget, key in (
            (self.import_button, "packets_import"),
            (self._close_button, "close"),
            (self._search_label, "packets_filter"),
            (self._search_button, "packets_find"),
            (self._source_newer, "newer"),
            (self._source_older, "older"),
            (self._packet_newer, "newer"),
            (self._packet_older, "older"),
            (self._endpoint_button, "packets_find_source"),
            (self._stream_button, "tcp_stream_open"),
            (self._http_find, "http_tcp_find"),
            (self._http_back, "http_tcp_back"),
            (self._http_open_choice, "http_tcp_open_candidate"),
        ):
            widget.configure(text=self._tr(key))
        for tree, columns in ((self.source_tree, _SOURCE_COLUMNS), (self.packet_tree, _PACKET_COLUMNS)):
            for column in columns:
                tree.heading(column, text=self._tr(column))
        if self._notice is not None:
            self.show_notice(self._notice[0], **self._notice[1])
        for iid, summary in self._source_rows.items():
            self.source_tree.item(iid, values=(summary.name, self._number(summary.packet_count)))
        for iid, packet in self._packet_rows.items():
            self.packet_tree.item(iid, values=self._packet_values(packet))
        self._refresh_summary()
        self._packet_selected()
        self._label_newer_packet()
        self._render_http_context()

    def _wrap_header(self, event: tk.Event) -> None:
        width = max(1, event.width - 28)
        self._notice_label.configure(wraplength=width)
        self._http_label.configure(wraplength=width)

    def show_http_context(self, exchange_id: int, client_socket: HttpClientSocket, on_return: Callable[[], None]) -> None:
        self._close_tcp_stream()
        self._http_context = _HttpContext(exchange_id, client_socket, on_return)
        self._http_panel.grid()
        self._render_http_context()
        if self._notice is None:
            self.show_notice("http_tcp_select_capture")
        (self.import_button if self._active_source is None else self.source_tree).focus_force()

    def clear_http_context(self) -> None:
        if self._http_context is not None:
            self._close_tcp_stream()
            self._http_context = None
            self._http_panel.grid_remove()
            self._clear_http_results()
            if self._http_pair_view is not None and self._pair_view is self._http_pair_view:
                self._clear_pair_view(discard_on_error=True)
            self._http_pair_view = None

    def _render_http_context(self) -> None:
        if context := self._http_context:
            self._http_label.configure(text=self._tr(
                "http_tcp_context", id=str(context.exchange_id), client=context.socket.client_endpoint,
                listener=context.socket.listener_endpoint, time=self._time(context.socket.accepted_ns),
            ))
        self._http_find.configure(state=tk.NORMAL if self._active_source is not None else tk.DISABLED)
        self._render_http_choices()

    def _render_http_choices(self) -> None:
        if not self._http_candidates:
            self._http_picker.grid_remove()
            return
        selected = self._http_choices.current()
        label = self._tr("packets_frame")
        if len(self._http_candidates) == HTTP_CLIENT_OPENING_LIMIT:
            label = self._tr("http_tcp_bounded", count=self._number(HTTP_CLIENT_OPENING_LIMIT))
        self._http_picker_label.configure(text=label)
        self._http_choices.configure(values=tuple(
            self._tr("http_tcp_choice", frame=str(row.id), time=self._time(row.timestamp_ns).rsplit("T", 1)[-1],
                     section=self._number(row.section), interface=self._number(row.interface_id))
            for row in self._http_candidates
        ))
        self._http_choices.current(max(0, selected))
        self._http_picker.grid()

    def _clear_http_results(self) -> None:
        self._http_candidates.clear()
        self._http_choices.set("")
        self._render_http_choices()
        if self._notice is not None:
            key = self._notice[0]
            if key.startswith("http_tcp_") or key == "tcp_stream_engine_required":
                self.show_notice()

    def _return_to_http(self) -> None:
        if context := self._http_context:
            self._close_tcp_stream()
            self.window.withdraw()
            context.return_to_http()

    def _find_http_opening_from_source(self, _event: tk.Event) -> str | None:
        if self._http_context is None:
            return None
        self._find_http_opening()
        return "break"

    def _find_http_opening(self) -> None:
        context, source = self._http_context, self._active_source
        if context is None or source is None:
            return
        self._clear_http_results()
        socket = context.socket
        try:
            rows = self._archive.http_client_openings(
                source.source_id, socket.client_endpoint, socket.listener_endpoint, socket.accepted_ns,
            )
        except self._database_errors:
            self.show_notice("history_error")
            return
        if not rows:
            self.show_notice("http_tcp_no_opening")
        elif len(rows) > 1:
            self._http_candidates = rows
            self._render_http_choices()
            self.show_notice("http_tcp_multiple")
            self._http_choices.focus_set()
        else:
            self._show_http_opening(context.socket, source, rows[0])

    def _open_http_choice(self) -> None:
        index = self._http_choices.current()
        context, source = self._http_context, self._active_source
        if context is not None and source is not None and 0 <= index < len(self._http_candidates):
            self._show_http_opening(context.socket, source, self._http_candidates[index])

    def _show_http_opening(self, socket: HttpClientSocket, source: ImportSummary, row: PacketRow) -> None:
        pair = TcpEndpointPair(row.section, row.interface_id, socket.client_endpoint, socket.listener_endpoint)
        previous = self._pair_view
        if self._jump_tcp_frame(source, pair, row.id, force_pair=True):
            self._close_tcp_stream()
            if self._pair_view is not previous:
                self._http_pair_view = self._pair_view
            self.show_notice("http_tcp_candidate", frame=str(row.id))
        else:
            self.show_notice("history_error")

    def show_notice(self, key: str | None = None, **values: str) -> None:
        if self.window.winfo_exists():
            self._notice = None if key is None else (key, values)
            if key is None:
                self._notice_label.grid_remove()
            else:
                self._notice_label.configure(text=self._tr(key, **values))
                self._notice_label.grid()

    def set_importing(self, active: bool) -> None:
        if self.window.winfo_exists():
            self.import_button.configure(state=tk.DISABLED if active else tk.NORMAL)

    def _choose_capture(self) -> None:
        filename = filedialog.askopenfilename(
            parent=self.window, title=self._tr("packets_import"),
            filetypes=((self._tr("packets_capture_file_type"), ("*.pcap", "*.pcapng")),
                       (self._tr("all_files"), "*")),
        )
        if filename:
            self._start_import(Path(filename))

    def refresh(self, source_id: int | None = None) -> None:
        if self.window.winfo_exists():
            self._source_cursors[:] = [None]
            self._load_sources(source_id)

    def _load_sources(self, source_id: int | None = None) -> None:
        if source_id is None and self._active_source is not None:
            source_id = self._active_source.source_id
        try:
            rows = self._archive.sources(limit=_SOURCE_PAGE + 1, before_id=self._source_cursors[-1])
        except self._database_errors:
            self.show_notice("history_error")
            return
        self._older_source = rows[_SOURCE_PAGE - 1].source_id if len(rows) > _SOURCE_PAGE else None
        rows = rows[:_SOURCE_PAGE]
        self._source_rows = {str(row.source_id): row for row in rows}
        self.source_tree.delete(*self.source_tree.get_children())
        for iid, row in self._source_rows.items():
            self.source_tree.insert("", tk.END, iid=iid, values=(row.name, self._number(row.packet_count)))
        self._source_newer.configure(state=tk.NORMAL if len(self._source_cursors) > 1 else tk.DISABLED)
        self._source_older.configure(state=tk.NORMAL if self._older_source else tk.DISABLED)
        if rows:
            iid = str(source_id) if str(source_id) in self._source_rows else str(rows[0].source_id)
            self.source_tree.selection_set(iid)
            self.source_tree.focus(iid)
        self._source_selected()

    def _source_selected(self) -> None:
        selection = self.source_tree.selection()
        summary = self._source_rows.get(selection[0]) if selection else None
        if summary == self._active_source:
            return
        if self._pair_view is not None:
            self._restore_search(self._pair_view)
        if self._http_context is not None:
            self._close_tcp_stream()
        self._active_source = summary
        self._http_pair_view = None
        self._clear_http_results()
        self._render_http_context()
        self._packet_cursors[:] = [None]
        self._packet_jump = None
        self._label_newer_packet()
        self._packet_rows.clear()
        self.packet_tree.delete(*self.packet_tree.get_children())
        self._packet_newer.configure(state=tk.DISABLED)
        self._packet_older.configure(state=tk.DISABLED)
        self._packet_selected()
        self._refresh_summary()
        self._load_packets(preserve_selection=False)

    def _refresh_summary(self) -> None:
        source = self._active_source
        state = tk.NORMAL if source else tk.DISABLED
        self.search_entry.configure(state=state)
        self._search_button.configure(state=state)
        if source is None:
            self._summary.configure(text=self._tr("packets_no_sources"))
            return
        if self._pair_view is not None:
            self._summary.configure(text=self._pair_summary(source, self._pair_view.pair))
            return
        summary = self._tr(
            "packets_summary", packets=self._number(source.packet_count),
            tcp=self._number(source.tcp_packet_count), truncated=self._number(source.truncated_packets),
        )
        if source.reported_packet_drops is None:
            drops = self._tr("packets_no_drop_reports")
        else:
            drops = self._tr(
                "packets_drop_reports", count=self._number(source.reported_packet_drops),
                reports=self._number(source.packet_drop_reports),
            )
        lines = [summary, drops]
        if source.unsupported_sections:
            lines.append(self._tr("packets_skipped_sections", count=self._number(source.unsupported_sections)))
        if source.statistics_count:
            try:
                reports = self._archive.statistics(source.source_id, limit=1)
            except self._database_errors:
                self.show_notice("history_error")
            else:
                if reports:
                    latest = reports[0]
                    lines.append(self._tr(
                        "packets_latest_report", section=self._number(latest.section),
                        interface=self._number(latest.interface_id), interface_drops=self._count(latest.interface_drops),
                        os_drops=self._count(latest.operating_system_drops),
                    ))
        self._summary.configure(text="\n".join(lines))

    def _pair_summary(self, source: ImportSummary, pair: TcpEndpointPair) -> str:
        lines = [self._tr(
            "packets_pair_scope", source=str(source.source_id), section=self._number(pair.section),
            interface=self._number(pair.interface_id), first=pair.first, second=pair.second,
        )]
        directions = (("packets_pair_forward", pair.first), ("packets_pair_reverse", pair.second))
        if pair.first == pair.second:
            directions = (("packets_pair_same_endpoint", pair.first),)
        for label, endpoint in directions:
            lengths = [row.captured_payload_bytes for row in self._packet_rows.values() if row.source_endpoint == endpoint]
            captured = sum(length for length in lengths if length is not None) if None not in lengths else None
            lines.append(self._tr(
                "packets_pair_page", direction=self._tr(label), frames=self._number(len(lengths)),
                captured=self._count(captured),
            ))
        lines.append(self._tr("packets_pair_limit"))
        return "\n".join(lines)

    def _count(self, value: int | None) -> str:
        return self._tr("packets_unknown") if value is None else self._number(value)

    def _time(self, timestamp_ns: int | None) -> str:
        if timestamp_ns is None:
            return self._tr("packets_unknown")
        seconds, fraction = divmod(timestamp_ns, 1_000_000_000)
        try:
            value = _EPOCH + timedelta(seconds=seconds)
        except OverflowError:
            return self._tr("packets_time_outside_range")
        return f"{value.isoformat(timespec='seconds')[:-6]}.{fraction:09d}Z"

    def _direction(self, value: str | None) -> str:
        if value in ("inbound", "outbound"):
            return self._tr(f"packets_{value}")
        return self._tr("packets_unknown")

    def _packet_values(self, packet: PacketRow) -> tuple:
        return (
            self._number(packet.id), self._time(packet.timestamp_ns),
            packet.source_endpoint or "", packet.destination_endpoint or "",
            self._direction(packet.direction), self._number(packet.captured_bytes),
        )

    def _read_packet_page(
        self, query: str, before_id: int | None, pair: TcpEndpointPair | None,
    ) -> list[PacketRow] | None:
        source = self._active_source
        if source is None:
            return []
        try:
            return self._archive.packets(source.source_id, query, pair=pair, limit=_PACKET_PAGE + 1, before_id=before_id)
        except self._database_errors:
            self.show_notice("history_error")
            return None

    def _load_packets(
        self, *, query: str | None = None, cursors: Sequence[int | None] | None = None, preserve_selection: bool = True,
    ) -> None:
        query = self._query if query is None else query
        cursors = self._packet_cursors if cursors is None else cursors
        pair = self._pair_view.pair if self._pair_view else None
        rows = self._read_packet_page(query, cursors[-1], pair)
        if rows is None:
            return
        self._query = query
        self._packet_cursors[:] = cursors
        if len(cursors) == 1:
            self._packet_jump = None
        selection = self.packet_tree.selection() if preserve_selection else ()
        self._render_packet_page(rows, selection[0] if selection else None)

    def _render_packet_page(self, rows: list[PacketRow], selected: str | None) -> None:
        self._older_packet = rows[_PACKET_PAGE - 1].id if len(rows) > _PACKET_PAGE else None
        rows = rows[:_PACKET_PAGE]
        self._packet_rows = {str(packet.id): packet for packet in rows}
        self.packet_tree.delete(*self.packet_tree.get_children())
        for iid, packet in self._packet_rows.items():
            self.packet_tree.insert("", tk.END, iid=iid, values=self._packet_values(packet))
        self._packet_newer.configure(state=tk.NORMAL if len(self._packet_cursors) > 1 else tk.DISABLED)
        self._label_newer_packet()
        self._packet_older.configure(state=tk.NORMAL if self._older_packet else tk.DISABLED)
        if rows:
            iid = selected if selected in self._packet_rows else str(rows[0].id)
            self.packet_tree.selection_set(iid)
            self.packet_tree.focus(iid)
            self.packet_tree.see(iid)
        self._packet_selected()
        if self._pair_view is not None:
            self._refresh_summary()

    def _label_newer_packet(self) -> None:
        cursors = self._packet_cursors
        key = "tcp_stream_latest" if len(cursors) == 2 and cursors[-1] == self._packet_jump else "newer"
        self._packet_newer.configure(text=self._tr(key))

    def _selected_packet(self) -> PacketRow | None:
        selection = self.packet_tree.selection()
        return self._packet_rows.get(selection[0]) if selection else None

    def _packet_selected(self) -> None:
        packet = self._selected_packet()
        can_find = packet is not None and packet.source_endpoint is not None
        can_show_pair = can_find and packet is not None and packet.destination_endpoint is not None
        pair_active = self._pair_view is not None
        self._endpoint_button.configure(state=tk.NORMAL if can_find and not pair_active else tk.DISABLED)
        self._pair_button.configure(
            text=self._tr("packets_clear_pair" if pair_active else "packets_show_pair"),
            state=tk.NORMAL if pair_active or can_show_pair else tk.DISABLED,
        )
        self._stream_button.configure(state=tk.NORMAL if can_show_pair else tk.DISABLED)
        if packet is None:
            keys = "packets_select_source" if self._active_source is None else "packets_no_packets"
            lines = [self._tr(keys)]
        else:
            lines = self._packet_details(packet)
        self.details.configure(state=tk.NORMAL)
        self.details.delete("1.0", tk.END)
        self.details.insert("1.0", "\n".join(lines))
        self.details.configure(state=tk.DISABLED)

    def _packet_details(self, packet: PacketRow) -> list[str]:
        lines = [
            self._tr(
                "packets_record", frame=self._number(packet.id), section=self._number(packet.section),
                interface=self._number(packet.interface_id), link_type=str(packet.link_type),
            ),
            self._tr(
                "packets_lengths", captured=self._number(packet.captured_bytes), wire=self._number(packet.wire_bytes),
                drops=self._count(packet.reported_drops),
            ),
        ]
        if packet.truncated:
            lines.append(self._tr("packets_truncated"))
        elif packet.inconsistent_length:
            lines.append(self._tr("packets_length_inconsistent"))
        if packet.timestamp_ticks is not None and self._time(packet.timestamp_ns) == self._tr("packets_time_outside_range"):
            lines.append(self._tr("packets_timestamp_ticks", ticks=str(packet.timestamp_ticks)))
        if packet.decode_issue is not None:
            lines.append(self._tr(f"packets_decode_{packet.decode_issue}"))
        if packet.flags is not None:
            flags = [label for bit, label in enumerate(_TCP_FLAGS) if packet.flags & (1 << bit)]
            if packet.flags & 0x100:
                flags.append("0x100")
            lines.append(self._tr(
                "packets_tcp", flags=" ".join(flags) or "—", sequence=str(packet.sequence),
                acknowledgment=str(packet.acknowledgment), captured=self._count(packet.captured_payload_bytes),
                total=self._count(packet.payload_bytes),
            ))
        return lines

    def apply_search(self, _event=None) -> None:
        query = self.search.get()
        if len(query) > _QUERY_LENGTH:
            self.show_notice("packets_query_too_long")
            return
        if self._notice is not None and self._notice[0] == "packets_query_too_long":
            self.show_notice()
        self._load_packets(query=query, cursors=(None,))

    def _focus_search(self, _event) -> str:
        self.search_entry.focus_set()
        self.search_entry.selection_range(0, tk.END)
        return "break"

    def _schedule_frame_visibility(self, _event) -> None:
        if self._packet_visibility_task is None:
            self._packet_visibility_task = self.packet_tree.after_idle(self._keep_selected_frame_visible)

    def _keep_selected_frame_visible(self) -> None:
        self._packet_visibility_task = None
        if selected := self.packet_tree.selection():
            self.packet_tree.see(selected[0])

    def _cancel_frame_visibility(self, _event) -> None:
        if self._packet_visibility_task is not None:
            self.packet_tree.after_cancel(self._packet_visibility_task)
            self._packet_visibility_task = None

    def _focus_before_details(self, _event) -> str:
        self.details.tk_focusPrev().focus_set()
        return "break"

    def _search_source_endpoint(self) -> None:
        packet = self._selected_packet()
        if packet is not None and packet.source_endpoint is not None:
            self.search.set(packet.source_endpoint)
            self.apply_search()
            self.search_entry.focus_set()

    def _close_tcp_stream(self) -> None:
        if stream := self.window.children.get("tcp_stream"):
            stream.destroy()

    def _open_tcp_stream(self, _event=None) -> str:
        source, packet = self._active_source, self._selected_packet()
        if source is None or packet is None or packet.source_endpoint is None or packet.destination_endpoint is None:
            return "break"
        if stream := self.window.children.get("tcp_stream"):
            stream.lift()
            return "break"
        if not reconstruction_available():
            self.show_notice("tcp_stream_engine_required")
            return "break"
        name = self.window.winfo_name()
        http_context = self._http_context
        filename = filedialog.askopenfilename(
            parent=self.window, title=self._tr("tcp_stream_choose"),
            filetypes=((self._tr("packets_capture_file_type"), ("*.pcap", "*.pcapng")),
                       (self._tr("all_files"), "*")),
        )
        if (
            not filename or self._parent.children.get(name) is not self.window or self.window.state() == "withdrawn"
            or self._http_context is not http_context or self._active_source != source or self._selected_packet() != packet
            or "tcp_stream" in self.window.children
        ):
            return "break"
        self.show_notice()
        pair = TcpEndpointPair(packet.section, packet.interface_id, packet.source_endpoint, packet.destination_endpoint)
        TcpStreamWindow(
            self.window, Path(filename), source, pair, packet.id, partial(translate, self._language()),
            jump=lambda frame: self._jump_tcp_frame(source, pair, frame),
            restore_focus=self.packet_tree.focus_set,
        )
        return "break"

    def _jump_tcp_frame(self, source: ImportSummary, pair: TcpEndpointPair, frame: int, *, force_pair: bool = False) -> bool:
        if self._active_source != source:
            return False
        selected = str(frame)
        if selected not in self._packet_rows or (force_pair and (self._pair_view is None or self._pair_view.pair != pair)):
            rows = self._read_packet_page("", frame + 1, pair)
            if not rows or rows[0].id != frame:
                return False
            previous = self._pair_view
            if previous is None:
                selection = self.packet_tree.selection()
                previous = _PairView(
                    pair, self._query, self.search.get(), tuple(self._packet_cursors),
                    selection[0] if selection else selected,
                )
            self._pair_view = _PairView(
                pair, previous.previous_query, previous.previous_search, previous.previous_cursors,
                previous.previous_frame,
            )
            self._query = ""
            self.search.set("")
            self._packet_cursors[:] = [None, frame + 1]
            self._packet_jump = frame + 1
            self._render_packet_page(rows, selected)
        self.packet_tree.selection_set(selected)
        self.packet_tree.focus(selected)
        self.packet_tree.see(selected)
        self.packet_tree.focus_set()
        return True

    def _toggle_pair_view(self) -> None:
        if self._pair_view is not None:
            self._clear_pair_view()
            return
        packet = self._selected_packet()
        if packet is None or packet.source_endpoint is None or packet.destination_endpoint is None:
            return
        pair = TcpEndpointPair(packet.section, packet.interface_id, packet.source_endpoint, packet.destination_endpoint)
        rows = self._read_packet_page("", None, pair)
        if rows is None:
            return
        selected = str(packet.id)
        self._pair_view = _PairView(pair, self._query, self.search.get(), tuple(self._packet_cursors), selected)
        self._query = ""
        self.search.set("")
        self._packet_cursors[:] = [None]
        self._packet_jump = None
        self._render_packet_page(rows, selected)
        self.packet_tree.focus_set()

    def _restore_search(self, view: _PairView) -> None:
        self._pair_view = None
        self._query = view.previous_query
        self.search.set(view.previous_search)

    def _clear_pair_view(self, _event=None, *, discard_on_error: bool = False) -> str | None:
        view = self._pair_view
        if view is None:
            return None
        rows = self._read_packet_page(view.previous_query, view.previous_cursors[-1], None)
        if rows is not None or discard_on_error:
            self._restore_search(view)
            self._packet_cursors[:] = view.previous_cursors
            self._packet_jump = None
            self._render_packet_page(rows or [], view.previous_frame)
            self._refresh_summary()
            self.packet_tree.focus_set()
        return "break"

    def _older_sources(self) -> None:
        if self._older_source is not None:
            self._source_cursors.append(self._older_source)
            self._load_sources()

    def _newer_sources(self) -> None:
        if len(self._source_cursors) > 1:
            self._source_cursors.pop()
            self._load_sources()

    def _older_packets(self) -> None:
        if self._older_packet is not None:
            self._load_packets(cursors=(*self._packet_cursors, self._older_packet), preserve_selection=False)

    def _newer_packets(self) -> None:
        if len(self._packet_cursors) > 1:
            self._load_packets(cursors=self._packet_cursors[:-1], preserve_selection=False)
