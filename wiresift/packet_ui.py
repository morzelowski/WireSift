"""Desktop view of metadata imported from PCAP and PCAPNG files."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import sys
import tkinter as tk
from tkinter import filedialog, ttk

from .packet_archive import ImportSummary, PacketArchive, PacketRow, _QUERY_LENGTH


_SOURCE_PAGE = 40
_PACKET_PAGE = 100
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TCP_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
_SOURCE_COLUMNS = ("packets_capture_source", "packets_count")
_PACKET_COLUMNS = (
    "packets_frame", "diag_time", "packets_source", "packets_destination",
    "packets_direction", "packets_captured_bytes",
)


class PacketWindow:
    """Browse archived metadata on the desktop connection."""

    def __init__(
        self, parent: tk.Misc, archive: PacketArchive,
        start_import: Callable[[Path], None], tr: Callable[..., str],
        *, number: Callable[[int], str] = str,
        database_errors: tuple[type[Exception], ...] = (sqlite3.Error,),
    ) -> None:
        self.window = tk.Toplevel(parent)
        self.window.geometry("1120x665")
        self.window.minsize(775, 420)
        self._archive = archive
        self._start_import = start_import
        self._tr = tr
        self._number = number
        self._database_errors = database_errors
        self.search = tk.StringVar(self.window)
        self._query = ""
        self._notice: tuple[str, dict[str, str]] | None = None
        self._source_cursors: list[int | None] = [None]
        self._packet_cursors: list[int | None] = [None]
        self._older_source: int | None = None
        self._older_packet: int | None = None
        self._source_rows: dict[str, ImportSummary] = {}
        self._packet_rows: dict[str, PacketRow] = {}
        self._active_source: ImportSummary | None = None
        self._build()
        self.retranslate()
        self.refresh()

    def _build(self) -> None:
        root = ttk.Frame(self.window, padding=12)
        root.pack(fill=tk.BOTH, expand=True)
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(1, weight=1)

        actions = ttk.Frame(root)
        actions.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.import_button = ttk.Button(actions, command=self._choose_capture)
        self.import_button.pack(side=tk.LEFT)
        self._notice_label = ttk.Label(actions, wraplength=584)
        self._notice_label.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        self._close_button = ttk.Button(actions, command=self.window.destroy)
        self._close_button.pack(side=tk.RIGHT)

        panes = ttk.Panedwindow(root, orient=tk.HORIZONTAL)
        panes.grid(row=1, column=0, sticky="nsew")
        self._source_panel = ttk.LabelFrame(panes, padding=(6, 4))
        self._packet_panel = ttk.LabelFrame(panes, padding=(8, 4))
        panes.add(self._source_panel, weight=0)
        panes.add(self._packet_panel, weight=1)
        self._source_panel.columnconfigure(0, weight=1)
        self._source_panel.rowconfigure(0, weight=1)
        self.source_tree = self._tree(self._source_panel, _SOURCE_COLUMNS, (165, 70), 0)
        self.source_tree.bind("<<TreeviewSelect>>", lambda _event: self._source_selected())
        self._source_newer, self._source_older = self._pager(
            self._source_panel, 1, self._newer_sources, self._older_sources,
        )

        self._packet_panel.columnconfigure(0, weight=1)
        self._packet_panel.rowconfigure(2, weight=1)
        self._summary = ttk.Label(self._packet_panel, justify=tk.LEFT, wraplength=690)
        self._summary.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        self._packet_panel.bind(
            "<Configure>", lambda event: self._summary.configure(wraplength=max(200, event.width - 22)),
        )
        filters = ttk.Frame(self._packet_panel)
        filters.grid(row=1, column=0, sticky="ew", pady=(3, 5))
        self._search_label = ttk.Label(filters)
        self._search_label.pack(side=tk.LEFT, padx=(0, 6))
        self.search_entry = ttk.Entry(filters, textvariable=self.search, width=20)
        self.search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.search_entry.bind("<Return>", self.apply_search)
        self._search_button = ttk.Button(filters, command=self.apply_search)
        self._search_button.pack(side=tk.LEFT, padx=(6, 0))

        self.packet_tree = self._tree(self._packet_panel, _PACKET_COLUMNS, (62, 190, 149, 149, 98, 102), 2)
        self.packet_tree.bind("<<TreeviewSelect>>", lambda _event: self._packet_selected())
        self._packet_newer, self._packet_older = self._pager(
            self._packet_panel, 3, self._newer_packets, self._older_packets,
        )
        self._endpoint_button = ttk.Button(self._packet_panel, command=self._search_source_endpoint)
        self._endpoint_button.grid(row=3, column=0, sticky="e", pady=(4, 0))
        self.details = tk.Text(self._packet_panel, height=8, wrap=tk.WORD, state=tk.DISABLED)
        self.details.grid(row=4, column=0, sticky="ew", pady=(6, 0))

        modifier = "Command" if sys.platform == "darwin" else "Control"
        self.window.bind(f"<{modifier}-f>", self._focus_search)
        self.import_button.focus_set()

    @staticmethod
    def _tree(parent: ttk.LabelFrame, columns: Sequence[str], widths: Sequence[int], row: int) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.grid(row=row, column=0, sticky="nsew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", height=11)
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

    def show_notice(self, key: str | None = None, **values: str) -> None:
        if self.window.winfo_exists():
            self._notice = None if key is None else (key, values)
            self._notice_label.configure(text="" if key is None else self._tr(key, **values))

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
        self._active_source = summary
        self._packet_cursors[:] = [None]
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

    def _load_packets(self, *, preserve_selection: bool = True) -> None:
        source = self._active_source
        try:
            rows = self._archive.packets(
                source.source_id, self._query, limit=_PACKET_PAGE + 1, before_id=self._packet_cursors[-1],
            ) if source else []
        except self._database_errors:
            self.show_notice("history_error")
            return
        self._older_packet = rows[_PACKET_PAGE - 1].id if len(rows) > _PACKET_PAGE else None
        rows = rows[:_PACKET_PAGE]
        self._packet_rows = {str(packet.id): packet for packet in rows}
        selection = self.packet_tree.selection() if preserve_selection else ()
        self.packet_tree.delete(*self.packet_tree.get_children())
        for iid, packet in self._packet_rows.items():
            self.packet_tree.insert("", tk.END, iid=iid, values=self._packet_values(packet))
        self._packet_newer.configure(state=tk.NORMAL if len(self._packet_cursors) > 1 else tk.DISABLED)
        self._packet_older.configure(state=tk.NORMAL if self._older_packet else tk.DISABLED)
        if rows:
            iid = selection[0] if selection and selection[0] in self._packet_rows else str(rows[0].id)
            self.packet_tree.selection_set(iid)
            self.packet_tree.focus(iid)
        self._packet_selected()

    def _selected_packet(self) -> PacketRow | None:
        selection = self.packet_tree.selection()
        return self._packet_rows.get(selection[0]) if selection else None

    def _packet_selected(self) -> None:
        packet = self._selected_packet()
        can_find = packet is not None and packet.source_endpoint is not None
        self._endpoint_button.configure(state=tk.NORMAL if can_find else tk.DISABLED)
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
        self._query = query
        self._packet_cursors[:] = [None]
        self._load_packets()

    def _focus_search(self, _event) -> str:
        self.search_entry.focus_set()
        self.search_entry.selection_range(0, tk.END)
        return "break"

    def _search_source_endpoint(self) -> None:
        packet = self._selected_packet()
        if packet is not None and packet.source_endpoint is not None:
            self.search.set(packet.source_endpoint)
            self.apply_search()
            self.search_entry.focus_set()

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
            self._packet_cursors.append(self._older_packet)
            self._load_packets(preserve_selection=False)

    def _newer_packets(self) -> None:
        if len(self._packet_cursors) > 1:
            self._packet_cursors.pop()
            self._load_packets(preserve_selection=False)
