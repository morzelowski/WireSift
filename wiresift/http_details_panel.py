"""Read-only structured details for the selected HTTP history record."""

from __future__ import annotations

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk

from .message_inspector import visible_text
from .model import HttpExchangePreview, HttpMessagePreview


HEADER_ROW_LIMIT = 100
HEADER_CELL_LIMIT = 4096
SUMMARY_METHOD_LIMIT = 24


def _header_cell(text: str) -> str:
    preview = visible_text(text[:HEADER_CELL_LIMIT], multiline=False)
    return preview + "…" if len(text) > HEADER_CELL_LIMIT else preview


class HttpDetailsPanel(ttk.Frame):
    def __init__(self, parent: tk.Misc, tr: Callable[..., str]) -> None:
        super().__init__(parent, name="http_details", padding=8)
        self._tr = tr
        self._record: tuple[str, HttpExchangePreview] | None = None
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

        self._heading = ttk.Label(self, name="heading", style="Section.TLabel")
        self._heading.grid(row=0, column=0, columnspan=2, sticky="w")
        self._summary = ttk.Label(self, name="summary", style="Muted.TLabel", justify="left")
        self._summary.grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 5))

        switches = ttk.Frame(self, name="directions")
        switches.grid(row=2, column=0, columnspan=2, sticky="w")
        self._direction = tk.StringVar(self, "request")
        self._direction_buttons = {}
        for column, direction in enumerate(("request", "response")):
            button = ttk.Radiobutton(
                switches, name=direction, variable=self._direction, value=direction, command=self._show_headers,
                state="disabled",
            )
            button.grid(row=0, column=column, padx=(0, 7))
            self._direction_buttons[direction] = button

        self._size = ttk.Label(self, name="size", style="Muted.TLabel")
        self._size.grid(row=3, column=0, columnspan=2, sticky="w", pady=(2, 5))
        self.headers = ttk.Treeview(
            self, name="headers", columns=("name", "value"), show="headings", selectmode="browse", height=4,
        )
        self.headers.column("name", width=100, minwidth=56)
        self.headers.column("value", width=112, minwidth=66)
        self.headers.grid(row=4, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.headers.yview)
        scroll.grid(row=4, column=1, sticky="ns")
        self.headers.configure(yscrollcommand=scroll.set)
        self.headers.bind("<<TreeviewSelect>>", self._show_value)

        self._notice = ttk.Label(self, name="notice", style="Muted.TLabel", justify="left")
        self._notice.grid(row=5, column=0, columnspan=2, sticky="w", pady=(3, 0))
        value_row = ttk.Frame(self, name="selected")
        value_row.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        value_row.columnconfigure(1, weight=1)
        self._value_label = ttk.Label(value_row, style="Muted.TLabel")
        self._value_label.grid(row=0, column=0, sticky="w", padx=(0, 5))
        self._value = tk.StringVar(self)
        self._value_entry = ttk.Entry(
            value_row, name="value", textvariable=self._value, state="disabled", style="Inspector.TEntry", width=1,
        )
        self._value_entry.grid(row=0, column=1, sticky="ew")
        self.bind("<Configure>", self._wrap_labels)
        self.retranslate()

    def set_compact(self, compact: bool) -> None:
        self.configure(padding=4 if compact else 8)
        self.headers.configure(style="Compact.Treeview" if compact else "Treeview")
        self._summary.grid_configure(pady=(1, 2) if compact else (2, 5))
        self._value_entry.master.grid_configure(pady=(2, 0) if compact else (5, 0))
        for label in (self._heading, self._size):
            if compact:
                label.grid_remove()
            else:
                label.grid()

    def render(self, exchange_id: str | None, preview: HttpExchangePreview | None) -> None:
        record = (exchange_id, preview) if exchange_id is not None and preview is not None else None
        if self._record == record:
            return
        self._record = record
        self._render_summary()
        self._show_headers()

    def retranslate(self) -> None:
        self._heading.configure(text=self._tr("http_details"))
        for direction, button in self._direction_buttons.items():
            button.configure(text=self._tr(direction))
        self.headers.heading("name", text=self._tr("http_details_name"))
        self.headers.heading("value", text=self._tr("http_details_value"))
        self._value_label.configure(text=self._tr("http_details_value"))
        self._render_summary()
        self._render_header_labels(self._message())

    def _wrap_labels(self, event: tk.Event) -> None:
        width = max(120, event.width - 16)
        if int(self._summary.cget("wraplength") or 0) != width:
            self._summary.configure(wraplength=width)
            self._notice.configure(wraplength=width)
            self.event_generate("<<HttpDetailsChanged>>", when="tail")

    def _render_summary(self) -> None:
        if self._record is None:
            summary = self._tr("inspector_empty")
        else:
            exchange_id, preview = self._record
            method = visible_text(preview.method[:SUMMARY_METHOD_LIMIT], multiline=False)
            if len(preview.method) > SUMMARY_METHOD_LIMIT or len(method) > SUMMARY_METHOD_LIMIT:
                method = method[:SUMMARY_METHOD_LIMIT] + "…"
            summary = self._tr(
                "http_details_summary", id=visible_text(exchange_id, multiline=False),
                method=method, status=str(preview.status),
            )
        self._summary.configure(text=summary)

    def _message(self) -> HttpMessagePreview | None:
        if self._record is None:
            return None
        preview = self._record[1]
        return preview.request if self._direction.get() == "request" else preview.response

    def _render_header_labels(self, message: HttpMessagePreview | None) -> None:
        size = notice = ""
        if message is not None:
            size = self._tr(
                "http_details_direction", direction=self._tr(self._direction.get()), size=str(message.body_bytes),
            )
            if message.headers is None:
                notice = self._tr("message_headers_omitted")
            elif not message.headers:
                notice = self._tr("message_no_headers")
            elif len(message.headers) > HEADER_ROW_LIMIT:
                notice = self._tr("http_details_header_limit", count=str(HEADER_ROW_LIMIT))
        self._size.configure(text=size)
        self._notice.configure(text=notice)
        if notice:
            self._notice.grid()
        else:
            self._notice.grid_remove()
        self.event_generate("<<HttpDetailsChanged>>", when="tail")

    def _show_headers(self) -> None:
        self.headers.delete(*self.headers.get_children())
        message = self._message()
        for button in self._direction_buttons.values():
            button.configure(state="normal" if message is not None else "disabled")
        if message is not None:
            for index, (name, value) in enumerate((message.headers or ())[:HEADER_ROW_LIMIT]):
                self.headers.insert("", "end", iid=str(index), values=(_header_cell(name), _header_cell(value)))
            rows = self.headers.get_children()
            if rows:
                self.headers.selection_set(rows[0])
                self.headers.focus(rows[0])
                self.headers.see(rows[0])
        self._render_header_labels(message)
        self._show_value()

    def _show_value(self, _event: tk.Event | None = None) -> None:
        rows = self.headers.selection()
        self._value.set(self.headers.set(rows[0], "value") if rows else "")
        self._value_entry.configure(state="readonly" if rows else "disabled")
        self._value_entry.xview_moveto(0)
