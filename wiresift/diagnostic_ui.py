"""Desktop preview and export for the structured diagnostic log."""

from __future__ import annotations

import sqlite3
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, ttk

from .diagnostics import DiagnosticLog, DiagnosticRecord, MAX_EVENTS, export_diagnostics


class DiagnosticWindow:
    def __init__(self, parent: tk.Tk, log: DiagnosticLog, translate: Callable[..., str]):
        self._log = log
        self._tr = translate
        self._visible: list[DiagnosticRecord] = []
        self._severity_keys = ("diag_all", "diag_info", "diag_warning", "diag_error")
        root = self.window = tk.Toplevel(parent, name="diagnostics")
        root.title(self._tr("diagnostics"))
        root.minsize(630, 400)
        root.geometry("1000x520")
        root.transient(parent)
        root.bind("<Escape>", lambda _event: root.destroy())
        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)

        tools = ttk.Frame(frame)
        tools.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 7))
        ttk.Label(tools, text=self._tr("diag_severity")).pack(side="left", padx=(0, 7))
        self.severity = ttk.Combobox(
            tools, state="readonly", values=tuple(self._tr(key) for key in self._severity_keys),
        )
        self.severity.current(0)
        self.severity.pack(side="left")
        self.severity.bind("<<ComboboxSelected>>", lambda _event: self.refresh())
        ttk.Button(tools, text=self._tr("diag_refresh"), command=self.refresh).pack(side="left", padx=8)
        self.export_button = ttk.Button(tools, text=self._tr("diag_export"), command=self._export)
        self.export_button.pack(side="right")

        self._message = ttk.Label(frame, wraplength=670)
        self._message.grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 6))

        columns = (
            ("time", "diag_time", 165), ("severity", "diag_severity", 85),
            ("module", "diag_module", 88), ("event", "diag_event", 280),
            ("session", "diag_session", 225), ("count", "diag_count", 66),
        )
        self.history = ttk.Treeview(frame, columns=[item[0] for item in columns], show="headings", height=12)
        self.history.grid(row=2, column=0, sticky="nsew")
        for column, key, width in columns:
            self.history.heading(column, text=self._tr(key))
            self.history.column(column, width=width, minwidth=50, stretch=column == "event")
        vertical = ttk.Scrollbar(frame, orient="vertical", command=self.history.yview)
        vertical.grid(row=2, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=self.history.xview)
        horizontal.grid(row=3, column=0, sticky="ew")
        self.history.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.refresh()
        self.severity.focus_set()

    def refresh(self) -> None:
        severity = (None, "info", "warning", "error")[self.severity.current()]
        try:
            self._visible = self._log.recent(severity=severity, limit=MAX_EVENTS)
        except (OSError, sqlite3.Error, ValueError):
            self._visible = []
            key = "diag_unavailable"
        else:
            key = "diag_preview" if self._visible else "diag_empty"
        self.history.delete(*self.history.get_children())
        for record in self._visible:
            self.history.insert("", "end", values=(
                record.time_utc, self._tr(f"diag_{record.severity}"), record.module,
                self._tr(f"diag_event_{record.event.value}"), record.session or "", record.count,
            ))
        self._message.configure(text=self._tr(key))
        self.export_button.configure(state="normal" if self._visible else "disabled")

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.window, title=self._tr("diag_export"), defaultextension=".json",
            filetypes=(("JSON", "*.json"),),
        )
        if path:
            try:
                export_diagnostics(Path(path), self._visible)
            except (OSError, ValueError):
                self._message.configure(text=self._tr("diag_export_error"))
            else:
                self._message.configure(text=self._tr("diag_exported"))
