"""Manage saved views of a project's HTTP history."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import messagebox, ttk

from .project import (
    HISTORY_FILTER_LIMIT, HISTORY_FILTER_NAME_LIMIT, HISTORY_FILTER_QUERY_LIMIT, PROJECT_ERRORS,
    HistoryFilterConflict, HistoryFilterLimit, Project, SavedHistoryFilter,
)


class SavedHistoryFiltersDialog:
    def __init__(
        self, parent: tk.Tk, tr: Callable[..., str], project: Project,
        current: tuple[str, int | None, bool], apply: Callable[[SavedHistoryFilter], bool],
        on_close: Callable[[bool], None],
    ) -> None:
        self._tr = tr
        self._project = project
        self._current = current
        self._apply = apply
        self._on_close = on_close
        self._presets: dict[str, SavedHistoryFilter] = {}
        window = self.window = tk.Toplevel(parent, name="saved_history_filters")
        window.title(tr("saved_filters_title"))
        window.transient(parent)
        window.minsize(480, 370)
        content = ttk.Frame(window, name="content", padding=14)
        content.pack(fill="both", expand=True)
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=1)

        self._list = ttk.Treeview(content, name="filters", show="tree", height=7, selectmode="browse")
        self._list.column("#0", width=320)
        self._list.grid(row=0, column=0, columnspan=3, sticky="nsew")
        scrollbar = ttk.Scrollbar(content, orient="vertical", command=self._list.yview)
        scrollbar.grid(row=0, column=3, sticky="ns")
        self._list.configure(yscrollcommand=scrollbar.set)
        self._list.bind("<<TreeviewSelect>>", self._show_selection)
        self._list.bind("<Return>", self._apply_selected)
        self._list.bind("<KP_Enter>", self._apply_selected)

        details = ttk.Frame(content, name="details")
        details.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(6, 8))
        details.columnconfigure(1, weight=1)
        ttk.Label(details, text=tr("search"), style="Muted.TLabel").grid(row=0, column=0, padx=(0, 7), sticky="w")
        self._query = tk.StringVar(window)
        self._query_entry = ttk.Entry(details, name="query", textvariable=self._query, width=18, state="readonly")
        self._query_entry.grid(row=0, column=1, sticky="ew")
        self._criteria = ttk.Label(details, style="Muted.TLabel", wraplength=430)
        self._criteria.grid(row=1, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self._remove_button = ttk.Button(content, name="remove", text=tr("saved_filters_remove"), command=self._remove)
        self._remove_button.grid(row=2, column=1, padx=(0, 7), sticky="ew")
        self._apply_button = ttk.Button(
            content, name="apply", text=tr("saved_filters_apply"), command=self._apply_selected, style="Accent.TButton",
        )
        self._apply_button.grid(row=2, column=2, columnspan=2, sticky="ew")

        ttk.Separator(content).grid(row=3, column=0, columnspan=4, sticky="ew", pady=12)
        ttk.Label(content, text=tr("saved_filters_name")).grid(row=4, column=0, columnspan=4, sticky="w")
        self._name = ttk.Entry(content, name="name", width=24)
        self._name.grid(row=5, column=0, columnspan=2, padx=(0, 7), pady=(4, 0), sticky="ew")
        self._name.bind("<Return>", self._save)
        self._name.bind("<KP_Enter>", self._save)
        ttk.Button(content, name="save", text=tr("save"), command=self._save).grid(
            row=5, column=2, columnspan=2, pady=(4, 0), sticky="ew",
        )
        self._notice = ttk.Label(content, name="notice", wraplength=430, style="Notice.TLabel")
        self._notice.grid(row=6, column=0, columnspan=4, pady=(7, 0), sticky="w")
        ttk.Button(content, name="close", text=tr("close"), command=self._close).grid(
            row=7, column=2, columnspan=2, pady=(8, 0), sticky="ew",
        )
        window.protocol("WM_DELETE_WINDOW", self._close)
        window.bind("<Escape>", self._close)
        if not self._load_presets():
            self._show_selection()
        window.grab_set()
        (self._list if self._presets else self._name).focus_set()

    def _load_presets(self) -> bool:
        try:
            presets = self._project.history_filters()
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return False
        self._list.delete(*self._list.get_children())
        self._presets.clear()
        for preset in presets:
            self._add(preset)
        self._select_first()
        return True

    def _add(self, preset: SavedHistoryFilter) -> str:
        row = str(preset.id)
        self._presets[row] = preset
        self._list.insert("", "end", iid=row, text=preset.name)
        return row

    def _select_first(self) -> None:
        if rows := self._list.get_children():
            self._list.focus(rows[0])
            self._list.selection_set(rows[0])
        self._show_selection()

    def _selected(self) -> SavedHistoryFilter | None:
        rows = self._list.selection()
        return self._presets.get(rows[0]) if rows else None

    def _show_selection(self, _event: tk.Event | None = None) -> None:
        preset = self._selected()
        if preset is None:
            details = self._tr("saved_filters_empty")
            self._query.set("")
        else:
            self._query.set(preset.query or self._tr("saved_filters_any_text"))
            status = f"{preset.status_class}xx" if preset.status_class is not None else self._tr("status_all")
            details = self._tr("status") + " · " + status
            if preset.bookmarked_only:
                details += " · " + self._tr("bookmark_filter")
        self._query_entry.configure(state="readonly" if preset is not None else "disabled")
        self._query_entry.xview_moveto(0)
        self._criteria.configure(text=details)
        for button in (self._apply_button, self._remove_button):
            button.configure(state="normal" if preset is not None else "disabled")

    def _show_notice(self, key: str | None, **values: object) -> None:
        self._notice.configure(text=self._tr(key, **values) if key else "")

    def _save(self, _event: tk.Event | None = None) -> str:
        query, status_class, bookmarked_only = self._current
        name = self._name.get().strip()
        if not name or len(name) > HISTORY_FILTER_NAME_LIMIT:
            self._show_notice("saved_filters_name_error", maximum=HISTORY_FILTER_NAME_LIMIT)
        elif len(query.strip()) > HISTORY_FILTER_QUERY_LIMIT:
            self._show_notice("saved_filters_query_error", maximum=HISTORY_FILTER_QUERY_LIMIT)
        else:
            try:
                preset = self._project.save_history_filter(
                    name, query, status_class=status_class, bookmarked_only=bookmarked_only,
                )
            except HistoryFilterConflict:
                self._show_notice("saved_filters_duplicate")
            except HistoryFilterLimit:
                self._show_notice("saved_filters_limit", maximum=HISTORY_FILTER_LIMIT)
            except PROJECT_ERRORS:
                self._show_notice("saved_filters_write_error")
            else:
                row = self._add(preset)
                self._list.focus(row)
                self._list.selection_set(row)
                self._list.see(row)
                self._show_selection()
                self._show_notice(None)
                self._name.delete(0, tk.END)
        return "break"

    def _remove(self) -> None:
        preset = self._selected()
        window = self.window
        name = window.winfo_name()
        if preset is None or not messagebox.askyesno(
            self._tr("saved_filters_remove"), self._tr("saved_filters_remove_confirm", name=preset.name),
            default=messagebox.NO, parent=window,
        ):
            return
        if window.master.children.get(name) is not window:
            return
        try:
            removed = self._project.delete_history_filter(preset)
        except PROJECT_ERRORS:
            self._show_notice("saved_filters_write_error")
            return
        if not removed and self._load_presets():
            self._show_notice("saved_filters_changed")
        else:
            row = str(preset.id)
            del self._presets[row]
            self._list.delete(row)
            self._select_first()
            if removed:
                self._show_notice(None)
        (self._list if self._presets else self._name).focus_set()

    def _apply_selected(self, _event: tk.Event | None = None) -> str:
        if (preset := self._selected()) is not None and self._apply(preset):
            self._close(applied=True)
        elif preset is not None:
            self._show_notice("history_error")
        return "break"

    def _close(self, _event: tk.Event | None = None, *, applied: bool = False) -> str:
        self.window.destroy()
        self._on_close(applied)
        return "break"
