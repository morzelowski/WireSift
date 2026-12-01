"""Browse one bounded page of recorded HTTP resources."""

from __future__ import annotations

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk

from .message_inspector import visible_text
from .project import PROJECT_ERRORS
from .resource_map import HttpResourcePage


_DIRECTORY_DEPTH = 8
_TREE_LABEL_LIMIT = 256


def _tree_label(text: str) -> str:
    label = visible_text(text[:_TREE_LABEL_LIMIT], multiline=False)
    return label + "…" if len(text) > _TREE_LABEL_LIMIT else label


class ResourceMapPanel(ttk.Frame):
    def __init__(
        self, parent: tk.Misc, tr: Callable[..., str], *,
        on_page: Callable[[int | None], HttpResourcePage], on_select: Callable[[int | None], None],
    ) -> None:
        super().__init__(parent, name="resource_map")
        self._tr = tr
        self._on_page = on_page
        self._on_select = on_select
        self._has_project = False
        self._cursors: list[int | None] = [None]
        self._page: HttpResourcePage | None = None
        self._read_failed = False
        self._paths: dict[str, str] = {}
        self._exchanges: dict[str, int] = {}
        self._selected_exchange: int | None = None
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            self, name="tree", columns=("method", "status"), show=("tree", "headings"),
            selectmode="browse", height=6,
        )
        self.tree.column("#0", width=224, minwidth=160)
        self.tree.column("method", width=83, minwidth=62, stretch=False)
        self.tree.column("status", width=70, minwidth=60, stretch=False)
        self.tree.grid(row=0, column=0, columnspan=4, sticky="nsew")
        vertical = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        vertical.grid(row=0, column=4, sticky="ns")
        horizontal = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        horizontal.grid(row=1, column=0, columnspan=4, sticky="ew")
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.tree.bind("<<TreeviewSelect>>", self._selection_changed)
        self.tree.bind("<Return>", self._toggle_branch)
        self.tree.bind("<KP_Enter>", self._toggle_branch)

        self._scope = ttk.Label(self, name="scope", style="Muted.TLabel", justify="left")
        self._scope.grid(row=2, column=0, columnspan=5, sticky="w", pady=(4, 0))
        self._notice = ttk.Label(self, name="notice", style="Notice.TLabel", justify="left")
        self._notice.grid(row=3, column=0, columnspan=5, sticky="w", pady=(3, 0))
        self._path_label = ttk.Label(self, name="path_label", style="Muted.TLabel")
        self._path_label.grid(row=4, column=0, sticky="w", pady=(4, 0))
        self._path = tk.StringVar(self)
        self._path_entry = ttk.Entry(
            self, name="path", textvariable=self._path, state="disabled", style="Inspector.TEntry", width=1,
        )
        self._path_entry.grid(row=4, column=1, columnspan=4, sticky="ew", pady=(4, 0))

        actions = ttk.Frame(self, name="actions")
        actions.grid(row=5, column=0, columnspan=5, sticky="e", pady=(4, 0))
        self._refresh = ttk.Button(actions, name="refresh", command=self.refresh, style="PreviewAction.TButton", width=0)
        self._newer = ttk.Button(actions, name="newer", command=self._show_newer, style="PreviewAction.TButton", width=0)
        self._older = ttk.Button(actions, name="older", command=self._show_older, style="PreviewAction.TButton", width=0)
        for column, button in enumerate((self._refresh, self._newer, self._older)):
            button.grid(row=0, column=column, padx=(5, 0), sticky="e")
        self.bind("<Configure>", self._wrap_labels)
        self.retranslate()
        self._sync_buttons()

    @property
    def selected_exchange(self) -> int | None:
        return self._selected_exchange

    def focus_tree(self) -> None:
        self.tree.focus_set()

    def reset(self, *, has_project: bool) -> None:
        self._has_project = has_project
        self._cursors = [None]
        self._page = None
        self._read_failed = False
        self._render_page()
        if has_project:
            self.refresh()

    def refresh(self) -> None:
        if self._has_project:
            self._read_page(self._cursors, preserve_selection=True)

    def retranslate(self) -> None:
        for column, key in (("#0", "http_resources_heading"), ("method", "method"), ("status", "status")):
            self.tree.heading(column, text=self._tr(key))
        self._scope.configure(text=self._tr("http_resources_scope"))
        self._path_label.configure(text=self._tr("http_resources_path"))
        for button, key in ((self._refresh, "diag_refresh"), (self._newer, "newer"), (self._older, "older")):
            button.configure(text=self._tr(key))
        self._update_notice()
        self.after_idle(self._layout_actions)

    def _wrap_labels(self, event: tk.Event) -> None:
        width = max(120, event.width - 6)
        self._scope.configure(wraplength=width)
        self._notice.configure(wraplength=width)
        self._layout_actions()

    def _layout_actions(self) -> None:
        buttons = self._refresh, self._newer, self._older
        wrap = sum(button.winfo_reqwidth() + 5 for button in buttons) > self.winfo_width()
        self._refresh.grid_configure(columnspan=2 if wrap else 1)
        for column, button in enumerate((self._newer, self._older)):
            button.grid_configure(
                row=1 if wrap else 0, column=column if wrap else column + 1,
                pady=(4, 0) if wrap else 0,
            )

    def _show_older(self) -> None:
        if self._page is not None and self._page.next_before_id is not None:
            if self._read_page([*self._cursors, self._page.next_before_id]):
                self.focus_tree()

    def _show_newer(self) -> None:
        if len(self._cursors) > 1 and self._read_page(self._cursors[:-1]):
            self.focus_tree()

    def _read_page(self, cursors: list[int | None], *, preserve_selection: bool = False) -> bool:
        try:
            page = self._on_page(cursors[-1])
        except PROJECT_ERRORS:
            self._read_failed = True
            self._update_notice()
            return False
        self._cursors = cursors
        self._page = page
        self._read_failed = False
        self._render_page(self.selected_exchange if preserve_selection else None)
        return True

    def _render_page(self, selection: int | None = None) -> None:
        self.tree.delete(*self.tree.get_children())
        self._paths.clear()
        self._exchanges.clear()
        if self._page is not None:
            self._insert_observations(self._page)
        roots = self.tree.get_children()
        row = roots[0] if roots else ""
        if selection is not None and self.tree.exists(str(selection)):
            row = str(selection)
        if row:
            self.tree.selection_set(row)
            self.tree.focus(row)
            self.tree.see(row)
        self._selection_changed()
        self._sync_buttons()
        self._update_notice()

    def _insert_observations(self, page: HttpResourcePage) -> None:
        origins = {}
        directories = {}
        resources = {}
        for observation in page.observations:
            origin = observation.origin
            if origin not in origins:
                origins[origin] = self.tree.insert("", "end", text=_tree_label(origin.label), open=True)
                self._paths[origins[origin]] = origin.label
            parent = origins[origin]
            path = observation.path
            key = (origin, path)
            url = origin.label + path
            if key not in resources:
                prefix = "/"
                parts = path[1:].split("/", _DIRECTORY_DEPTH)
                for segment in parts[:-1]:
                    folder = segment + "/"
                    prefix += folder
                    directory = (origin, prefix)
                    if directory not in directories:
                        directories[directory] = self.tree.insert(parent, "end", text=_tree_label(folder), open=True)
                        self._paths[directories[directory]] = origin.label + prefix
                    parent = directories[directory]
                resources[key] = self.tree.insert(parent, "end", text=_tree_label(parts[-1] or path), open=True)
                self._paths[resources[key]] = url
            row = str(observation.exchange_id)
            self.tree.insert(
                resources[key], "end", iid=row, text=f"#{row}",
                values=(_tree_label(observation.method), str(observation.status)),
            )
            self._paths[row] = url
            self._exchanges[row] = observation.exchange_id

    def _selection_changed(self, _event: tk.Event | None = None) -> None:
        rows = self.tree.selection()
        row = rows[0] if rows else ""
        self._path.set(visible_text(self._paths.get(row, ""), multiline=False))
        self._path_entry.configure(state="readonly" if row else "disabled")
        self._path_entry.xview_moveto(0)
        exchange = self._exchanges.get(row)
        if exchange != self._selected_exchange:
            self._selected_exchange = exchange
            self._on_select(exchange)

    def _toggle_branch(self, _event: tk.Event) -> str:
        row = self.tree.focus()
        if row and self.tree.get_children(row):
            self.tree.item(row, open=not self.tree.item(row, "open"))
        return "break"

    def _sync_buttons(self) -> None:
        can_show_older = self._page is not None and self._page.next_before_id is not None
        for button, enabled in (
            (self._refresh, self._has_project), (self._newer, len(self._cursors) > 1), (self._older, can_show_older),
        ):
            button.configure(state="normal" if enabled else "disabled")

    def _update_notice(self) -> None:
        messages = []
        if self._has_project:
            self._scope.grid()
        else:
            self._scope.grid_remove()
        if self._read_failed:
            messages.append(self._tr("history_error"))
        elif not self._has_project:
            messages.append(self._tr("project_none"))
        elif self._page is not None:
            if not self._page.observations:
                messages.append(self._tr("http_resources_empty"))
            if self._page.omitted_count:
                messages.append(self._tr("http_resources_omitted", count=str(self._page.omitted_count)))
        self._notice.configure(text="\n".join(messages), style="Notice.TLabel" if self._read_failed else "Muted.TLabel")
        if messages:
            self._notice.grid()
        else:
            self._notice.grid_remove()
