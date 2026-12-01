"""Edit the workspace's loopback HTTP listeners in a single draft."""

from __future__ import annotations

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk

from .capture import HTTP_LISTENER_LIMIT, HttpListenerConfig
from .client_launch import format_proxy_address
from .proxy import DEFAULT_HTTP_BIND_HOST, normalize_bind_host


class ProxySettingsPanel(ttk.Frame):
    def __init__(
        self, parent: tk.Misc, tr: Callable[..., str], *,
        on_save: Callable[[tuple[HttpListenerConfig, ...]], bool], on_close: Callable[[], None],
    ) -> None:
        super().__init__(parent, name="proxy_settings", padding=14)
        self._tr = tr
        self._on_save = on_save
        self._on_close = on_close
        self._configs: list[HttpListenerConfig] = []
        self._active_ports: tuple[int, ...] = ()
        self._copy_available = False
        self._editable = False
        self._editing: int | None = None
        self._removing: int | None = None
        self._notice_key: str | None = None
        self._labels: list[tuple[ttk.Widget, str]] = []

        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        self._label(self, "proxy_settings_help", wraplength=610).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 9),
        )
        self._columns = (
            ("listener", "proxy_listener", 92, 82), ("bind_host", "proxy_listener_bind_host", 125, 100),
            ("port", "proxy_listener_configured_port", 135, 105),
            ("bound", "proxy_listener_active_address", 138, 126),
            ("origin", "proxy_listener_destination", 216, 145),
        )
        self.listeners = ttk.Treeview(
            self, name="listeners", columns=[column[0] for column in self._columns],
            show="headings", selectmode="browse", height=7,
        )
        self.listeners.grid(row=1, column=0, sticky="nsew")
        for column, _, width, minimum in self._columns:
            self.listeners.column(column, width=width, minwidth=minimum, stretch=column == "origin")
        scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.listeners.yview)
        scrollbar.grid(row=1, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(self, orient="horizontal", command=self.listeners.xview)
        horizontal.grid(row=2, column=0, sticky="ew")
        self.listeners.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal.set)
        self.listeners.bind("<<TreeviewSelect>>", self._sync_controls)
        self.listeners.bind("<Double-Button-1>", self._edit_at_pointer)
        for sequence in ("<Return>", "<KP_Enter>"):
            self.listeners.bind(sequence, self._request_edit)
        self.listeners.bind("<Delete>", self._request_remove)

        actions = ttk.Frame(self, name="actions")
        actions.grid(row=3, column=0, columnspan=2, pady=(8, 0), sticky="w")
        self._add = self._button(actions, "add", "proxy_listener_add", self._request_add)
        self._edit = self._button(actions, "edit", "proxy_listener_edit", self._request_edit)
        self._remove = self._button(actions, "remove", "proxy_listener_remove", self._request_remove)
        self._copy = self._button(actions, "copy", "proxy_listener_copy_address", self._copy_address)
        for column, button in enumerate((self._add, self._edit, self._remove, self._copy)):
            button.grid(row=0, column=column, padx=(0, 7))

        self._editor = ttk.Frame(self, name="editor")
        self._editor.columnconfigure(0, weight=1)
        self._use_fixed = tk.BooleanVar(self)
        self._label(self._editor, "proxy_listener_bind_host").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self._label(self._editor, "proxy_listener_port").grid(row=0, column=1, padx=(0, 8), sticky="w")
        self._label(self._editor, "proxy_listener_protocol").grid(row=0, column=2, sticky="w")
        self._bind_host = ttk.Combobox(
            self._editor, name="bind_host", values=(DEFAULT_HTTP_BIND_HOST, "::1"), width=18,
        )
        self._bind_host.grid(row=1, column=0, sticky="ew", padx=(0, 8), pady=(4, 0))
        self._port = ttk.Entry(self._editor, name="port", width=12)
        self._port.grid(row=1, column=1, sticky="ew", padx=(0, 8), pady=(4, 0))
        ttk.Label(self._editor, text="HTTP/1.1").grid(row=1, column=2, sticky="w", pady=(4, 0))
        fixed = ttk.Checkbutton(
            self._editor, name="fixed", variable=self._use_fixed, command=self._show_route_fields,
        )
        self._labels.append((fixed, "proxy_listener_destination"))
        fixed.grid(row=2, column=0, columnspan=3, sticky="w", pady=(9, 0))
        self._origin = ttk.Entry(self._editor, name="origin")
        self._origin.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        edit_cancel = self._button(self._editor, "cancel", "cancel", self._cancel_draft)
        edit_cancel.grid(row=4, column=1, sticky="e", padx=(0, 7), pady=(7, 0))
        edit_save = self._button(self._editor, "save", "save", self._save_row)
        edit_save.grid(row=4, column=2, sticky="e", pady=(7, 0))
        for widget in (self._bind_host, self._origin, self._port):
            widget.bind("<Return>", self._save_row)
            widget.bind("<KP_Enter>", self._save_row)
        for widget in (self._bind_host, self._origin, self._port, fixed, edit_cancel, edit_save):
            widget.bind("<Escape>", self._cancel_draft)

        self._confirmation = ttk.Frame(self, name="confirmation")
        self._confirmation.columnconfigure(0, weight=1)
        self._confirm_text = ttk.Label(self._confirmation, name="notice", wraplength=610)
        self._confirm_text.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 7))
        self._confirm_cancel = self._button(self._confirmation, "cancel", "cancel", self._cancel_draft)
        self._confirm_cancel.grid(row=1, column=1, padx=(0, 7))
        confirm_remove = self._button(self._confirmation, "remove", "proxy_listener_remove", self._remove_row)
        confirm_remove.grid(row=1, column=2)
        for widget in (self._confirm_cancel, confirm_remove):
            widget.bind("<Escape>", self._cancel_draft)

        self._notice = ttk.Label(self, name="notice", style="Notice.TLabel", wraplength=610)
        self._notice.grid(row=5, column=0, columnspan=2, pady=(8, 0), sticky="w")
        footer = ttk.Frame(self, name="footer")
        footer.grid(row=6, column=0, columnspan=2, sticky="e", pady=(8, 0))
        self._close = ttk.Button(footer, name="close", command=self._on_close)
        self._close.grid(row=0, column=0, padx=(0, 7))
        self._save = self._button(footer, "save", "save", self._save_settings, style="Accent.TButton")
        self._save.grid(row=0, column=1)
        self.translate()

    def _label(self, parent: tk.Misc, key: str, **options) -> ttk.Label:
        label = ttk.Label(parent, style="Muted.TLabel", **options)
        self._labels.append((label, key))
        return label

    def _button(self, parent: tk.Misc, name: str, key: str, command: Callable[[], object], **options) -> ttk.Button:
        button = ttk.Button(parent, name=name, command=command, **options)
        self._labels.append((button, key))
        return button

    def load(
        self, configs: tuple[HttpListenerConfig, ...], *, active_ports: tuple[int, ...],
        editable: bool, copy_available: bool,
    ) -> None:
        self._configs = list(configs)
        self._active_ports = active_ports
        self._copy_available = copy_available
        self._editable = editable
        self._hide_draft()
        self._close.configure(text=self._tr("cancel" if editable else "proxy_settings_done"))
        self._show_rows(0)
        self._show_notice(None)

    def suspend_copy(self) -> None:
        self._copy_available = False
        self._sync_controls()

    def translate(self) -> None:
        for widget, key in self._labels:
            widget.configure(text=self._tr(key))
        for column, key, _, _ in self._columns:
            self.listeners.heading(column, text=self._tr(key))
        self._close.configure(text=self._tr("cancel" if self._editable else "proxy_settings_done"))
        self._show_rows(self._selection())
        self._show_notice(self._notice_key)
        if self._removing is not None:
            self._show_confirmation_text()

    def _selection(self) -> int | None:
        return int(rows[0]) if (rows := self.listeners.selection()) else None

    def _show_rows(self, index: int | None) -> None:
        self.listeners.delete(*self.listeners.get_children())
        for row, config in enumerate(self._configs):
            role = self._tr("proxy_listener_primary" if row == 0 else "proxy_listener_additional")
            configured = config.port or self._tr("proxy_listener_automatic")
            bound = self._bound_address(row) or "—"
            destination = config.origin or self._tr("proxy_listener_from_request")
            self.listeners.insert("", "end", iid=str(row), values=(role, config.bind_host, configured, bound, destination))
        if index is not None and self._configs:
            row = str(min(index, len(self._configs) - 1))
            self.listeners.selection_set(row)
            self.listeners.focus(row)
            self.listeners.see(row)
        self._sync_controls()

    def _can_edit(self) -> bool:
        return self._editable and self._editing is None and self._removing is None

    def _sync_controls(self, _event: tk.Event | None = None) -> None:
        editable, selected = self._can_edit(), self._selection()
        for button, enabled in (
            (self._add, editable and len(self._configs) < HTTP_LISTENER_LIMIT),
            (self._edit, editable and selected is not None),
            (self._remove, editable and selected not in (0, None)),
            (self._copy, self._copy_available and self._bound_address(selected) is not None),
            (self._save, editable and bool(self._configs)),
        ):
            button.configure(state="normal" if enabled else "disabled")

    def _show_notice(self, key: str | None) -> None:
        self._notice_key = key
        if key is not None:
            text = self._tr(key)
        elif not self._editable:
            text = self._tr("proxy_listener_read_only")
        elif len(self._configs) == HTTP_LISTENER_LIMIT:
            text = self._tr("proxy_listener_limit", maximum=HTTP_LISTENER_LIMIT)
        else:
            text = ""
        style = "Muted.TLabel" if key == "proxy_listener_address_copied" else "Notice.TLabel"
        self._notice.configure(text=text, style=style)

    def _bound_address(self, index: int | None) -> str | None:
        if index is not None and index < len(self._active_ports) and (port := self._active_ports[index]):
            return format_proxy_address(port, self._configs[index].bind_host)
        return None

    def _copy_address(self) -> None:
        if not self._copy_available or (address := self._bound_address(self._selection())) is None:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(address)
        except tk.TclError:
            self._show_notice("proxy_listener_copy_failed")
        else:
            self._show_notice("proxy_listener_address_copied")

    def _request_add(self) -> None:
        if self._can_edit() and len(self._configs) < HTTP_LISTENER_LIMIT:
            self._show_editor(len(self._configs), None, 0, DEFAULT_HTTP_BIND_HOST)

    def _request_edit(self, _event: tk.Event | None = None) -> str:
        index = self._selection()
        if self._can_edit() and index is not None:
            config = self._configs[index]
            self._show_editor(index, config.origin, config.port, config.bind_host)
        return "break"

    def _edit_at_pointer(self, event: tk.Event) -> str:
        if self.listeners.identify_region(event.x, event.y) == "cell" and (row := self.listeners.identify_row(event.y)):
            self.listeners.selection_set(row)
            return self._request_edit()
        return "break"

    def _show_route_fields(self) -> None:
        if self._use_fixed.get():
            self._origin.grid()
        else:
            self._origin.grid_remove()

    def _show_editor(self, index: int, origin: str | None, port: int, bind_host: str) -> None:
        self._editing = index
        for field, value in ((self._bind_host, bind_host), (self._port, str(port)), (self._origin, origin or "")):
            field.delete(0, "end")
            field.insert(0, value)
        self._use_fixed.set(origin is not None)
        self._show_route_fields()
        self._editor.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self._sync_controls()
        self._show_notice(None)
        self._bind_host.focus_set()
        self._bind_host.selection_range(0, "end")

    def _save_row(self, _event: tk.Event | None = None) -> str:
        index = self._editing
        if not self._editable or index is None:
            return "break"
        try:
            bind_host = normalize_bind_host(self._bind_host.get().strip())
        except ValueError:
            self._show_notice("proxy_listener_invalid_bind_host")
            self._bind_host.focus_set()
            return "break"
        value = self._port.get().strip()
        digits = value.lstrip("0") or "0"
        port = int(digits) if value.isascii() and value.isdecimal() and len(digits) <= 5 else -1
        if not 0 <= port <= 65535:
            self._show_notice("proxy_listener_invalid_port")
            self._port.focus_set()
            return "break"
        origin = self._origin.get().strip() if self._use_fixed.get() else None
        try:
            config = HttpListenerConfig(origin, port, bind_host)
        except ValueError:
            if origin is None:
                self._show_notice("proxy_listener_forward_loopback")
                self._bind_host.focus_set()
            else:
                self._show_notice("proxy_listener_invalid_origin")
                self._origin.focus_set()
            return "break"
        if port and any(other.port == port for row, other in enumerate(self._configs) if row != index):
            self._show_notice("proxy_listener_duplicate_port")
            self._port.focus_set()
            return "break"
        if index == len(self._configs):
            self._configs.append(config)
        else:
            self._configs[index] = config
        self._finish_draft(index)
        return "break"

    def _request_remove(self, _event: tk.Event | None = None) -> str:
        index = self._selection()
        if self._can_edit() and index not in (0, None):
            self._removing = index
            self._show_confirmation_text()
            self._confirmation.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 0))
            self._sync_controls()
            self._show_notice(None)
            self._confirm_cancel.focus_set()
        return "break"

    def _show_confirmation_text(self) -> None:
        index = self._removing
        assert index is not None
        config = self._configs[index]
        port = config.port or self._tr("proxy_listener_automatic")
        route = config.origin or self._tr("proxy_listener_from_request")
        self._confirm_text.configure(text=self._tr("proxy_listener_remove_confirm", origin=route, port=port))

    def _remove_row(self) -> None:
        if self._editable and (index := self._removing) is not None:
            del self._configs[index]
            self._finish_draft(index)

    def _hide_draft(self) -> None:
        self._editing = self._removing = None
        self._editor.grid_remove()
        self._confirmation.grid_remove()

    def _finish_draft(self, index: int | None) -> None:
        self._hide_draft()
        self._show_rows(index)
        self._show_notice(None)
        self.listeners.focus_set()

    def _cancel_draft(self, _event: tk.Event | None = None) -> str:
        self._finish_draft(self._selection())
        return "break"

    def _save_settings(self) -> None:
        if self._can_edit() and self._configs and not self._on_save(tuple(self._configs)):
            self._show_notice("proxy_listener_save_error")
