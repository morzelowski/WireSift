"""Tk workspace for capturing, searching, and inspecting local HTTP exchanges."""

from __future__ import annotations

import queue
import sqlite3
import subprocess
import sys
import threading
import tkinter as tk
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from tkinter import filedialog, font, ttk
from uuid import uuid4

from .capture import CaptureSession, CaptureStatus, HttpListenerConfig
from .native_proxy import NativeProxyUnavailable
from .client_launch import BrowserLaunch, format_proxy_address, launch_chromium, launch_client
from .client_launch_ui import ClientLaunchDialog
from .compare_ui import open_comparison
from .desktop_theme import SASH_THICKNESS, apply_desktop_theme, desktop_menu_options
from .diagnostic_ui import DiagnosticWindow
from .diagnostics import DiagnosticLog, Event
from .evidence_ui import open_evidence_preview
from .history_filters_ui import SavedHistoryFiltersDialog
from .http_details_panel import HttpDetailsPanel
from .l10n import (
    DATE_FORMATS, LANGUAGES, THEMES, TRAFFIC_LAYOUT_DEFAULTS, DetachedPreviewState, configuration_path, load_language, load_theme,
    load_traffic_workspace, number, save_language, save_theme, save_traffic_layout, translate,
)
from .message_inspector import open_message_inspector, visible_text
from .model import Annotation, HistoryRow, HttpExchangePreview, HttpMessagePreview, RelayRow
from .packet_archive import ImportSummary, PacketImportCancelled
from .packet_ui import PacketWindow
from .pane_layout import bind_splitter
from .preview_geometry import WindowPlacement
from .project import (
    ENCRYPTED_PROJECT_SUFFIX,
    NOTE_LIMIT,
    PROJECT_ERRORS,
    Project,
    ProjectEncryptionUnavailable,
    ProjectFormatError,
    ProjectUnlockError,
    SavedHistoryFilter,
)
from .project_cipher import require_sqlcipher
from .project_copy import ProjectCopyCancelled, ProjectCopyDurabilityError, create_encrypted_copy
from .project_unlock_ui import request_passphrase
from .proxy import DEFAULT_HTTP_BIND_HOST, TrustAnchorError
from .proxy_preferences import load_http_listener_settings, save_http_listener_settings
from .proxy_settings_ui import ProxySettingsPanel
from .resource_map import HttpResourcePage, history_address
from .resource_map_ui import ResourceMapPanel
from .traffic_preview import RestoredPreviewFocus, TrafficPreview

PAGE_SIZE = 200
PROJECT_SUFFIX = ".wiresift"
HISTORY_METHOD_CHARS = 256
COLUMNS = (
    "id", "history_host", "method", "history_path", "status", "history_size", "duration", "time", "bookmark", "url",
)
RELAY_COLUMNS = ("time", "relay_client_address", "relay_destination_address", "relay_outcome", "duration")
RELAY_OUTCOMES = ("complete", "cancelled", "timeout", "connect_error", "io_error")
_TARGET_WORKSPACE = 3
_HTTP_MESSAGES_MIN_WIDTH = 420
_HTTP_DETAILS_MIN_WIDTH = 230
_WORKSPACES = ((_TARGET_WORKSPACE, "target_workspace"), (0, "proxy_settings_section"), (1, "relay_tab"), (2, "settings"))


@dataclass(frozen=True, slots=True)
class _HttpHistoryLocation:
    exchange_id: int
    query: str
    status_index: int
    bookmarked_only: bool
    pages: tuple[int | None, ...]
    first_id: int


@dataclass(frozen=True, slots=True)
class _AppliedHttpHistoryQuery:
    project: Project
    pages: tuple[int | None, ...]
    query: str
    status_class: int
    bookmarked_only: bool
    language: str
    revision: tuple[int, int]


@dataclass(slots=True)
class _HistoryPagination:
    pages: list[int | None] = field(default_factory=lambda: [None])
    next_page: int | None = None
    new_entries: bool = False
    applied_query: _AppliedHttpHistoryQuery | None = None


class WireSiftApp:
    def __init__(self, root: tk.Tk, project_path: Path | None = None, *, http_engine: str = "python"):
        self._http_engine = http_engine
        self.root = root
        self._proxy_settings_path = configuration_path().with_name("proxy-listeners.json")
        listeners = load_http_listener_settings(self._proxy_settings_path) or (HttpListenerConfig(),)
        self.origin = tk.StringVar(root, listeners[0].origin or "")
        self._http_port = listeners[0].port
        self._http_bind_host = listeners[0].bind_host
        self._additional_http_listeners = listeners[1:]
        self.relay_destination = tk.StringVar(root, "127.0.0.1:8001")
        self.search = tk.StringVar(root)
        self.bookmarked_only = tk.BooleanVar(root)
        self._language = tk.StringVar(root, load_language())
        self._theme = tk.StringVar(root, load_theme())
        self._project: Project | None = None
        self._path: Path | None = None
        self._project_password: str | None = None
        self._comparison_base: int | None = None
        self._copy_results: queue.Queue[str] | None = None
        self._copy_cancel = threading.Event()
        self._close_after_copy = False
        self._packet_window: PacketWindow | None = None
        self._packet_results: queue.Queue[tuple[ImportSummary | None, str | None]] | None = None
        self._packet_cancel = threading.Event()
        self._close_after_import = False
        self._session: CaptureSession | None = None
        self._session_is_relay = False
        self._relay_active = False
        self._settings_active = False
        self._settings_return_focus: tk.Misc | None = None
        self._workspace_focus_generation = 0
        self._compact_proxy_layout = False
        self._history_layout_job: str | None = None
        self._active_workspace = tk.IntVar(root, 0)
        self._show_http_details = tk.BooleanVar(root, True)
        self._show_narrow_target_details = tk.BooleanVar(root, False)
        self._show_resources = False
        self._resources_loaded = False
        self._history_return_focus: tk.Misc | None = None
        self._queries = {False: "", True: ""}
        self._status = CaptureStatus()
        self._ca_file: Path | None = None
        self._diagnostic_log: DiagnosticLog | None = None
        self._diagnostic_window: DiagnosticWindow | None = None
        self._diagnostic_session: str | None = None
        self._diagnostic_counts: dict[Event, int] = {}
        self._diagnostic_failed = False
        self._client_processes: list[subprocess.Popen[bytes]] = []
        self._browser_processes: list[BrowserLaunch] = []
        self._client_source: str | None = None
        self._after_stop = None
        self._stopping = False
        self._notice: str | None = None
        self._search_job: str | None = None
        self._pagination = {False: _HistoryPagination(), True: _HistoryPagination()}
        self._visible_rows: dict[bool, list[HistoryRow] | list[RelayRow]] = {}
        self._rendered_language: dict[bool, str] = {}
        self._startup_preview_focus: RestoredPreviewFocus | None = None
        self.bound_port: int | None = None
        self.relay_bound_port: int | None = None

        root.title("WireSift")
        root.geometry("1140x760")
        root.minsize(720, 520)
        root.protocol("WM_DELETE_WINDOW", self.close)
        if root.tk.call("tk", "windowingsystem") == "aqua":
            root.tk.call("proc", "::tk::mac::Quit", "", root.protocol("WM_DELETE_WINDOW"))
        self._style()
        self._build()
        self._translate()
        self.search.trace_add("write", self._schedule_search)
        self.origin.trace_add("write", self._origin_changed)
        if project_path is not None:
            self._open_path(project_path)
        if self._pending_previews:
            if root.tk.call("tk", "windowingsystem") == "aqua":
                self._startup_preview_focus = RestoredPreviewFocus(root)
            self.root.after_idle(self._restore_detached_previews)
        self.root.after(120, self._poll)

    @property
    def language(self) -> str:
        return self._language.get()

    def tr(self, key: str, **values: str) -> str:
        return translate(self.language, key, **values)

    @property
    def _history_page(self) -> _HistoryPagination:
        return self._pagination[self._relay_active]

    @property
    def _next_page(self) -> int | None:
        return self._history_page.next_page

    @property
    def _resources_active(self) -> bool:
        return not (self._relay_active or self._settings_active) and self._show_resources

    def _style(self) -> None:
        apply_desktop_theme(self.root, self._theme.get())
        style = ttk.Style(self.root)
        project = font.nametofont("TkHeadingFont").copy()
        project.configure(weight="bold")
        label = font.nametofont("TkDefaultFont").copy()
        label.configure(weight="bold")
        self._fonts = (project, label)
        style.configure("Project.TLabel", font=project)
        style.configure("Brand.TLabel", font=project)
        style.configure("Section.TLabel", font=label)

    def _build(self) -> None:
        menu_options = desktop_menu_options(self.root, self._theme.get())
        self._menu = tk.Menu(self.root, tearoff=False, **menu_options)
        self._project_menu = tk.Menu(self._menu, tearoff=False, **menu_options)
        self._view_menu = tk.Menu(self._menu, tearoff=False, **menu_options)
        self._appearance_menu = tk.Menu(self._view_menu, tearoff=False, **menu_options)
        self._language_menu = tk.Menu(self._menu, tearoff=False, **menu_options)
        self._support_menu = tk.Menu(self._menu, tearoff=False, **menu_options)
        self._menu.add_cascade(menu=self._project_menu)
        self._menu.add_cascade(menu=self._view_menu)
        self._menu.add_cascade(menu=self._language_menu)
        self._menu.add_cascade(menu=self._support_menu)
        self._view_menu.add_command(command=self._focus_search)
        self._view_menu.add_command(command=self._open_message_inspector, state="disabled")
        self._view_menu.add_cascade(menu=self._appearance_menu)
        self._view_menu.add_separator()
        comparison_modifier = "Command+Shift+" if sys.platform == "darwin" else "Ctrl+Shift+"
        self._view_menu.add_command(
            command=self._set_comparison_base, state="disabled", accelerator=comparison_modifier + "B",
        )
        self._view_menu.add_command(
            command=self._open_comparison, state="disabled", accelerator=comparison_modifier + "D",
        )
        self._view_menu.add_command(
            command=self._preview_evidence, state="disabled", accelerator=comparison_modifier + "E",
        )
        self._evidence_menu_index = self._view_menu.index(tk.END)
        self._view_menu.add_command(command=self._open_http_tcp, state="disabled")
        self._http_tcp_menu_index = self._view_menu.index(tk.END)
        self._view_menu.add_separator()
        self._preview_menu = tk.Menu(self._view_menu, tearoff=False, **menu_options)
        self._view_menu.add_cascade(menu=self._preview_menu)
        self._preview_menu_index = self._view_menu.index(tk.END)
        self._view_menu.add_command(command=self._reset_traffic_layout)
        self._reset_layout_menu_index = self._view_menu.index(tk.END)
        for theme in THEMES:
            self._appearance_menu.add_radiobutton(value=theme, variable=self._theme, command=self._change_theme)
        self._support_menu.add_command(command=self._open_diagnostics)
        for tag, name in LANGUAGES.items():
            self._language_menu.add_radiobutton(
                label=name, value=tag, variable=self._language, command=self._change_language
            )
        self.root.configure(menu=self._menu)
        modifier = "Command" if sys.platform == "darwin" else "Control"
        for key, action in (("n", self.new_project), ("o", self.open_project), ("w", self._close_focused_window)):
            self.root.bind(f"<{modifier}-{key}>", lambda _event, action=action: action())
        self.root.bind(f"<{modifier}-f>", self._focus_search)
        self.root.bind(f"<{modifier}-Shift-B>", self._set_comparison_base)
        self.root.bind(f"<{modifier}-Shift-D>", self._open_comparison)
        self.root.bind(f"<{modifier}-Shift-E>", self._preview_evidence)
        self.root.bind("<Escape>", self._leave_settings)
        self._shortcut = "⌘" if sys.platform == "darwin" else "Ctrl+"

        shell = ttk.Frame(self.root, padding=(10, 8))
        shell.pack(fill="both", expand=True)
        shell.columnconfigure(0, weight=1)
        shell.rowconfigure(6, weight=1)

        heading = ttk.Frame(shell, padding=(10, 6), style="Toolbar.TFrame")
        heading.grid(row=0, column=0, columnspan=2, sticky="ew")
        heading.columnconfigure(1, weight=1)
        brand = ttk.Label(heading, text="WireSift", style="Brand.TLabel")
        brand.grid(row=0, column=0, sticky="w", padx=(0, 14))
        self._project_label = ttk.Label(heading, style="Project.TLabel", anchor="w", width=1)
        self._project_label.grid(row=0, column=1, sticky="ew", padx=(0, 12))
        self._project_label.bind(
            "<Configure>", lambda event: self._project_label.configure(
                wraplength=0 if self._compact_proxy_layout else max(1, event.width),
            ),
        )
        self._new_button = ttk.Button(heading, command=self.new_project)
        self._new_button.grid(row=0, column=2, padx=(0, 7))
        self._open_button = ttk.Button(heading, command=self.open_project)
        self._open_button.grid(row=0, column=3)

        navigation = ttk.Frame(shell, style="Toolbar.TFrame", padding=(8, 3))
        navigation.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(1, 6))
        self._workspace_buttons = {}
        for column, (index, _) in enumerate(_WORKSPACES):
            button = self._workspace_buttons[index] = ttk.Radiobutton(
                navigation, style="Workspace.Toolbutton", variable=self._active_workspace, value=index,
                command=partial(self._select_workspace, index),
            )
            button.grid(row=0, column=column, padx=(0, 4))

        http_navigation = self._http_navigation = ttk.Frame(shell, style="Toolbar.TFrame", padding=(8, 2))
        http_navigation.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 3))
        http_navigation.columnconfigure(0, weight=1)
        self._http_view_label = ttk.Label(http_navigation, style="Toolbar.TLabel", padding=(4, 3))
        self._http_view_label.grid(row=0, column=0, sticky="w")
        self._details_toggle = ttk.Checkbutton(
            http_navigation, variable=self._show_http_details, command=self._toggle_http_details,
        )
        self._details_toggle.grid(row=0, column=1, padx=(7, 9))
        self._proxy_settings_button = ttk.Button(http_navigation, command=self._open_proxy_settings)
        self._proxy_settings_button.grid(row=0, column=2, sticky="e")

        controls = self._capture_controls = ttk.Frame(shell, padding=(10, 4), style="Toolbar.TFrame")
        controls.grid(row=3, column=0, columnspan=2, sticky="ew")
        controls.columnconfigure(1, weight=1)
        self._origin_label = ttk.Label(controls, style="Toolbar.TLabel")
        self._origin_label.grid(row=0, column=0, sticky="w", padx=(0, 9))
        self._origin_summary = ttk.Label(controls, style="Toolbar.TLabel", width=1)
        self._origin_summary.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        self.start_button = ttk.Button(controls, command=self._toggle_capture, style="Accent.TButton")
        self.start_button.grid(row=0, column=2, sticky="ew")
        self._client_button = ttk.Button(controls, command=self._choose_client, state="disabled")
        self._client_button.grid(row=0, column=3, sticky="e", padx=(7, 0))
        self._relay_target_label = ttk.Label(controls, style="Toolbar.TLabel")
        self._relay_target_label.grid(row=0, column=0, sticky="w", padx=(0, 9))
        self._relay_destination_entry = ttk.Entry(controls, textvariable=self.relay_destination, width=28)
        self._relay_destination_entry.grid(row=0, column=1, columnspan=2, sticky="ew", padx=(0, 10))
        self.relay_start_button = ttk.Button(
            controls, command=partial(self._toggle_capture, relay=True), style="Accent.TButton",
        )
        self.relay_start_button.grid(row=0, column=3, sticky="ew")
        self._tls_options = ttk.Frame(controls, style="Toolbar.TFrame")
        self._tls_options.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(8, 0))
        self._tls_options.columnconfigure(0, weight=1)
        self._tls_trust_label = ttk.Label(self._tls_options, style="Toolbar.TLabel")
        self._tls_trust_label.grid(row=0, column=0, sticky="w")
        self._tls_ca_button = ttk.Button(self._tls_options, command=self._choose_ca)
        self._tls_ca_button.grid(row=0, column=1, padx=(5, 0))
        self._tls_reset_button = ttk.Button(self._tls_options, command=self._reset_ca)
        self._tls_reset_button.grid(row=0, column=2, padx=(5, 0))
        self._client_source_label = ttk.Label(controls, style="Toolbar.TLabel", wraplength=585)
        self._client_source_label.grid(row=1, column=0, columnspan=4, sticky="w", pady=(4, 0))
        self._client_source_label.grid_remove()
        self._notice_label = ttk.Label(shell, style="Notice.TLabel", wraplength=670)
        self._notice_label.grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 8))
        self._notice_label.grid_remove()

        search = self._history_controls = ttk.Frame(shell)
        search.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(3, 3))
        search.columnconfigure(1, weight=1)
        self._search_label = ttk.Label(search, style="Muted.TLabel")
        self._search_label.grid(row=0, column=0, sticky="e", padx=(0, 8))
        self._search_entry = ttk.Entry(search, textvariable=self.search, width=20)
        self._search_entry.grid(row=0, column=1, sticky="ew")
        self._search_entry.bind("<Escape>", lambda _event: self.search.set(""))
        self._search_entry.bind("<Return>", self._focus_search_results)
        self._search_entry.bind("<KP_Enter>", self._focus_search_results)
        self._status_controls = ttk.Frame(search)
        self._status_controls.grid(row=0, column=2, padx=(10, 0), sticky="e")
        self._status_label = ttk.Label(self._status_controls, style="Muted.TLabel")
        self._status_label.grid(row=0, column=0, padx=(0, 8))
        self._status_filter = ttk.Combobox(self._status_controls, width=10, state="readonly", takefocus=True)
        self._status_filter.grid(row=0, column=1)
        self._status_filter.bind("<<ComboboxSelected>>", lambda _event: self._apply_search())
        self._saved_filters_button = ttk.Button(self._status_controls, command=self._open_saved_history_filters)
        self._saved_filters_button.grid(row=0, column=2, padx=(8, 0), sticky="e")
        self._capture_tabs = ttk.Notebook(shell, style="Workspace.TNotebook", takefocus=False)
        self._capture_tabs.grid(row=6, column=0, columnspan=2, sticky="nsew")
        self._capture_tabs.enable_traversal()
        self._http_workspace = ttk.Panedwindow(self._capture_tabs, orient="horizontal")
        http_panes, self.history = self._history_surface(
            self._http_workspace, COLUMNS, (49, 156, 71, 248, 65, 86, 91, 150, 95, 0),
        )
        self.history.configure(displaycolumns=COLUMNS[:-1])
        self._http_workspace.add(http_panes, weight=1)
        self._capture_tabs.add(self._http_workspace)
        self._resource_map = ResourceMapPanel(
            self._http_workspace, self.tr, on_page=self._read_http_resources, on_select=self._inspect_resource,
        )
        self._http_workbench = ttk.Panedwindow(http_panes, orient="horizontal")
        http_panes.add(self._http_workbench, weight=2)
        http_detail = self._http_messages = ttk.Panedwindow(self._http_workbench, orient="horizontal")
        self._http_workbench.add(http_detail, weight=1)
        self._http_details = HttpDetailsPanel(self._http_workbench, self.tr)
        self._http_workbench.add(self._http_details, weight=0)
        self._http_details.bind("<<HttpDetailsChanged>>", self._http_details_changed)
        self.history.bind("<Return>", self._open_message_inspector)
        self.history.bind("<KP_Enter>", self._open_message_inspector)
        self._http_history_menu = tk.Menu(self.history, name="exchange_actions", tearoff=False, **menu_options)
        windowing_system = self.root.tk.call("tk", "windowingsystem")
        if windowing_system == "aqua":
            self.history.bind("<Button-2>", self._show_history_actions_at_pointer)
            self.history.bind("<Control-Button-1>", self._show_history_actions_at_pointer)
        else:
            self.history.bind("<Button-3>", self._show_history_actions_at_pointer)
        if windowing_system == "x11":
            self.history.bind("<Menu>", self._show_history_actions_at_selection)
        self.history.bind("<Shift-F10>", self._show_history_actions_at_selection)
        tcp_panes, self.relay_history = self._history_surface(
            self._capture_tabs, RELAY_COLUMNS, (153, 170, 170, 157, 110), relay=True,
        )
        self._capture_tabs.add(tcp_panes)
        self._build_settings()
        self._capture_tabs.bind("<<NotebookTabChanged>>", self._change_tab)

        self._traffic_previews: dict[str, TrafficPreview] = {}
        self._request_label, self._request_size, self.request_text = self._message_panel(
            http_detail, "request", 0,
        )
        self._response_label, self._response_size, self.response_text = self._message_panel(
            http_detail, "response", 0,
        )
        tcp_detail = ttk.Panedwindow(tcp_panes, orient="horizontal")
        tcp_panes.add(tcp_detail, weight=2)
        self._relay_client_label, self._relay_client_size, self.relay_client_text = self._message_panel(
            tcp_detail, "relay_client", 1,
        )
        self._relay_upstream_label, self._relay_upstream_size, self.relay_upstream_text = self._message_panel(
            tcp_detail, "relay_upstream", 1,
        )
        layout, self._pending_previews = load_traffic_workspace()
        self._preview_revisions: dict[str, str] = {}
        self._traffic_splitters: dict[str, Callable[[int], None]] = {}
        self._restore_http_details_split = bind_splitter(
            self._http_workbench, lambda: (_HTTP_MESSAGES_MIN_WIDTH, _HTTP_DETAILS_MIN_WIDTH),
            ratio=layout.get("http_details", TRAFFIC_LAYOUT_DEFAULTS["http_details"]),
            on_change=lambda ratio: self._write_traffic_layout({"http_details": ratio}),
        )
        self._traffic_splitters["http_details"] = self._restore_http_details_split
        self._http_workbench.bind("<Configure>", self._layout_http_inspector, add="+")
        self._traffic_splitters["target_map"] = bind_splitter(
            self._http_workspace, self._target_split_minimums,
            ratio=layout.get("target_map", TRAFFIC_LAYOUT_DEFAULTS["target_map"]),
            on_change=lambda ratio: self._write_traffic_layout({"target_map": ratio}),
        )
        self._http_workspace.configure(takefocus=False)
        self._bind_traffic_splitters(
            "http", layout, http_panes, http_detail, self.history,
            self._traffic_previews["request"], self._traffic_previews["response"],
        )
        self._bind_traffic_splitters(
            "tcp", layout, tcp_panes, tcp_detail, self.relay_history,
            self._traffic_previews["relay_client"], self._traffic_previews["relay_upstream"],
        )

        paging = self._history_paging = ttk.Frame(shell, padding=(0, 4))
        paging.grid(row=7, column=0, columnspan=2, sticky="ew")
        paging.columnconfigure(0, weight=1)
        self._empty_label = ttk.Label(paging, style="Muted.TLabel")
        self._empty_label.grid(row=0, column=0, sticky="w")
        self.annotation_button = ttk.Button(paging, command=self._edit_annotation, state="disabled")
        self.annotation_button.grid(row=0, column=2, padx=(0, 7))
        self.tls_details_button = ttk.Button(paging, command=self._show_tls_details, state="disabled")
        self.tls_details_button.grid(row=0, column=1, padx=(0, 7))
        self._bookmark_filter = ttk.Checkbutton(
            paging, variable=self.bookmarked_only, command=self._apply_search
        )
        self._bookmark_filter.grid(row=0, column=3, padx=(0, 9))
        self._newer_button = ttk.Button(paging, command=self._newer)
        self._newer_button.grid(row=0, column=4, padx=(0, 7))
        self._older_button = ttk.Button(paging, command=self._older)
        self._older_button.grid(row=0, column=5)
        self._show_new_button = ttk.Button(paging, command=self._show_new_entries, takefocus=True, width=0)
        self._show_new_button.grid(row=1, column=0, columnspan=6, sticky="w", pady=(4, 0))
        self._show_new_button.grid_remove()

        footer = ttk.Frame(shell)
        footer.grid(row=8, column=0, columnspan=2, sticky="ew", pady=(1, 0))
        footer.columnconfigure(0, weight=1)
        self._capture_state = ttk.Label(footer, style="Section.TLabel")
        self._capture_state.grid(row=0, column=0, sticky="w")
        self._capture_counts = ttk.Label(footer, style="Muted.TLabel", wraplength=650)
        self._capture_counts.grid(row=1, column=0, sticky="w")
        self._tls_counts = ttk.Label(footer, style="Muted.TLabel")
        self._tls_counts.grid(row=0, column=1, sticky="e")
        self._tls_counts.grid_remove()
        self._copy_progress = ttk.Frame(footer)
        self._copy_progress.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self._copy_progress.columnconfigure(0, weight=1)
        self._copy_message = ttk.Label(self._copy_progress, style="Muted.TLabel", wraplength=500)
        self._copy_message.grid(row=0, column=0, sticky="w", padx=(0, 9))
        self._copy_cancel_button = ttk.Button(self._copy_progress, command=self._cancel_project_copy)
        self._copy_cancel_button.grid(row=0, column=1, sticky="e")
        self._copy_progress.grid_remove()

        def compact_chrome(event: tk.Event) -> None:
            compact = event.height < 600
            if compact == self._compact_proxy_layout:
                return
            self._compact_proxy_layout = compact
            heading.grid_configure(columnspan=1 if compact else 2)
            if compact:
                brand.grid_remove()
            else:
                brand.grid()
            self._project_label.configure(wraplength=0 if compact else max(1, self._project_label.winfo_width()))
            navigation.grid_configure(
                row=0 if compact else 1, column=1 if compact else 0,
                columnspan=1 if compact else 2, pady=0 if compact else (1, 6),
            )
            controls.configure(padding=(10, 2 if compact else 4))
            paging.configure(padding=(0, 2 if compact else 4))
            self._http_details.set_compact(compact)
            self._schedule_history_layout()

        shell.bind("<Configure>", compact_chrome)
        self._new_button.focus_set()

    def _build_settings(self) -> None:
        style = ttk.Style(self.root)
        style.configure("Sidebar.TNotebook", tabposition="wn")
        self._settings_pages = ttk.Notebook(self._capture_tabs, name="settings", style="Sidebar.TNotebook")
        self._capture_tabs.add(self._settings_pages)
        self._settings_pages.bind("<Configure>", self._layout_settings)
        self._proxy_settings = ProxySettingsPanel(
            self._settings_pages, self.tr, on_save=self._save_proxy_settings, on_close=self._close_proxy_settings,
        )
        self._settings_pages.add(self._proxy_settings)
        appearance = self._appearance_settings = ttk.Frame(self._settings_pages, name="appearance", padding=14)
        self._settings_pages.add(appearance)
        self._theme_choices = tuple(
            ttk.Radiobutton(appearance, value=theme, variable=self._theme, command=self._change_theme)
            for theme in THEMES
        )
        for choice in self._theme_choices:
            choice.pack(anchor="w", pady=(0, 7))
        self._appearance_done = ttk.Button(appearance, command=self._close_proxy_settings)
        self._appearance_done.pack(anchor="w", pady=(8, 0))

    def _layout_settings(self, event: tk.Event) -> None:
        style = "Sidebar.TNotebook" if event.width >= 865 else "TNotebook"
        if self._settings_pages.cget("style") != style:
            self._settings_pages.configure(style=style)

    def _select_workspace(self, index: int) -> None:
        if index in (0, _TARGET_WORKSPACE):
            from_http = self._capture_tabs.index("current") == 0
            self._capture_tabs.select(0)
            self._set_resource_view(index == _TARGET_WORKSPACE, take_focus=from_http)
        else:
            self._capture_tabs.select(index)

    def _toggle_http_details(self) -> None:
        self._layout_http_inspector()
        self._details_toggle.focus_set()
        self._schedule_history_layout()

    def _target_split_minimums(self) -> tuple[int, int]:
        messages = sum(self._traffic_previews[key].minimum_width(compact=True) for key in ("request", "response"))
        return 285, max(380, messages + SASH_THICKNESS)

    def _narrow_target(self) -> bool:
        minimum = _HTTP_MESSAGES_MIN_WIDTH + _HTTP_DETAILS_MIN_WIDTH + SASH_THICKNESS
        return self._show_resources and self._http_workbench.winfo_width() < minimum

    def _layout_http_inspector(self, _event: tk.Event | None = None) -> None:
        workbench = self._http_workbench
        narrow = self._narrow_target()
        preference = self._show_narrow_target_details if narrow else self._show_http_details
        if self._details_toggle.cget("variable") != str(preference):
            self._details_toggle.configure(variable=preference)
        show_details = preference.get()
        show_messages = not (narrow and show_details)
        panes = workbench.panes()
        focused = self.root.focus_get() or self.root.focus_lastfor()
        for pane, visible, weight, position in (
            (self._http_messages, show_messages, 1, 0),
            (self._http_details, show_details, 0, "end"),
        ):
            if visible and str(pane) not in panes:
                workbench.insert(position, pane, weight=weight)
            elif not visible and str(pane) in panes:
                if focused is pane or str(focused).startswith(f"{pane}."):
                    # Move focus while both the pane and toggle are still mapped.
                    self._details_toggle.focus_set()
                workbench.forget(pane)
        if workbench.panes() != panes:
            resizable = show_messages and show_details
            workbench.configure(takefocus=resizable)
            if resizable:
                self.root.after_idle(self._restore_http_details_split, None)

    def _http_details_changed(self, _event: tk.Event) -> None:
        if not self._show_resources:
            self._schedule_history_layout()

    def _schedule_history_layout(self) -> None:
        if self._history_layout_job is None:
            self._history_layout_job = self.root.after_idle(self._restore_history_layout)

    def _restore_history_layout(self) -> None:
        self._history_layout_job = None
        key = "target_map" if self._show_resources else "http_history"
        self._traffic_splitters[key](None)
        if self._narrow_target():
            self._traffic_splitters["http_preview"](None)

    def _set_resource_view(self, visible: bool, *, take_focus: bool = True) -> None:
        if visible == self._show_resources:
            return

        self._workspace_focus_generation += 1
        table = self.history.master
        stack = table.master
        if visible:
            self._history_return_focus = self.root.focus_get()
            if self._search_job is not None:
                self._apply_search()
            if window := self.root.children.get("saved_history_filters"):
                window.destroy()
            stack.forget(table)
            self._http_workspace.insert(0, self._resource_map, weight=0)
        else:
            self._http_workspace.forget(self._resource_map)
            stack.insert(0, table, weight=3)
        self._http_workspace.configure(takefocus=visible)
        stack.configure(takefocus=not visible)
        self._show_resources = visible
        self._layout_http_inspector()
        if visible:
            self._load_resources()

        self._sync_capture_controls()
        self._inspect()
        self._schedule_history_layout()
        if take_focus:
            focus = self._resource_map.tree if visible else self._history_return_focus
            if focus not in (self._resource_map.tree, self.history, self._search_entry):
                focus = self.history if self.history.selection() else self._search_entry
            self._schedule_workspace_focus(0, focus)
        if not visible:
            self._history_return_focus = None

    def _load_resources(self) -> None:
        if not self._resources_loaded:
            self._resource_map.reset(has_project=self._project is not None)
            self._resources_loaded = True

    def _read_http_resources(self, before_id: int | None) -> HttpResourcePage:
        if self._project is None:
            return HttpResourcePage((), 0, None)
        return self._project.http_resource_page(before_id=before_id)

    def _inspect_resource(self, _exchange_id: int | None) -> None:
        if self._show_resources:
            self._inspect()

    def _history_surface(
        self, parent: tk.Misc, columns: tuple[str, ...], widths: tuple[int, ...], *, relay: bool = False,
    ) -> tuple[ttk.Panedwindow, ttk.Treeview]:
        panes = ttk.Panedwindow(parent, orient="vertical")
        panel = ttk.Frame(panes)
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        panes.add(panel, weight=3)
        history = ttk.Treeview(panel, columns=columns, show="headings", selectmode="browse", height=12)
        history.grid(row=0, column=0, sticky="nsew")
        for column, width in zip(columns, widths):
            history.column(column, width=width, minwidth=46, stretch=column in ("history_path", "relay_destination_address"))
        scrollbar = ttk.Scrollbar(panel, orient="vertical", command=history.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(panel, orient="horizontal", command=history.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        history.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal.set)
        history.bind("<<TreeviewSelect>>", lambda _event: self._inspect(relay=relay))
        return panes, history

    def _bind_traffic_splitters(
        self, protocol: str, layout: dict[str, int], stack: ttk.Panedwindow, directions: ttk.Panedwindow,
        history: ttk.Treeview, first: TrafficPreview, second: TrafficPreview,
    ) -> None:
        def stack_minimums() -> tuple[int, int]:
            row_height = int(ttk.Style(history).lookup("Treeview", "rowheight"))
            # Keep one history row at short heights, otherwise two, and room for the previews.
            rows = 1 if protocol == "http" and self._compact_proxy_layout else 2
            table = history.master.winfo_reqheight() - (int(history.cget("height")) - rows) * row_height
            preview = max(first.minimum_height(), second.minimum_height())
            if protocol == "http" and self._show_http_details.get():
                headers = self._http_details.headers
                details = self._http_details.winfo_reqheight() - (int(headers.cget("height")) - 1) * row_height
                preview = max(preview, details)
            return table, preview

        def preview_minimums() -> tuple[int, int]:
            compact = protocol == "http" and self._narrow_target()
            return first.minimum_width(compact=compact), second.minimum_width(compact=compact)

        for name, panes, minimums in (("history", stack, stack_minimums), ("preview", directions, preview_minimums)):
            key = f"{protocol}_{name}"
            self._traffic_splitters[key] = bind_splitter(
                panes, minimums, ratio=layout.get(key, TRAFFIC_LAYOUT_DEFAULTS[key]),
                on_change=lambda ratio, key=key: self._write_traffic_layout({key: ratio}),
            )

    def _restore_detached_previews(self) -> None:
        placements, self._pending_previews = self._pending_previews, {}
        focus = self._startup_preview_focus
        aqua = self.root.tk.call("tk", "windowingsystem") == "aqua"
        waiting = set(placements)
        workspace_focus = None if aqua else self.root.focus_lastfor()

        def mapped(key: str, window: tk.Toplevel) -> None:
            if focus is not None:
                focus.mapped(window)
            waiting.discard(key)
            if not waiting and workspace_focus is not None and workspace_focus.winfo_viewable():
                focused = self.root.focus_get()
                if focused is not None and any(self._traffic_previews[name].owns_focus(focused) for name in placements):
                    workspace_focus.focus_force()

        for key, state in placements.items():
            preview = self._traffic_previews[key]
            if preview.restore(state.placement, partial(mapped, key), watch=focus.watch if focus is not None else None):
                self._preview_revisions[key] = state.revision
            else:
                waiting.discard(key)

    def _cancel_startup_preview_focus(self) -> None:
        focus, self._startup_preview_focus = self._startup_preview_focus, None
        if focus is not None:
            focus.cancel()

    def _reset_traffic_layout(self) -> None:
        self._cancel_startup_preview_focus()
        self._pending_previews.clear()
        self._preview_revisions.clear()
        focused = self.root.focus_get()
        focused_preview = None
        for preview in self._traffic_previews.values():
            if focused is not None and preview.owns_focus(focused):
                focused_preview = preview
            else:
                preview.reset()
        if focused_preview is not None:
            focused_preview.reset(restore_focus=True)
        for key, restore in self._traffic_splitters.items():
            restore(TRAFFIC_LAYOUT_DEFAULTS[key])
        self._write_traffic_layout()

    def _write_traffic_layout(
        self, changes: dict[str, int] | None = None, *,
        detached: dict[str, DetachedPreviewState | None] | None = None,
        expected_detached: dict[str, str] | None = None,
    ) -> None:
        try:
            save_traffic_layout(changes, detached=detached, expected_detached=expected_detached)
        except OSError:
            self._show_notice("traffic_layout_error")
        else:
            if self._notice == "traffic_layout_error":
                self._show_notice(None)

    def _remember_detached_preview(self, key: str, placement: WindowPlacement | None) -> None:
        state = None
        if placement is None:
            self._preview_revisions.pop(key, None)
        else:
            state = DetachedPreviewState(uuid4().hex, placement)
            self._preview_revisions[key] = state.revision
        self._write_traffic_layout(detached={key: state})

    def _activate_preview_tab(self, tab: int) -> None:
        if self.root.state() in ("iconic", "withdrawn"):
            self.root.deiconify()
        self._capture_tabs.select(tab)
        self.root.lift()

    def _message_panel(self, parent: ttk.Panedwindow, key: str, tab: int) -> tuple[ttk.Label, ttk.Label, tk.Text]:
        preview = TrafficPreview(
            parent, key, self.tr, lambda: self._activate_preview_tab(tab),
            lambda placement: self._remember_detached_preview(key, placement), self._cancel_startup_preview_focus,
            message_modes=tab == 0,
        )
        self._traffic_previews[key] = preview
        self._preview_menu.add_command(command=preview.open)
        return preview.heading, preview.size, preview.text

    def _translate(self) -> None:
        self._menu.entryconfigure(0, label=self.tr("project"))
        self._menu.entryconfigure(1, label=self.tr("view"))
        self._menu.entryconfigure(2, label=self.tr("language"))
        self._menu.entryconfigure(3, label=self.tr("support"))
        self._view_menu.entryconfigure(0, label=self.tr("find_history"), accelerator=self._shortcut + "F")
        self._view_menu.entryconfigure(1, label=self.tr("inspect_exchange"))
        self._view_menu.entryconfigure(2, label=self.tr("appearance"))
        self._view_menu.entryconfigure(4, label=self.tr("compare_set_baseline"))
        self._view_menu.entryconfigure(self._evidence_menu_index, label=self.tr("evidence_preview"))
        self._view_menu.entryconfigure(self._http_tcp_menu_index, label=self.tr("http_tcp_open"))
        self._view_menu.entryconfigure(self._preview_menu_index, label=self.tr("preview_menu"))
        self._view_menu.entryconfigure(self._reset_layout_menu_index, label=self.tr("reset_traffic_layout"))
        for index, (key, preview) in enumerate(self._traffic_previews.items()):
            self._preview_menu.entryconfigure(index, label=self.tr(key))
            preview.translate()
        self._update_exchange_actions()
        for index, theme in enumerate(THEMES):
            self._appearance_menu.entryconfigure(index, label=self.tr(f"theme_{theme}"))
        self._support_menu.entryconfigure(0, label=self.tr("diagnostics"))
        self._project_menu.delete(0, "end")
        for key, suffix, action in (
            ("new", "N", self.new_project), ("open", "O", self.open_project),
            ("encrypted_new", "", lambda: self.new_project(encrypted=True)),
            ("packets_window", "", self._open_packets),
            ("encrypted_copy", "", self._create_encrypted_copy), ("close", "W", self._close_focused_window),
        ):
            accelerator = self._shortcut + suffix if suffix else ""
            self._project_menu.add_command(label=self.tr(key), accelerator=accelerator, command=action)
        for index, key in _WORKSPACES:
            label = self.tr(key)
            self._workspace_buttons[index].configure(text=label)
            if index != _TARGET_WORKSPACE:
                self._capture_tabs.tab(index, text=label, underline=0)
        self._settings_pages.tab(self._proxy_settings, text=self.tr("proxy_settings_section"), underline=0)
        self._settings_pages.tab(self._appearance_settings, text=self.tr("appearance"), underline=0)
        for choice, theme in zip(self._theme_choices, THEMES, strict=True):
            choice.configure(text=self.tr(f"theme_{theme}"))
        self._appearance_done.configure(text=self.tr("proxy_settings_done"))
        self._proxy_settings.translate()
        self._http_details.retranslate()
        self._resource_map.retranslate()
        for widget, key in (
            (self._new_button, "new"), (self._open_button, "open"),
            (self._origin_label, "proxy_listener_route"),
            (self._proxy_settings_button, "proxy_settings"),
            (self._relay_target_label, "relay_target"),
            (self.annotation_button, "annotation"), (self._bookmark_filter, "bookmark_filter"),
            (self._status_label, "status"), (self._saved_filters_button, "saved_filters_button"),
            (self._details_toggle, "http_details"),
            (self._tls_ca_button, "tls_choose_ca"), (self._tls_reset_button, "tls_reset_ca"),
            (self.tls_details_button, "tls_details"),
            (self._client_button, "client_launch"),
            (self._newer_button, "newer"), (self._older_button, "older"),
            (self._show_new_button, "show_new_entries"),
            (self._copy_cancel_button, "cancel"),
        ):
            widget.configure(text=self.tr(key))
        status_class = max(0, self._status_filter.current())
        self._status_filter.configure(values=(self.tr("status_all"), "1xx", "2xx", "3xx", "4xx", "5xx"))
        self._status_filter.current(status_class)
        for column in COLUMNS[:-1]:
            self.history.heading(column, text="#" if column == "id" else self.tr(column))
        for column in RELAY_COLUMNS:
            self.relay_history.heading(column, text=self.tr(column))
        self._show_project_label()
        self._sync_capture_controls()
        if self._show_resources:
            self._schedule_history_layout()
        self._render_status()
        self._refresh_history(incoming=self._history_page.new_entries)
        self._inspect()
        self._inspect(relay=True)
        self._show_notice(self._notice)
        if self._packet_window is not None and self._packet_window.window.winfo_exists():
            self._packet_window.retranslate()

    def _change_language(self) -> None:
        self._translate()
        try:
            save_language(self.language)
        except OSError:
            self._show_notice("language_error")

    def _change_theme(self) -> None:
        theme = self._theme.get()
        apply_desktop_theme(self.root, theme)
        try:
            save_theme(theme)
        except OSError:
            self._show_notice("theme_error")
        else:
            if self._notice == "theme_error":
                self._show_notice(None)

    def _show_notice(self, key: str | None) -> None:
        self._notice = key
        if key is None:
            self._notice_label.grid_remove()
        else:
            style = "Muted.TLabel" if key in ("encrypted_copy_done", "encrypted_copy_cancelled") else "Notice.TLabel"
            self._notice_label.configure(text=self.tr(key), style=style)
            self._notice_label.grid()

    def _file_types(self) -> list[tuple[str, str]]:
        return [
            (self.tr("project_type"), f"*{PROJECT_SUFFIX}"),
            (self.tr("encrypted_type"), f"*{ENCRYPTED_PROJECT_SUFFIX}"),
            (self.tr("all_files"), "*"),
        ]

    def _project_change_blocked(self) -> bool:
        return (
            self._stopping or self._packet_results is not None or self._copy_results is not None
            or self._close_after_copy
        )

    def new_project(self, *, encrypted: bool = False) -> None:
        self._cancel_startup_preview_focus()
        if self._project_change_blocked():
            return
        if encrypted:
            try:
                require_sqlcipher()
            except ProjectEncryptionUnavailable:
                self._show_notice("encrypted_unavailable")
                return
        suffix = ENCRYPTED_PROJECT_SUFFIX if encrypted else PROJECT_SUFFIX
        path = filedialog.asksaveasfilename(
            parent=self.root, title=self.tr("encrypted_new" if encrypted else "project_new"), defaultextension=suffix,
            filetypes=self._file_types(), confirmoverwrite=False,
        )
        if path:
            filename = Path(path)
            if encrypted and filename.suffix.casefold() != ENCRYPTED_PROJECT_SUFFIX:
                filename = filename.with_name(filename.name + ENCRYPTED_PROJECT_SUFFIX)
            if filename.exists():
                self._show_notice("project_exists")
                return
            self._open_path(filename, create=True)

    def open_project(self) -> None:
        self._cancel_startup_preview_focus()
        if self._project_change_blocked():
            return
        path = filedialog.askopenfilename(parent=self.root, title=self.tr("project_open"), filetypes=self._file_types())
        if path:
            self._open_path(Path(path))

    def _create_encrypted_copy(self) -> None:
        source, project = self._path, self._project
        if source is None or self._project_change_blocked():
            return
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable:
            self._show_notice("encrypted_unavailable")
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, title=self.tr("encrypted_copy"), initialdir=source.parent,
            defaultextension=ENCRYPTED_PROJECT_SUFFIX, confirmoverwrite=False,
            filetypes=[(self.tr("encrypted_type"), f"*{ENCRYPTED_PROJECT_SUFFIX}")],
        )
        if not path:
            return
        destination = Path(path)
        if destination.suffix.casefold() != ENCRYPTED_PROJECT_SUFFIX:
            destination = destination.with_name(destination.name + ENCRYPTED_PROJECT_SUFFIX)
        try:
            exists = destination.exists() or destination.is_symlink()
        except OSError:
            self._show_notice("encrypted_copy_error")
            return
        if exists:
            self._show_notice("project_exists")
            return
        destination_password = request_passphrase(
            self.root, self.tr, create=True, title=self.tr("encrypted_copy_passphrase"),
        )
        if destination_password is None or project is not self._project or self._project_change_blocked():
            return

        source_password = self._project_password
        results: queue.Queue[str] = queue.Queue(maxsize=1)
        self._copy_cancel.clear()

        def copy_project() -> None:
            try:
                create_encrypted_copy(
                    source, destination, source_password=source_password,
                    destination_password=destination_password, cancelled=self._copy_cancel.is_set,
                )
            except ProjectCopyCancelled:
                message = "encrypted_copy_cancelled"
            except ProjectCopyDurabilityError:
                message = "encrypted_copy_durability"
            except ProjectEncryptionUnavailable:
                message = "encrypted_unavailable"
            except FileExistsError:
                message = "project_exists"
            except Exception:
                # The worker reports a localized result without exception details.
                message = "encrypted_copy_error"
            else:
                message = "encrypted_copy_done"
            results.put(message)

        worker = threading.Thread(target=copy_project, name="WireSift encrypted copy")
        try:
            worker.start()
        except RuntimeError:
            self._show_notice("encrypted_copy_error")
            return
        self._copy_results = results
        self._show_notice(None)
        self._sync_capture_controls()

    def _cancel_project_copy(self) -> None:
        if self._copy_results is not None:
            self._copy_cancel.set()
            self._sync_capture_controls()

    def _poll_project_copy(self) -> None:
        if self._copy_results is None:
            return
        try:
            message = self._copy_results.get_nowait()
        except queue.Empty:
            return
        self._copy_results = None
        self._show_notice(message)
        self._sync_capture_controls()
        if self._close_after_copy:
            self.root.after_idle(self.close)

    def _open_path(self, path: Path, *, create: bool = False) -> None:
        def open_when_ready() -> None:
            password = None
            try:
                if path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX:
                    require_sqlcipher()
                    password = request_passphrase(self.root, self.tr, create=create)
                    if password is None:
                        return
                new_project = Project(path, create=create, password=password)
            except ProjectEncryptionUnavailable:
                self._show_notice("encrypted_unavailable")
                return
            except ProjectUnlockError:
                self._show_notice("encrypted_unlock_failed")
                return
            except ProjectFormatError:
                self._show_notice("project_invalid")
                return
            except PROJECT_ERRORS:
                self._show_notice("project_error")
                return
            if self._packet_window is not None:
                if self._packet_window.window.winfo_exists():
                    self._packet_window.window.destroy()
                self._packet_window = None
            for name in ("message_inspector", "exchange_comparison", "evidence_preview", "saved_history_filters"):
                if window := self.root.children.get(name):
                    window.destroy()
            self._comparison_base = None
            if self._project is not None:
                self._project.close()
            self._project = new_project
            self._path = path
            self._project_password = password
            self._ca_file = None
            self._client_source = None
            self._status = CaptureStatus()
            self._show_project_label()
            self._show_notice(None)
            self._pagination = {False: _HistoryPagination(), True: _HistoryPagination()}
            self._queries = {False: "", True: ""}
            self.bookmarked_only.set(False)
            self._status_filter.current(0)
            self._visible_rows.clear()
            for tree in (self.history, self.relay_history):
                tree.delete(*tree.get_children())
            self._history_return_focus = None
            self._resources_loaded = self._resources_active
            self._resource_map.reset(has_project=self._resources_loaded)
            self.search.set("")
            self._refresh_history()
            self._inspect()
            self._inspect(relay=True)
            self._render_status()
            self._sync_capture_controls()
            if self._settings_active:
                self._load_proxy_settings()
                self._focus_settings()
            elif self._resources_active:
                self._resource_map.focus_tree()
            else:
                control = self._relay_destination_entry if self._relay_active else self._proxy_settings_button
                control.focus_set()

        self._stop_capture(open_when_ready)

    def _show_project_label(self) -> None:
        title = self.tr("project_none")
        if self._path is not None:
            title = visible_text(self._path.name, multiline=False)
            if self._project is not None and self._project.encrypted:
                title = self.tr("encrypted_project_label", name=title)
        self._project_label.configure(text=title)

    def _toggle_capture(self, *, relay: bool = False) -> None:
        if self._packet_results is not None:
            self._show_notice("packets_work_in_progress")
            return
        if self._session is not None:
            self._stop_capture()
        elif self._path is not None:
            self._diagnostic_session = str(uuid4())
            self._diagnostic_counts.clear()
            session = None
            try:
                target = self.relay_destination.get().strip() if relay else self.origin.get().strip() or None
                ca_file = self._ca_file if not relay and self._https_origin else None
                session = CaptureSession(
                    self._path, target, relay=relay, ca_file=ca_file, password=self._project_password,
                    http_engine=self._http_engine, port=0 if relay else self._http_port,
                    bind_host=DEFAULT_HTTP_BIND_HOST if relay else self._http_bind_host,
                    additional_http_listeners=() if relay else self._additional_http_listeners,
                )
                port = session.start()
            except TrustAnchorError:
                self._record_diagnostic(Event.PROXY_CONFIG_INVALID)
                self._show_notice("tls_ca_error")
                return
            except ValueError:
                self._record_diagnostic(Event.RELAY_CONFIG_INVALID if relay else Event.PROXY_CONFIG_INVALID)
                self._show_notice("relay_port_error" if relay else "origin_error")
                return
            except NativeProxyUnavailable:
                self._record_diagnostic(Event.PROXY_CONFIG_INVALID)
                self._show_notice("native_proxy_unavailable")
                return
            except OSError:
                self._record_diagnostic(Event.RELAY_BIND_FAILED if relay else Event.PROXY_BIND_FAILED)
                self._show_notice("proxy_error")
                return
            finally:
                if session is not None and session.stop_failed:
                    self._session = session
                    self._session_is_relay = relay
                    self._handle_stop_failure()
            self._session = session
            self._session_is_relay = relay
            self._client_source = None
            self.relay_bound_port = port if relay else None
            self.bound_port = None if relay else port
            self._status = CaptureStatus()
            self._show_notice(None)
            self._record_diagnostic(Event.RELAY_STARTED if relay else Event.PROXY_STARTED)
            self._sync_capture_controls()
            if self._settings_active:
                self._load_proxy_settings()
            self._render_status()

    def _open_packets(self) -> PacketWindow | None:
        project, path = self._project, self._path
        if project is None or path is None or self._close_after_copy:
            return None
        current = self._packet_window
        if current is not None and current.window.winfo_exists():
            current.clear_http_context()
            current.window.deiconify()
            current.window.lift()
            return current
        self._packet_window = PacketWindow(
            self.root, project, self._start_packet_import, lambda: self.language,
            project_name=path.name, number=lambda value: number(self.language, value),
        )
        importing = self._packet_results is not None
        self._packet_window.set_importing(importing or self._copy_results is not None)
        if importing:
            self._packet_window.show_notice("packets_importing")
        return self._packet_window

    def _open_http_tcp(self) -> None:
        if self._search_job is not None and not self._apply_search():
            return
        exchange_id, project = self._selected_http_exchange(), self._project
        if exchange_id is None or project is None:
            return
        try:
            client_socket = project.get_http_client_socket(exchange_id)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return
        if client_socket is None:
            self._show_notice("http_tcp_unavailable")
            return
        location = self._http_history_location(exchange_id)
        if window := self._open_packets():
            self._show_notice(None)
            window.show_http_context(exchange_id, client_socket, lambda: self._return_from_http_tcp(project, location))

    def _http_history_location(self, exchange_id: int) -> _HttpHistoryLocation:
        rows = self.history.get_children()
        return _HttpHistoryLocation(
            exchange_id, self.search.get(), self._status_filter.current(), self.bookmarked_only.get(),
            tuple(self._history_page.pages), int(rows[0]) if rows else exchange_id,
        )

    def _return_from_http_tcp(self, project: Project, location: _HttpHistoryLocation) -> None:
        if self._project is not project:
            return
        self._activate_preview_tab(0)
        self._set_resource_view(False, take_focus=False)
        self.root.after_idle(self._restore_http_history, project, location)

    def _restore_http_history(self, project: Project, location: _HttpHistoryLocation) -> None:
        if self._project is not project or self._relay_active:
            return
        row = str(location.exchange_id)
        if self._http_history_location(location.exchange_id) != location or not self.history.exists(row):
            self.search.set(location.query)
            if self._search_job is not None:
                self.root.after_cancel(self._search_job)
                self._search_job = None
            self._status_filter.current(location.status_index)
            self.bookmarked_only.set(location.bookmarked_only)
            refreshed = self._refresh_history(pages=list(location.pages))
            # New records can have moved the original latest page. Anchor it to the old first row.
            if (refreshed and not self.history.exists(row) and self._history_page.pages == [None]
                    and location.first_id < (1 << 63) - 1):
                refreshed = self._refresh_history(pages=[None, location.first_id + 1])
            if not refreshed or not self.history.exists(row):
                self.history.selection_remove(*self.history.selection())
                if refreshed:
                    self._show_notice("http_tcp_exchange_unavailable")
                self._search_entry.focus_force()
                return
        self._return_to_history_selection(project, row)
        self.history.focus_force()

    def _start_packet_import(self, source: Path) -> None:
        window, path = self._packet_window, self._path
        if (
            window is None or path is None or self._packet_results is not None
            or self._copy_results is not None or self._close_after_copy
        ):
            return
        if self._session is not None or self._stopping:
            window.show_notice("packets_stop_first")
            return
        password = self._project_password
        results: queue.Queue[tuple[ImportSummary | None, str | None]] = queue.Queue(maxsize=1)
        self._packet_cancel.clear()

        def import_file() -> None:
            try:
                with closing(Project(path, create=False, password=password)) as project:
                    summary = project.packet_archive.import_capture(source, cancelled=self._packet_cancel.is_set)
            except PacketImportCancelled:
                results.put((None, None))
            except PROJECT_ERRORS:
                results.put((None, "packets_import_error"))
            else:
                results.put((summary, "packets_imported"))

        worker = threading.Thread(target=import_file, name="WireSift packet import")
        try:
            worker.start()
        except RuntimeError:
            window.show_notice("packets_import_error")
            return
        self._packet_results = results
        self._sync_capture_controls()
        window.show_notice("packets_importing")

    def _poll_packet_import(self) -> None:
        if self._packet_results is None:
            return
        try:
            summary, message = self._packet_results.get_nowait()
        except queue.Empty:
            return
        self._packet_results = None
        self._sync_capture_controls()
        current = self._packet_window
        if current is not None and current.window.winfo_exists():
            if summary is not None:
                current.refresh(source_id=summary.source_id)
            current.show_notice(message)
        if self._close_after_import:
            self.root.after_idle(self.close)

    def _ensure_diagnostics(self) -> DiagnosticLog:
        if self._diagnostic_log is None:
            self._diagnostic_log = DiagnosticLog(configuration_path().parent / "diagnostics.sqlite3")
        return self._diagnostic_log

    def _record_diagnostic(self, event: Event, count: int = 1) -> None:
        if self._diagnostic_failed:
            return
        try:
            self._ensure_diagnostics().record(event, session=self._diagnostic_session, count=count)
        except (OSError, sqlite3.Error, ValueError):
            self._diagnostic_failed = True
            if self._notice is None:
                self._show_notice("diag_unavailable")

    def _open_diagnostics(self) -> None:
        current = self._diagnostic_window
        if current is not None and current.window.winfo_exists():
            current.window.lift()
            return
        try:
            log = self._ensure_diagnostics()
        except (OSError, sqlite3.Error, ValueError):
            self._show_notice("diag_unavailable")
            return
        self._diagnostic_failed = False
        self._diagnostic_window = DiagnosticWindow(self.root, log, self.tr)

    def _report_capture_diagnostics(self, status: CaptureStatus, stopped: bool) -> None:
        events = (
            (Event.TLS_VERIFICATION_FAILED, status.tls_failed),
            (Event.WRITER_FAILED, max(status.write_failures, int(status.writer_failed))),
            (Event.RELAY_NETWORK_FAILED if self._session_is_relay else Event.PROXY_NETWORK_FAILED,
             max(0, status.failed - status.tls_failed - status.write_failures)),
            (Event.LISTENER_DROPPED, status.listener_drops),
            (Event.QUEUE_DROPPED, status.queue_drops),
        )
        for event, total in events:
            recorded = self._diagnostic_counts.get(event, 0)
            if total > recorded and (not recorded or stopped):
                self._record_diagnostic(event, total - recorded)
                self._diagnostic_counts[event] = total

    def _stop_capture(self, on_done=None) -> None:
        if self._session is None:
            if on_done is not None:
                on_done()
            return
        if on_done is not None:
            self._after_stop = on_done
        if not self._stopping:
            self._stopping = True
            self._proxy_settings.suspend_copy()
            self._session.stop()
            self._sync_capture_controls()
            self._render_status()

    def _handle_stop_failure(self) -> None:
        self._stopping = False
        self.bound_port = None
        self.relay_bound_port = None
        self._sync_capture_controls()
        if self._settings_active:
            self._load_proxy_settings()
        self._render_status()

    def _sync_capture_controls(self) -> None:
        importing = self._packet_results is not None
        copying = self._copy_results is not None
        workspace = self._capture_tabs.index("current")
        self._active_workspace.set(_TARGET_WORKSPACE if workspace == 0 and self._show_resources else workspace)
        history_active = not (self._settings_active or self._resources_active)
        self._http_view_label.configure(text=self.tr("site_map" if self._resources_active else "history"))
        for frame, visible in (
            (self._http_navigation, not (self._relay_active or self._settings_active)),
            (self._proxy_settings_button, not self._resources_active),
            (self._capture_controls, history_active),
            (self._history_controls, history_active),
            (self._history_paging, history_active),
        ):
            if visible:
                frame.grid()
            else:
                frame.grid_remove()
        controls = (
            (False, (self._origin_label, self._origin_summary), self.start_button),
            (True, (self._relay_target_label, self._relay_destination_entry), self.relay_start_button),
        )
        for relay, widgets, button in controls:
            for widget in (*widgets, button):
                if relay == self._relay_active:
                    widget.grid()
                else:
                    widget.grid_remove()
            running = self._session is not None and self._session_is_relay == relay
            enabled = (
                self._project is not None and not self._stopping and not importing
                and not self._close_after_copy and (running or self._session is None)
            )
            button.configure(text=self.tr("stop" if running else "start"), state="normal" if enabled else "disabled")
        self._relay_destination_entry.configure(state="normal" if self._session is None else "disabled")
        self._search_label.configure(text=self.tr("relay_search" if self._relay_active else "search"))
        self._saved_filters_button.configure(
            state="normal" if self._project is not None and not self._resources_active else "disabled",
        )
        self._view_menu.entryconfigure(1, state="normal" if self._selected_http_exchange() is not None else "disabled")
        for widget in (
            self.annotation_button, self._bookmark_filter, self.tls_details_button, self._status_controls,
        ):
            if self._relay_active or self._resources_active:
                widget.grid_remove()
            else:
                widget.grid()
        state = "disabled" if self._project_change_blocked() else "normal"
        for index, button in enumerate((self._new_button, self._open_button)):
            button.configure(state=state)
            self._project_menu.entryconfigure(index, state=state)
        self._project_menu.entryconfigure(2, state=state)
        self._project_menu.entryconfigure(
            3, state="normal" if self._project is not None and not self._close_after_copy else "disabled",
        )
        self._project_menu.entryconfigure(4, state=state if self._project is not None else "disabled")
        if copying:
            cancelling = self._copy_cancel.is_set()
            text = self.tr("encrypted_copy_cancelling" if cancelling else "encrypted_copy_running")
            self._copy_message.configure(text=text)
            self._copy_cancel_button.configure(state="disabled" if cancelling else "normal")
            self._copy_progress.grid()
        else:
            self._copy_progress.grid_remove()
        if self._packet_window is not None:
            self._packet_window.set_importing(importing or copying or self._close_after_copy)
        self._refresh_tls_controls()
        self._refresh_client_controls()

    def _refresh_client_controls(self) -> None:
        self._origin_summary.configure(text=self.origin.get().strip() or self.tr("proxy_listener_from_request"))
        if self._relay_active or self._https_origin:
            self._client_button.grid_remove()
        else:
            self._client_button.grid()
        running = not (self._relay_active or self._https_origin) and self.bound_port is not None
        self._client_button.configure(state="normal" if running and not self._stopping else "disabled")
        if running and self._client_source:
            self._client_source_label.configure(text=self.tr("client_launched", name=self._client_source))
            self._client_source_label.grid()
        else:
            self._client_source_label.grid_remove()

    def _choose_client(self) -> None:
        if self.bound_port is None or self._stopping or self._https_origin:
            return
        route = self.origin.get().strip() or self.tr("proxy_listener_from_request")
        ClientLaunchDialog(self.root, self.tr, route, self._start_client)

    def _start_client(self, executable: Path, arguments: list[str], browser: bool) -> str | None:
        port = self.bound_port
        if port is None or self._stopping or self._https_origin:
            return "client_capture_required"
        try:
            if browser:
                self._browser_processes.append(
                    launch_chromium(executable, self.origin.get().strip() or None, port, bind_host=self._http_bind_host),
                )
            else:
                self._client_processes.append(launch_client(executable, arguments, port, bind_host=self._http_bind_host))
        except (OSError, ValueError):
            return "client_launch_error"
        self._client_source = executable.name
        self._refresh_client_controls()
        return None

    def _reap_clients(self) -> None:
        self._client_processes = [process for process in self._client_processes if process.poll() is None]
        running_browsers = []
        for browser in self._browser_processes:
            try:
                cleaned = browser.clean_up()
            except OSError:
                # Browser helper processes can release profile files after the main process exits.
                cleaned = False
            if not cleaned:
                running_browsers.append(browser)
        self._browser_processes = running_browsers

    @property
    def _https_origin(self) -> bool:
        return self.origin.get().strip().lower().startswith("https://")

    def _origin_changed(self, *_args: str) -> None:
        self._refresh_tls_controls()
        self._refresh_client_controls()

    def _refresh_tls_controls(self) -> None:
        if self._relay_active or not self._https_origin:
            self._tls_options.grid_remove()
            return
        self._tls_options.grid()
        caption = self.tr("tls_default_trust")
        if self._ca_file is not None:
            filename = self._ca_file.name
            if len(filename) > 48:
                filename = filename[:30] + "…" + filename[-15:]
            caption = self.tr("tls_custom_trust", name=filename)
        self._tls_trust_label.configure(text=caption)
        inactive = self._session is None and not self._stopping
        self._tls_ca_button.configure(state="normal" if inactive else "disabled")
        self._tls_reset_button.configure(state="normal" if inactive and self._ca_file else "disabled")

    def _choose_ca(self) -> None:
        if self._session is not None or not self._https_origin:
            return
        path = filedialog.askopenfilename(
            parent=self.root, title=self.tr("tls_choose_ca"), filetypes=self._file_types_ca()
        )
        if path:
            self._ca_file = Path(path)
            self._show_notice(None)
            self._refresh_tls_controls()

    def _file_types_ca(self) -> list[tuple[str, str]]:
        return [(self.tr("tls_ca_files"), "*.pem *.crt *.cer"), (self.tr("all_files"), "*")]

    def _reset_ca(self) -> None:
        if self._session is None:
            self._ca_file = None
            self._show_notice(None)
            self._refresh_tls_controls()

    def _render_status(self) -> None:
        if self._stopping:
            state = self.tr("stopping")
        elif self._session is not None and self._session.stop_failed:
            state = self.tr("capture_stop_error")
        elif self.bound_port is not None:
            address = format_proxy_address(self.bound_port, self._http_bind_host)
            port_count = len(self._session.ports) if self._session is not None else 0
            if port_count > 1:
                state = self.tr("proxy_listeners_running", count=number(self.language, port_count), address=address)
            else:
                state = self.tr("tls_running" if self._https_origin else "running", address=address)
        elif self.relay_bound_port is not None:
            state = self.tr("relay_running", address=f"127.0.0.1:{self.relay_bound_port}")
        else:
            state = self.tr("stopped")
        self._capture_state.configure(text=state)
        self._capture_counts.configure(text=self.tr(
            "counts", saved=number(self.language, self._status.saved),
            admission=number(self.language, self._status.listener_drops),
            queued=number(self.language, self._status.queue_drops),
            failed=number(self.language, self._status.failed),
        ))
        if self._status.tls_failed or (self.bound_port is not None and self._https_origin):
            self._tls_counts.configure(text=self.tr("tls_count", count=number(self.language, self._status.tls_failed)))
            self._tls_counts.grid()
        else:
            self._tls_counts.grid_remove()

    def _poll(self) -> None:
        self._reap_clients()
        self._poll_packet_import()
        if self._session is not None:
            stopped = self._session.stopped
            status = self._session.status
            if status != self._status or stopped:
                self._report_capture_diagnostics(status, stopped)
            if (
                status.saved != self._status.saved and len(self._history_page.pages) == 1
                and self._session_is_relay == self._relay_active and self._search_job is None
            ):
                self._refresh_history(incoming=True)
            if status != self._status:
                if status.writer_failed:
                    self._show_notice("writer_error")
                elif status.tls_failed != self._status.tls_failed:
                    self._show_notice("tls_verify_error")
                elif status.failed != self._status.failed:
                    self._show_notice("relay_capture_error" if self._session_is_relay else "capture_error")
                self._status = status
                self._render_status()
            if self._stopping and self._session.stop_failed:
                self._handle_stop_failure()
            if stopped:
                self._record_diagnostic(Event.CAPTURE_STOPPED)
                self._session = None
                self.bound_port = None
                self.relay_bound_port = None
                self._stopping = False
                self._sync_capture_controls()
                if self._settings_active:
                    self._load_proxy_settings()
                self._render_status()
                on_done, self._after_stop = self._after_stop, None
                if on_done is not None:
                    self.root.after(0, on_done)
        self._poll_project_copy()
        self.root.after(120, self._poll)

    def _change_tab(self, _event: tk.Event) -> None:
        workspace = self._capture_tabs.index("current")
        if workspace == 2:
            if not self._settings_active:
                self._settings_return_focus = self._settings_return_focus or self.root.focus_get()
                if window := self.root.children.get("saved_history_filters"):
                    window.destroy()
                self._settings_active = True
                self._load_proxy_settings()
                self._sync_capture_controls()
                self._update_exchange_actions()
                self._focus_settings()
            return

        relay = workspace == 1
        switched_traffic = relay != self._relay_active
        was_settings, self._settings_active = self._settings_active, False
        if not (switched_traffic or was_settings):
            return
        if switched_traffic:
            if self._search_job is not None:
                self._apply_search()
            self._queries[self._relay_active] = self.search.get()
            self._relay_active = relay
            if relay and (window := self.root.children.get("saved_history_filters")):
                window.destroy()
            self.search.set(self._queries[relay])
            self._cancel_search()
        self._sync_capture_controls()
        if switched_traffic:
            newest_cached = len(self._history_page.pages) == 1 and relay in self._visible_rows
            self._refresh_history(incoming=newest_cached)
        if self._resources_active:
            self._load_resources()
        if self._relay_active:
            self._update_exchange_actions()
        else:
            self._inspect()
        if was_settings:
            focus, self._settings_return_focus = self._settings_return_focus, None
            self._schedule_workspace_focus(workspace, None if switched_traffic else focus)
        elif switched_traffic and self._resources_active:
            self._resource_map.focus_tree()

    def _schedule_workspace_focus(self, workspace: int, focus: tk.Misc | None) -> None:
        self._workspace_focus_generation += 1
        self.root.after_idle(self._restore_workspace_focus, workspace, focus, self._workspace_focus_generation)

    def _restore_workspace_focus(self, workspace: int, focus: tk.Misc | None, generation: int) -> None:
        if generation != self._workspace_focus_generation or self._capture_tabs.index("current") != workspace:
            return
        # Packing the history toolbar can take a second idle layout pass.
        if focus is not None and focus.winfo_exists() and not focus.winfo_viewable():
            self.root.update_idletasks()
        if generation != self._workspace_focus_generation or self._capture_tabs.index("current") != workspace:
            return
        if (focus is not None and focus not in (self.root, self._capture_tabs) and focus.winfo_exists()
                and focus.winfo_viewable() and focus.winfo_toplevel() is self.root):
            focus.focus_set()
        elif self._resources_active:
            self._resource_map.focus_tree()
        else:
            history = self.relay_history if self._relay_active else self.history
            (history if history.selection() else self._search_entry).focus_set()

    def _open_proxy_settings(self) -> None:
        if not self._settings_active:
            self._settings_return_focus = self.root.focus_get()
            self._settings_pages.select(self._proxy_settings)
            self._capture_tabs.select(self._settings_pages)

    def _focus_settings(self) -> None:
        if self._settings_pages.select() == str(self._proxy_settings):
            self._proxy_settings.listeners.focus_set()
        else:
            self._settings_pages.focus_set()

    def _close_proxy_settings(self) -> None:
        self._capture_tabs.select(1 if self._relay_active else 0)

    def _leave_settings(self, _event: tk.Event) -> str | None:
        if self._settings_active:
            self._close_proxy_settings()
            return "break"
        return None

    def _load_proxy_settings(self) -> None:
        try:
            primary = HttpListenerConfig(self.origin.get().strip() or None, self._http_port, self._http_bind_host)
        except ValueError:
            primary = HttpListenerConfig()
        active = self._session.ports if self._session is not None and not self._session_is_relay else ()
        self._proxy_settings.load(
            (primary, *self._additional_http_listeners), active_ports=active, editable=self._session is None,
            copy_available=self.bound_port is not None and not self._stopping,
        )

    def _save_proxy_settings(self, configs: tuple[HttpListenerConfig, ...]) -> bool:
        if self._session is not None or not configs:
            return False
        try:
            save_http_listener_settings(self._proxy_settings_path, configs)
        except (OSError, ValueError):
            return False
        primary = configs[0]
        self._http_port = primary.port
        self._http_bind_host = primary.bind_host
        self._additional_http_listeners = configs[1:]
        origin = primary.origin or ""
        if origin != self.origin.get().strip():
            self._ca_file = None
        self.origin.set(origin)
        self._close_proxy_settings()
        return True

    def _focus_search(self, _event: tk.Event | None = None) -> str:
        if not self._relay_active:
            self._set_resource_view(False, take_focus=False)
        if self._settings_active:
            self._settings_return_focus = self._search_entry
            self._close_proxy_settings()
        elif self._search_entry.winfo_viewable():
            self._workspace_focus_generation += 1
            self._search_entry.focus_set()
        else:
            workspace = self._capture_tabs.index("current")
            self._schedule_workspace_focus(workspace, self._search_entry)
        self._search_entry.selection_range(0, "end")
        return "break"

    def _focus_search_results(self, _event: tk.Event) -> str:
        if self._search_job is not None:
            refreshed = self._apply_search()
        else:
            refreshed = self._refresh_history(reuse_if_current=True)
        if refreshed:
            self._focus_history_results()
        return "break"

    def _focus_history_results(self) -> None:
        tree = self.relay_history if self._relay_active else self.history
        rows = tree.selection() or tree.get_children()
        if rows:
            row = rows[0]
            tree.focus_set()
            tree.focus(row)
            tree.selection_set(row)
            tree.see(row)
        else:
            self._search_entry.focus_set()

    def _open_saved_history_filters(self) -> None:
        project = self._project
        if project is None or self._relay_active or self._settings_active or self._resources_active:
            return
        if window := self.root.children.get("saved_history_filters"):
            window.lift()
            return
        current = (self.search.get(), max(0, self._status_filter.current()) or None, self.bookmarked_only.get())

        def closed(applied: bool) -> None:
            if self._project is project and not (self._relay_active or self._settings_active or self._resources_active):
                if applied:
                    self._focus_history_results()
                else:
                    self._saved_filters_button.focus_set()

        def apply(preset: SavedHistoryFilter) -> bool:
            return (self._project is project and not (self._relay_active or self._settings_active or self._resources_active)
                    and self._apply_saved_history_filter(preset))

        SavedHistoryFiltersDialog(self.root, partial(translate, self.language), project, current, apply, closed)

    def _apply_saved_history_filter(self, preset: SavedHistoryFilter) -> bool:
        previous = (self.search.get(), self._status_filter.current(), self.bookmarked_only.get())
        pending_search = self._search_job is not None
        self.search.set(preset.query)
        self._status_filter.current(preset.status_class or 0)
        self.bookmarked_only.set(preset.bookmarked_only)
        if self._apply_search():
            if self._notice == "history_error":
                self._show_notice(None)
            return True
        query, status, bookmarked = previous
        self.search.set(query)
        self._status_filter.current(max(0, status))
        self.bookmarked_only.set(bookmarked)
        if not pending_search:
            self._cancel_search()
        return False

    def _schedule_search(self, *_args: str) -> None:
        self._cancel_search()
        self._search_job = self.root.after(120, self._apply_search)

    def _cancel_search(self) -> None:
        if self._search_job is not None:
            self.root.after_cancel(self._search_job)
            self._search_job = None

    def _apply_search(self) -> bool:
        self._cancel_search()
        return self._refresh_history(pages=[None])

    def _older(self) -> None:
        if self._next_page is not None:
            self._refresh_history(pages=[*self._history_page.pages, self._next_page])

    def _newer(self) -> None:
        if len(self._history_page.pages) > 1:
            self._refresh_history(pages=self._history_page.pages[:-1])

    def _show_new_entries(self) -> None:
        had_focus = self.root.focus_get() == self._show_new_button
        if self._apply_search():
            tree = self.relay_history if self._relay_active else self.history
            tree.yview_moveto(0)
            if had_focus:
                tree.focus_set()
                if not tree.selection() and (rows := tree.get_children()):
                    tree.focus(rows[0])
                    tree.selection_set(rows[0])

    def _refresh_history(
        self, *, incoming: bool = False, pages: list[int | None] | None = None, reuse_if_current: bool = False,
    ) -> bool:
        pagination = self._history_page
        requested = pagination.pages if pages is None else pages
        relay = self._relay_active
        tree = self.relay_history if relay else self.history
        project = self._project
        query = self.search.get().strip()
        bookmarked_only = not relay and self.bookmarked_only.get()
        status_class = 0 if relay else self._status_filter.current()
        if relay:
            query = next(
                (outcome for outcome in RELAY_OUTCOMES if self.tr(f"relay_{outcome}").casefold() == query.casefold()),
                query,
            )
        checked_query = None
        if project is not None and not relay and query:
            revision = project.history_revision()
            if revision is not None:
                checked_query = _AppliedHttpHistoryQuery(
                    project, tuple(requested), query, status_class, bookmarked_only, self.language, revision,
                )
                if reuse_if_current and not pagination.new_entries and checked_query == pagination.applied_query:
                    return True
        pagination.applied_query = None
        try:
            rows = []
            if project is not None:
                filters = {"limit": PAGE_SIZE + 1, "before_id": requested[-1]}
                if relay:
                    rows = project.relay_history(query, **filters)
                else:
                    rows = project.history(
                        query, bookmarked_only=bookmarked_only, status_class=status_class or None, **filters,
                    )
                    # A commit during the read can leave this page behind the current revision.
                    if checked_query is not None and checked_query.revision != project.history_revision():
                        checked_query = None
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            self._sync_history_paging()
            return False
        pagination.pages = requested
        page = rows[:PAGE_SIZE]
        previous = tree.selection()
        if incoming and previous and page != self._visible_rows.get(relay):
            pagination.new_entries = True
            self._sync_history_paging()
            return True
        pagination.new_entries = False
        pagination.next_page = page[-1].id if len(rows) > PAGE_SIZE else None
        self._sync_history_paging()
        empty_key = "history_no_match" if query or status_class else ("relay_empty" if relay else "history_empty")
        if not query and not status_class and bookmarked_only:
            empty_key = "bookmarks_empty"
        self._empty_label.configure(text="" if rows else self.tr(empty_key))
        if page == self._visible_rows.get(relay) and self.language == self._rendered_language.get(relay):
            pagination.applied_query = checked_query
            return True
        self._visible_rows[relay] = page
        self._rendered_language[relay] = self.language
        viewport = tree.yview()[0]
        tree.delete(*tree.get_children())
        for row in page:
            timestamp = datetime.fromtimestamp(row.started_ns / 1e9).strftime(DATE_FORMATS[self.language])
            duration = self.tr("duration_value", value=number(self.language, row.duration_ns / 1e6, 1))
            if isinstance(row, RelayRow):
                outcome = self.tr(f"relay_{row.outcome}") if row.outcome in RELAY_OUTCOMES else row.outcome
                values = (timestamp, row.client_endpoint, row.upstream_endpoint, outcome, duration)
            else:
                host, target, url = history_address(row.url)
                method = "—"
                if isinstance(row.method, str):
                    method = visible_text(row.method[:HISTORY_METHOD_CHARS], multiline=False)
                size = "—" if row.response_bytes is None else number(self.language, row.response_bytes)
                values = (
                    row.id, host, method, target, row.status, size, duration, timestamp,
                    "★" if row.bookmarked else "", url,
                )
            tree.insert("", "end", iid=str(row.id), values=values)
        if previous and tree.exists(previous[0]):
            tree.selection_set(previous[0])
            tree.focus(previous[0])
            tree.yview_moveto(viewport)
        else:
            self._inspect(relay=relay)
        pagination.applied_query = checked_query
        return True

    def _sync_history_paging(self) -> None:
        page = self._history_page
        if page.new_entries:
            self._show_new_button.grid()
        else:
            self._show_new_button.grid_remove()
        self._older_button.configure(state="normal" if page.next_page is not None else "disabled")
        self._newer_button.configure(state="normal" if len(page.pages) > 1 else "disabled")

    def _inspect(self, *, relay: bool = False) -> None:
        tree = self.relay_history if relay else self.history
        selected = tree.selection()
        exchange_id = int(selected[0]) if selected else None
        if not relay and self._show_resources:
            exchange_id = self._resource_map.selected_exchange
        record = None
        try:
            if self._project is not None and exchange_id is not None:
                load = self._project.get_relay if relay else self._project.get_exchange_preview
                record = load(exchange_id)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
        if not relay:
            self._update_exchange_actions()
            has_exchange = isinstance(record, HttpExchangePreview)
            if has_exchange:
                self._http_details.render(str(exchange_id), record)
            else:
                self._http_details.render(None, None)
            can_inspect_history = has_exchange and self._selected_http_exchange() is not None
            self._view_menu.entryconfigure(
                1, state="normal" if can_inspect_history else "disabled",
            )
            self.annotation_button.configure(state="normal" if can_inspect_history else "disabled")
            has_tls = can_inspect_history and record.has_tls
            self.tls_details_button.configure(state="normal" if has_tls else "disabled")
        if isinstance(record, HttpExchangePreview):
            self._render_exchange(record)
            return
        if record is not None:
            self._relay_message(
                self._traffic_previews["relay_client"], record.client_preview, record.client_bytes, record.client_eof,
            )
            self._relay_message(
                self._traffic_previews["relay_upstream"], record.upstream_preview, record.upstream_bytes, record.upstream_eof,
            )
            return
        keys = ("relay_client", "relay_upstream") if relay else ("request", "response")
        empty = self.tr("relay_inspector_empty" if relay else "inspector_empty")
        for key in keys:
            self._traffic_previews[key].render(empty, "")

    def _open_message_inspector(self, _event: tk.Event | None = None) -> str:
        exchange_id = self._selected_http_exchange()
        project, path = self._project, self._path
        if exchange_id is None or project is None or path is None:
            return "break"
        row_id = str(exchange_id)
        try:
            exchange = project.get_exchange_preview(exchange_id)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return "break"
        if exchange is None:
            return "break"
        if inspector := self.root.children.get("message_inspector"):
            inspector.destroy()

        language = self.language
        open_message_inspector(
            self.root, exchange, project_name=path.name, exchange_id=row_id,
            language=language, tr=partial(translate, language),
            on_close=lambda: self._return_to_history_selection(project, row_id),
        )
        return "break"

    def _return_to_history_selection(self, project: Project, row_id: str) -> None:
        if self._resources_active or self._settings_active:
            return
        table = self.relay_history if self._relay_active else self.history
        if self._project is project and not self._relay_active and table.exists(row_id):
            table.selection_set(row_id)
        if current := table.selection():
            table.focus(current[0])
            table.see(current[0])
            table.focus_set()
        else:
            self._search_entry.focus_set()

    def _selected_http_exchange(self) -> int | None:
        selected = self.history.selection()
        if self._project is not None and not (self._relay_active or self._settings_active or self._resources_active) and selected:
            return int(selected[0])
        return None

    def _show_history_actions_at_pointer(self, event: tk.Event) -> str:
        history = self.history
        if (self._project is not None and not (self._relay_active or self._settings_active or self._resources_active)
                and history.identify_region(event.x, event.y) == "cell"):
            if row := history.identify_row(event.y):
                history.selection_set(row)
                history.focus(row)
                history.focus_set()
                self._show_history_actions(event.x_root, event.y_root)
        return "break"

    def _show_history_actions_at_selection(self, _event: tk.Event) -> str:
        history, project = self.history, self._project
        selected = self._selected_http_exchange()
        if selected is None:
            return "break"
        row = str(selected)
        history.see(row)

        def post_at_row(*, retry: bool = False) -> None:
            if self._project is not project or self._selected_http_exchange() != selected or self.root.focus_get() != history:
                return
            if bounds := history.bbox(row):
                x, y, _, height = bounds
                self._show_history_actions(history.winfo_rootx() + x, history.winfo_rooty() + y + height)
            elif retry:
                history.after_idle(post_at_row)

        post_at_row(retry=True)
        return "break"

    def _show_history_actions(self, x: int, y: int) -> None:
        project, selected = self._project, self._selected_http_exchange()
        if project is None or selected is None:
            return

        def invoke(action: Callable[[], object]) -> None:
            if self._project is project and self._selected_http_exchange() == selected:
                action()

        menu = self._http_history_menu
        menu.delete(0, tk.END)
        menu.add_command(label=self.tr("inspect_exchange"), command=partial(invoke, self._open_message_inspector))
        menu.add_command(label=self.tr("annotation"), command=partial(invoke, self._edit_annotation))
        menu.add_separator()
        menu.add_command(label=self.tr("compare_set_baseline"), command=partial(invoke, self._set_comparison_base))
        compare_label, can_compare = self._comparison_action(selected)
        menu.add_command(
            label=compare_label, state="normal" if can_compare else "disabled",
            command=partial(invoke, self._open_comparison),
        )
        menu.add_command(label=self.tr("evidence_preview"), command=partial(invoke, self._preview_evidence))
        menu.add_command(label=self.tr("http_tcp_open"), command=partial(invoke, self._open_http_tcp))
        menu.tk_popup(x, y)

    def _comparison_action(self, selected: int | None) -> tuple[str, bool]:
        base = self._comparison_base
        label = self.tr("compare_with_baseline") if base is None else self.tr("compare_with_id", id=str(base))
        return label, selected is not None and base is not None and base != selected

    def _update_exchange_actions(self) -> None:
        selected = self._selected_http_exchange()
        label, can_compare = self._comparison_action(selected)
        self._view_menu.entryconfigure(4, state="normal" if selected is not None else "disabled")
        self._view_menu.entryconfigure(5, label=label, state="normal" if can_compare else "disabled")
        self._view_menu.entryconfigure(self._evidence_menu_index, state="normal" if selected is not None else "disabled")
        self._view_menu.entryconfigure(self._http_tcp_menu_index, state="normal" if selected is not None else "disabled")

    def _set_comparison_base(self, _event: tk.Event | None = None) -> str:
        if (selected := self._selected_http_exchange()) is not None:
            self._comparison_base = selected
            self._update_exchange_actions()
        return "break"

    def _open_comparison(self, _event: tk.Event | None = None) -> str:
        project, path = self._project, self._path
        baseline, selected = self._comparison_base, self._selected_http_exchange()
        if project is None or path is None or baseline is None or selected is None or baseline == selected:
            return "break"
        try:
            left = project.get_exchange_preview(baseline)
            right = project.get_exchange_preview(selected)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return "break"
        if left is None or right is None:
            self._show_notice("history_error")
            return "break"
        if window := self.root.children.get("exchange_comparison"):
            window.destroy()
        language = self.language
        open_comparison(
            self.root, path.name, (baseline, left), (selected, right), language=language, tr=partial(translate, language),
            on_close=lambda: self._return_to_history_selection(project, str(selected)),
        )
        return "break"

    def _preview_evidence(self, _event: tk.Event | None = None) -> str:
        project, selected = self._project, self._selected_http_exchange()
        if project is None or selected is None:
            return "break"
        try:
            metrics = project.get_exchange_metrics(selected)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return "break"
        if metrics is None:
            self._show_notice("history_error")
            return "break"
        if window := self.root.children.get("evidence_preview"):
            window.destroy()
        open_evidence_preview(
            self.root, selected, metrics, tr=partial(translate, self.language),
            on_close=lambda: self._return_to_history_selection(project, str(selected)),
        )
        return "break"

    def _show_tls_details(self) -> None:
        exchange_id = self._selected_http_exchange()
        if self._project is None or exchange_id is None:
            return
        existing = self.root.children.get("tls_details")
        if existing is not None:
            existing.destroy()
        try:
            exchange = self._project.get(exchange_id)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return
        if exchange is None or exchange.tls is None:
            return
        tls = exchange.tls
        window = tk.Toplevel(self.root, name="tls_details")
        window.title(self.tr("tls_verified_origin"))
        window.transient(self.root)
        window.minsize(630, 195)
        panel = ttk.Frame(window, name="certificate", padding=13)
        panel.pack(fill="both", expand=True)
        panel.columnconfigure(1, weight=1)
        expiry = self.tr("tls_unknown")
        if tls.not_after_ns is not None:
            time_utc = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=tls.not_after_ns // 1_000_000_000)
            expiry = time_utc.strftime(DATE_FORMATS[self.language])
        for row, (key, value) in enumerate((
            ("tls_protocol", tls.protocol), ("tls_cipher", tls.cipher),
            ("tls_fingerprint", tls.peer_sha256), ("tls_expiry", expiry),
        )):
            ttk.Label(panel, text=self.tr(key)).grid(row=row, column=0, sticky="w", padx=(0, 7), pady=4)
            entry = ttk.Entry(panel, name=key, width=69)
            entry.insert(0, value)
            entry.configure(state="readonly")
            entry.grid(row=row, column=1, sticky="ew", pady=4)
        window.bind("<Escape>", lambda _event: window.destroy())

    def _edit_annotation(self) -> None:
        exchange_id = self._selected_http_exchange()
        if self._project is None or exchange_id is None:
            return
        project = self._project
        try:
            annotation = project.annotation(exchange_id)
        except PROJECT_ERRORS:
            self._show_notice("history_error")
            return
        window = tk.Toplevel(self.root, name="annotation")
        window.title(self.tr("annotation"))
        window.transient(self.root)
        window.minsize(360, 280)
        window.columnconfigure(0, weight=1)
        window.rowconfigure(1, weight=1)
        ttk.Label(window, text=self.tr("note")).grid(row=0, column=0, sticky="w", padx=12, pady=(12, 4))
        note = tk.Text(window, name="note_text", wrap="word", width=49, height=8)
        note.grid(row=1, column=0, sticky="nsew", padx=(12, 0))
        note.insert("1.0", annotation.note)
        scrollbar = ttk.Scrollbar(window, orient="vertical", command=note.yview)
        scrollbar.grid(row=1, column=1, sticky="ns", padx=(0, 12))
        note.configure(yscrollcommand=scrollbar.set)
        marked = tk.BooleanVar(window, annotation.bookmarked)
        ttk.Checkbutton(window, name="bookmarked", text=self.tr("bookmark"), variable=marked).grid(
            row=2, column=0, sticky="w", padx=12, pady=(6, 0)
        )
        error = ttk.Label(window, style="Notice.TLabel", wraplength=320)
        error.grid(row=3, column=0, sticky="w", padx=12)

        def save() -> None:
            value = Annotation(note.get("1.0", "end-1c"), marked.get())
            try:
                project.save_annotation(exchange_id, value)
            except ValueError:
                error.configure(text=self.tr("note_limit", maximum=number(self.language, NOTE_LIMIT)))
                return
            except (*PROJECT_ERRORS, LookupError):
                error.configure(text=self.tr("note_failed"))
                return
            window.destroy()
            self._refresh_history()

        actions = ttk.Frame(window, name="actions")
        actions.grid(row=4, column=0, columnspan=2, sticky="e", padx=12, pady=(3, 12))
        ttk.Button(actions, text=self.tr("cancel"), command=window.destroy).pack(side="left", padx=(0, 7))
        ttk.Button(actions, name="save", text=self.tr("save"), command=save, style="Accent.TButton").pack(side="left")
        window.bind("<Escape>", lambda _event: window.destroy())
        window.grab_set()
        note.focus_set()

    def _render_exchange(self, exchange: HttpExchangePreview) -> None:
        request = f"{exchange.method} {exchange.url}"
        if exchange.summary_truncated:
            request += "\n" + self.tr("message_summary_truncated")
        self._message(self._traffic_previews["request"], request, exchange.request)
        self._message(self._traffic_previews["response"], f"HTTP {exchange.status}", exchange.response)

    def _message(
        self, pane: TrafficPreview, first_line: str, message: HttpMessagePreview,
    ) -> None:
        preview, total = message.body, message.body_bytes
        caption = self.tr(
            "inspect_size", shown=number(self.language, len(preview)), total=number(self.language, total)
        ) if total else self.tr("inspect_empty")
        pane.render_message(first_line, message, caption)

    def _relay_message(self, pane: TrafficPreview, preview: bytes, total: int, eof: bool) -> None:
        caption = self.tr(
            "relay_body", shown=number(self.language, len(preview)), total=number(self.language, total),
            fin=self.tr("relay_fin" if eof else "relay_no_fin"),
        )
        pane.render(preview.decode("utf-8", errors="backslashreplace"), caption)

    def _close_focused_window(self) -> None:
        if focused := self.root.focus_get():
            for preview in self._traffic_previews.values():
                if preview.owns_focus(focused):
                    preview.dock()
                    return
        self.close()

    def close(self) -> None:
        self._cancel_startup_preview_focus()
        if self._copy_results is not None:
            self._close_after_copy = True
            self._cancel_project_copy()
            self._stop_capture()
            return
        if self._packet_results is not None:
            self._close_after_import = True
            self._packet_cancel.set()
            return

        def close_when_ready() -> None:
            detached = {
                key: DetachedPreviewState(uuid4().hex, placement) for key in self._preview_revisions
                if (placement := self._traffic_previews[key].changed_placement()) is not None
            }
            if detached:
                self._write_traffic_layout(detached=detached, expected_detached=self._preview_revisions)
            self._reap_clients()
            if self._project is not None:
                self._project.close()
            self._project_password = None
            if self._diagnostic_log is not None:
                self._diagnostic_log.close()
            self.root.destroy()

        self._stop_capture(close_when_ready)
