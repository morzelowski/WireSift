"""Local consent and revocation for a read-only MCP session."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk

from .l10n import MESSAGES, load_language
from .mcp_history import ProjectHistoryReader
from .project import PROJECT_ERRORS, ProjectFormatError
from .project_cipher import (
    ENCRYPTED_PROJECT_SUFFIX, ProjectEncryptionUnavailable, ProjectUnlockError, require_sqlcipher,
)
from .project_unlock_ui import request_passphrase


_CLIENT_DISPLAY_LIMIT = 80


class McpApproval:
    """Offer one consent decision and keep revocation available on the Tk thread."""

    def __init__(self, root: tk.Tk, on_revoke: Callable[[], None]) -> None:
        self._root = root
        self._on_revoke = on_revoke
        self._messages = MESSAGES[load_language()]
        self._requested = False
        self._window = None

    def _tr(self, key: str, **values: str) -> str:
        return self._messages[key].format(**values)

    def dismiss(self) -> None:
        window, self._window = self._window, None
        if window is not None and window.winfo_exists():
            window.destroy()

    def approve(self, client_name: str | None) -> ProjectHistoryReader | None:
        if self._requested:
            return None
        self._requested = True

        name = client_name or ""
        name_preview = "".join(character for character in name[:_CLIENT_DISPLAY_LIMIT] if character.isprintable())
        name_preview = name_preview.strip()
        if name_preview and len(name) > _CLIENT_DISPLAY_LIMIT:
            name_preview += "…"
        display_name = name_preview or self._tr("mcp_client_unknown")

        window = tk.Toplevel(self._root, name="mcp_approval")
        self._window = window
        if self._root.winfo_viewable():
            window.transient(self._root)
        window.title(self._tr("mcp_approval_title"))
        window.columnconfigure(0, weight=1)

        ttk.Label(window, text=self._tr("mcp_approval_scope"), wraplength=460).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(13, 10),
        )
        ttk.Label(window, text=self._tr("mcp_client_reported")).grid(row=1, column=0, sticky="w", padx=14)
        ttk.Label(window, name="client", text=display_name, wraplength=460).grid(
            row=2, column=0, columnspan=2, sticky="w", padx=14, pady=(2, 10),
        )
        ttk.Label(window, text=self._tr("project")).grid(row=3, column=0, sticky="w", padx=14)
        selected = tk.StringVar(window)
        ttk.Entry(window, name="project", textvariable=selected, width=40, state="readonly").grid(
            row=4, column=0, sticky="ew", padx=(14, 6), pady=(3, 5), ipady=3,
        )
        error = ttk.Label(window, name="error", style="Notice.TLabel", wraplength=460)
        error.grid(row=5, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 7))

        path: Path | None = None
        reader: ProjectHistoryReader | None = None

        def choose_project() -> None:
            nonlocal path
            try:
                filename = filedialog.askopenfilename(
                    parent=window, title=self._tr("project_open"), filetypes=[
                        (self._tr("project_type"), "*.wiresift"),
                        (self._tr("encrypted_type"), f"*{ENCRYPTED_PROJECT_SUFFIX}"),
                        (self._tr("all_files"), "*"),
                    ],
                )
            except tk.TclError:
                if self._window is not window:
                    return
                raise
            if filename and self._window is window:
                path = Path(filename)
                selected.set(filename)
                error.configure(text="")
                allow.state(("!disabled",))

        def authorize() -> None:
            nonlocal reader
            if path is None:
                return
            password = None
            try:
                if path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX:
                    require_sqlcipher()
                    password = request_passphrase(window, self._tr, create=False)
                    if password is None or self._window is not window:
                        return
                reader = ProjectHistoryReader(path, password=password)
            except ProjectEncryptionUnavailable:
                error.configure(text=self._tr("encrypted_unavailable"))
            except ProjectUnlockError:
                error.configure(text=self._tr("encrypted_unlock_failed"))
            except ProjectFormatError:
                error.configure(text=self._tr("project_invalid"))
            except PROJECT_ERRORS:
                error.configure(text=self._tr("project_error"))
            except tk.TclError:
                if self._window is window:
                    raise
            else:
                window.destroy()

        browse = ttk.Button(window, name="browse", text=self._tr("mcp_choose_project"), command=choose_project)
        browse.grid(row=4, column=1, sticky="e", padx=(0, 14), pady=(3, 5))
        ttk.Button(window, name="deny", text=self._tr("mcp_deny"), command=window.destroy).grid(
            row=6, column=0, sticky="e", padx=(14, 6), pady=(0, 13),
        )
        allow = ttk.Button(
            window, name="approve", text=self._tr("mcp_allow"), command=authorize, state="disabled",
        )
        allow.grid(row=6, column=1, sticky="e", padx=(0, 14), pady=(0, 13))
        window.protocol("WM_DELETE_WINDOW", window.destroy)
        window.bind("<Escape>", lambda _event: window.destroy())
        browse.focus_set()
        self._root.wait_window(window)

        if reader is not None and path is not None:
            try:
                self._show_sharing(display_name, path.name)
            except tk.TclError:
                reader.close()
                self.dismiss()
                return None
        return reader

    def _show_sharing(self, display_name: str, project_name: str) -> None:
        window = tk.Toplevel(self._root, name="mcp_sharing")
        self._window = window
        window.title(self._tr("mcp_sharing_title"))
        window.attributes("-topmost", True)
        window.columnconfigure(0, weight=1)

        ttk.Label(window, text=self._tr("mcp_sharing_status"), wraplength=460).grid(
            row=0, column=0, sticky="w", padx=14, pady=(13, 7),
        )
        ttk.Label(window, text=self._tr("mcp_client_reported")).grid(row=1, column=0, sticky="w", padx=14)
        ttk.Label(window, name="client", text=display_name, wraplength=460).grid(
            row=2, column=0, sticky="w", padx=14, pady=(2, 8),
        )
        ttk.Label(window, text=self._tr("mcp_shared_project", name=project_name), wraplength=460).grid(
            row=3, column=0, sticky="w", padx=14, pady=(0, 10),
        )

        def stop() -> None:
            self.dismiss()
            self._on_revoke()

        ttk.Button(window, name="stop", text=self._tr("mcp_stop_sharing"), command=stop).grid(
            row=4, column=0, sticky="e", padx=14, pady=(0, 13),
        )
        window.protocol("WM_DELETE_WINDOW", stop)
        window.bind("<Escape>", lambda _event: stop())
