"""Desktop selection of an executable and its child-only proxy route."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, ttk


class ClientLaunchDialog:
    def __init__(
        self, parent: tk.Tk, translate: Callable[..., str],
        route: str, launch: Callable[[Path, list[str], bool], str | None],
    ):
        self._tr = translate
        self._start = launch
        self._path: Path | None = None
        self._program = tk.StringVar(parent)
        self._mode = tk.StringVar(parent, "program")
        window = self.window = tk.Toplevel(parent, name="client_launch")
        window.title(self._tr("client_launch"))
        window.transient(parent)
        window.minsize(520, 325)
        window.columnconfigure(0, weight=1)
        window.rowconfigure(4, weight=1)

        ttk.Label(window, text=self._tr("client_route", route=route), wraplength=480).grid(
            row=0, column=0, columnspan=2, padx=14, pady=(13, 8), sticky="w"
        )
        modes = ttk.Frame(window)
        modes.grid(row=1, column=0, columnspan=2, padx=14, sticky="w")
        ttk.Radiobutton(
            modes, text=self._tr("client_program"), value="program", variable=self._mode, command=self._update_mode
        ).pack(side="left")
        ttk.Radiobutton(
            modes, text=self._tr("client_browser"), value="browser", variable=self._mode, command=self._update_mode
        ).pack(side="left", padx=(12, 0))

        selected = ttk.Entry(window, textvariable=self._program, state="readonly")
        selected.grid(row=2, column=0, padx=(14, 7), pady=8, sticky="ew", ipady=3)
        browse = ttk.Button(window, name="browse", text=self._tr("client_browse"), command=self._choose)
        browse.grid(row=2, column=1, padx=(0, 14), pady=8, sticky="ew")

        self._arguments_label = ttk.Label(window, text=self._tr("client_arguments"))
        self._arguments_label.grid(row=3, column=0, columnspan=2, padx=14, sticky="w")
        self.arguments = tk.Text(window, name="arguments", width=49, height=6, wrap="word")
        self.arguments.grid(row=4, column=0, columnspan=2, padx=14, pady=(4, 8), sticky="nsew")

        self._message = ttk.Label(window, wraplength=480)
        self._message.grid(row=5, column=0, columnspan=2, padx=14, sticky="w")
        ttk.Button(window, text=self._tr("cancel"), command=window.destroy).grid(
            row=6, column=0, padx=6, pady=(7, 12), sticky="e"
        )
        self.launch_button = ttk.Button(
            window, name="launch", text=self._tr("client_launch_action"),
            command=self._launch, style="Accent.TButton", state="disabled",
        )
        self.launch_button.grid(row=6, column=1, padx=(0, 14), pady=(7, 12), sticky="ew")
        self._update_mode()
        window.bind("<Escape>", lambda _event: window.destroy())
        window.grab_set()
        browse.focus_set()

    def _choose(self) -> None:
        selected = filedialog.askopenfilename(parent=self.window, title=self._tr("client_choose_exe"))
        if selected:
            self._path = Path(selected)
            self._program.set(str(self._path))
            self.launch_button.configure(state="normal")

    def _update_mode(self) -> None:
        is_browser = self._mode.get() == "browser"
        self._message.configure(text=self._tr("client_browser_help" if is_browser else "client_program_help"))
        self.arguments.configure(state="disabled" if is_browser else "normal")
        self._arguments_label.configure(state="disabled" if is_browser else "normal")

    def _launch(self) -> None:
        if self._path is None:
            return
        browser = self._mode.get() == "browser"
        arguments = [] if browser else self.arguments.get("1.0", "end-1c").splitlines()
        error = self._start(self._path, arguments, browser)
        if error is not None:
            self._message.configure(text=self._tr(error))
        else:
            self.window.destroy()
