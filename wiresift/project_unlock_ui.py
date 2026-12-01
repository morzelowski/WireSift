"""Modal project passphrase entry with temporary Tk variables."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk


def request_passphrase(
    parent: tk.Tk, translate: Callable[..., str], *, create: bool, title: str | None = None,
) -> str | None:
    window = tk.Toplevel(parent, name="project_passphrase")
    window.title(title or translate("encrypted_set_password" if create else "encrypted_unlock"))
    window.transient(parent)
    window.minsize(475, 0)
    window.columnconfigure(0, weight=1)
    result = None
    password = tk.StringVar(window)
    confirmation = tk.StringVar(window)

    ttk.Label(window, text=translate("encrypted_password")).grid(
        row=0, column=0, columnspan=2, sticky="w", padx=13, pady=(12, 4)
    )
    entry = ttk.Entry(window, name="passphrase", textvariable=password, show="•", width=33)
    entry.grid(row=1, column=0, columnspan=2, sticky="ew", padx=13, pady=(0, 7), ipady=3)

    if create:
        ttk.Label(window, text=translate("encrypted_confirm")).grid(row=2, column=0, sticky="w", padx=13)
        ttk.Entry(window, name="confirmation", textvariable=confirmation, show="•").grid(
            row=3, column=0, columnspan=2, sticky="ew", padx=13, pady=(4, 7), ipady=3
        )

    message = ttk.Label(window, style="Muted.TLabel", wraplength=420)
    message.grid(row=4, column=0, columnspan=2, sticky="w", padx=13, pady=(2, 8))
    if create:
        message.configure(text=translate("encrypted_keep_password"))

    def close() -> None:
        password.set("")
        confirmation.set("")
        window.destroy()

    def submit() -> None:
        nonlocal result
        value = password.get()
        if not value:
            message.configure(text=translate("encrypted_missing_password"))
            return
        if create and value != confirmation.get():
            message.configure(text=translate("encrypted_password_mismatch"))
            return
        result = value
        close()

    ttk.Button(window, text=translate("cancel"), command=close).grid(row=5, column=0, padx=6, pady=(0, 12), sticky="e")
    ttk.Button(
        window, name="submit", text=translate("encrypted_unlock_action" if not create else "save"),
        command=submit, style="Accent.TButton",
    ).grid(row=5, column=1, padx=(0, 13), pady=(0, 12), sticky="ew")
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", lambda _event: close())
    window.bind("<Return>", lambda _event: submit())
    window.grab_set()
    entry.focus_set()
    parent.wait_window(window)
    return result
