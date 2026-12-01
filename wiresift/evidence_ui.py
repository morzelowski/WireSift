"""Preview the exact payload before saving standalone HTTP evidence."""

import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, ttk

from .http_evidence import PUBLIC_NOTE_LIMIT, evidence_document
from .message_inspector import preview_panel, set_preview_text
from .model import HttpExchangeMetrics
from .report_file import write_report


def open_evidence_preview(
    parent: tk.Tk, exchange_id: int, metrics: HttpExchangeMetrics, *, tr: Callable[..., str], on_close: Callable[[], None],
) -> None:
    window = tk.Toplevel(parent, name="evidence_preview")
    window.title(tr("evidence_preview"))
    window.transient(parent)
    window.minsize(510, 355)
    window.geometry("640x410")

    content = ttk.Frame(window, name="content", padding=12)
    content.pack(fill="both", expand=True)
    content.columnconfigure(0, weight=1)
    content.rowconfigure(4, weight=1)
    ttk.Label(content, text=tr("compare_selected_id", id=str(exchange_id)), style="Section.TLabel").grid(sticky="w")
    ttk.Label(content, text=tr("evidence_scope"), wraplength=478).grid(row=1, sticky="w", pady=(4, 8))
    ttk.Label(content, text=tr("evidence_public_note", limit=str(PUBLIC_NOTE_LIMIT))).grid(row=2, sticky="w")
    note = ttk.Entry(content, name="public_note")
    note.grid(row=3, sticky="ew", pady=(3, 8))
    payload = ttk.LabelFrame(content, name="payload", text="JSON", padding=7)
    payload.grid(row=4, sticky="nsew")
    payload.rowconfigure(0, weight=1)
    preview = preview_panel(payload, row=0, height=10)

    message = ttk.Label(content, name="message", wraplength=478)
    message.grid(row=5, sticky="w", pady=(6, 0))
    actions = ttk.Frame(content, name="actions")
    actions.grid(row=6, sticky="e", pady=(8, 0))

    document = evidence_document(metrics)
    set_preview_text(preview, document)

    def update_preview(value: str) -> bool:
        nonlocal document
        if len(value) > PUBLIC_NOTE_LIMIT:
            return False
        document = evidence_document(metrics, value)
        set_preview_text(preview, document)
        message.configure(text="")
        return True

    note.configure(validate="key", validatecommand=(note.register(update_preview), "%P"))

    def close(_event: tk.Event | None = None) -> str:
        on_close()
        window.destroy()
        return "break"

    def save() -> None:
        snapshot = document
        target = filedialog.asksaveasfilename(
            parent=window, title=tr("evidence_save"), initialfile="wiresift-evidence.json",
            defaultextension=".json", filetypes=(("JSON", "*.json"),), confirmoverwrite=False,
        )
        if not target or parent.children.get("evidence_preview") is not window:
            return
        path = Path(target)
        if path.suffix.casefold() != ".json":
            message.configure(text=tr("evidence_save_error"), style="Notice.TLabel")
            return
        try:
            write_report(path, snapshot)
        except FileExistsError:
            message.configure(text=tr("evidence_exists"), style="Notice.TLabel")
        except OSError:
            message.configure(text=tr("evidence_save_error"), style="Notice.TLabel")
        else:
            message.configure(text=tr("evidence_saved"), style="Muted.TLabel")

    ttk.Button(actions, name="close", text=tr("close"), command=close).pack(side="left", padx=(0, 7))
    ttk.Button(actions, name="save", text=tr("evidence_save"), command=save, style="Accent.TButton").pack(side="left")
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", close)
    preview.focus_set()
