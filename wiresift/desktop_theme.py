"""Light and dark palettes for the Tk desktop workspace."""

from __future__ import annotations

import tkinter as tk
from dataclasses import dataclass
from tkinter import font, ttk


@dataclass(frozen=True, slots=True)
class Palette:
    canvas: str
    surface: str
    control: str
    hover: str
    border: str
    ink: str
    muted: str
    accent: str
    accent_hover: str
    accent_ink: str
    selection: str
    selection_ink: str
    alert: str


PALETTES = {
    "light": Palette(
        canvas="#f3f6fa", surface="#ffffff", control="#e9eff6", hover="#dce6f1", border="#c6d3e2",
        ink="#142338", muted="#4c6078", accent="#1857a8", accent_hover="#124584", accent_ink="#ffffff",
        selection="#d7e8ff", selection_ink="#143763", alert="#9b233d",
    ),
    "dark": Palette(
        canvas="#101722", surface="#192333", control="#233147", hover="#30435b", border="#40536d",
        ink="#edf4ff", muted="#b5c4d7", accent="#83bdff", accent_hover="#a4cfff", accent_ink="#081d39",
        selection="#294f79", selection_ink="#f3f8ff", alert="#ff9bb1",
    ),
}
RESIZABLE_PANES_STYLE = "Resizable.TPanedwindow"
SASH_THICKNESS = 10


def apply_desktop_theme(root: tk.Tk, theme: str) -> None:
    palette = PALETTES[theme]
    style = ttk.Style(root)
    if style.theme_use() != "clam":
        style.theme_use("clam")
    style.configure(
        ".", background=palette.canvas, foreground=palette.ink, bordercolor=palette.border,
        lightcolor=palette.border, darkcolor=palette.border, focuscolor=palette.accent,
        troughcolor=palette.canvas, arrowcolor=palette.muted,
    )
    style.configure("TFrame", background=palette.canvas)
    style.configure("Toolbar.TFrame", background=palette.surface)
    style.configure("TLabel", background=palette.canvas, foreground=palette.ink)
    style.configure("Toolbar.TLabel", background=palette.surface, foreground=palette.ink)
    style.configure("Project.TLabel", background=palette.surface, foreground=palette.ink)
    style.configure("Muted.TLabel", foreground=palette.muted)
    style.configure("Notice.TLabel", foreground=palette.alert)
    style.configure("TSeparator", background=palette.border)
    style.configure("TButton", padding=(10, 5), background=palette.control, relief="flat", borderwidth=1)
    style.map(
        "TButton",
        background=[("disabled", palette.canvas), ("pressed", palette.hover), ("active", palette.hover)],
        foreground=[("disabled", palette.muted)],
        bordercolor=[("focus", palette.accent)],
    )
    style.configure("PreviewAction.TButton", padding=(6, 2))
    style.configure(
        "Accent.TButton", background=palette.accent, foreground=palette.accent_ink,
        focuscolor=palette.accent_ink, focusthickness=2,
    )
    style.map(
        "Accent.TButton",
        background=[("disabled", palette.control), ("pressed", palette.accent_hover), ("active", palette.accent_hover)],
        foreground=[("disabled", palette.muted), ("!disabled", palette.accent_ink)],
        bordercolor=[("focus", palette.ink), ("!disabled", palette.accent)],
    )
    for field in ("TEntry", "TCombobox"):
        style.configure(
            field, padding=(7, 4), fieldbackground=palette.surface, insertcolor=palette.ink,
            selectbackground=palette.selection, selectforeground=palette.selection_ink,
        )
        style.map(
            field,
            fieldbackground=[("disabled", palette.canvas), ("readonly", palette.surface)],
            foreground=[("disabled", palette.muted)],
            bordercolor=[("focus", palette.accent)],
        )
    style.configure("TCombobox", background=palette.control, arrowcolor=palette.ink)
    style.map(
        "TCombobox", background=[("disabled", palette.canvas), ("pressed", palette.hover), ("active", palette.hover)],
        arrowcolor=[("disabled", palette.muted), ("!disabled", palette.ink)],
    )
    for control in ("TCheckbutton", "TRadiobutton"):
        style.configure(control, padding=(2, 3), indicatorbackground=palette.surface, indicatorforeground=palette.ink)
        style.map(
            control,
            indicatorbackground=[("selected", palette.accent), ("!selected", palette.surface)],
            indicatorforeground=[("selected", palette.accent_ink), ("!selected", palette.ink)],
        )
    style.configure("Inspector.TEntry", fieldbackground=palette.control)
    style.map("Inspector.TEntry", fieldbackground=[("readonly", palette.control)])
    style.configure("TNotebook", borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", padding=(14, 6), borderwidth=1, background=palette.control)
    style.map("TNotebook.Tab", background=[("selected", palette.surface), ("active", palette.hover)])
    style.configure("TLabelframe", background=palette.canvas, borderwidth=1, relief="solid")
    style.configure("TLabelframe.Label", background=palette.canvas, foreground=palette.ink)
    style.configure("TPanedwindow", sashthickness=5, background=palette.canvas)
    # Clam's striped grip and the default grip use different paint options.
    for axis in ("Horizontal", "Vertical"):
        sash = f"{RESIZABLE_PANES_STYLE}.{axis}.Sash"
        style.configure(
            sash, sashthickness=SASH_THICKNESS, gripcount=16, bordercolor=palette.muted,
            lightcolor=palette.border, gripsize=32, background=palette.muted,
        )
        style.map(
            sash, bordercolor=[("focus", palette.accent)],
            lightcolor=[("focus", palette.accent_hover)], background=[("focus", palette.accent)],
        )
    row_height = font.nametofont("TkDefaultFont").metrics("linespace") + 10
    style.configure(
        "Treeview", rowheight=row_height, fieldbackground=palette.surface, background=palette.surface,
        foreground=palette.ink, borderwidth=1,
    )
    style.map(
        "Treeview",
        background=[("selected", palette.accent)], foreground=[("selected", palette.accent_ink)],
        bordercolor=[("focus", palette.accent)],
    )
    style.configure("Treeview.Heading", padding=(9, 6), background=palette.control, relief="flat")
    style.map("Treeview.Heading", background=[("active", palette.hover)])
    for scrollbar in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(scrollbar, arrowsize=11, borderwidth=1, background=palette.control, relief="flat")
        style.map(scrollbar, background=[("active", palette.hover), ("pressed", palette.hover)])

    text_options = {
        "background": palette.surface, "foreground": palette.ink, "insertBackground": palette.ink,
        "selectBackground": palette.selection, "selectForeground": palette.selection_ink,
        "highlightBackground": palette.border, "highlightColor": palette.accent,
    }
    for option, value in text_options.items():
        root.option_add(f"*Text.{option}", value)
    for option, value in (
        ("background", palette.surface), ("foreground", palette.ink),
        ("selectBackground", palette.selection), ("selectForeground", palette.selection_ink),
    ):
        root.option_add(f"*TCombobox*Listbox.{option}", value)
    root.option_add("*Toplevel.background", palette.canvas)

    def update_combobox_list(path: str) -> None:
        if root.tk.call("winfo", "class", path) == "Listbox":
            root.tk.call(
                path, "configure", "-background", palette.surface, "-foreground", palette.ink,
                "-selectbackground", palette.selection, "-selectforeground", palette.selection_ink,
            )
        for child in root.tk.splitlist(root.tk.call("winfo", "children", path)):
            update_combobox_list(child)

    def update_widgets(widget: tk.Misc) -> None:
        if isinstance(widget, (tk.Tk, tk.Toplevel)):
            widget.configure(background=palette.canvas)
        elif isinstance(widget, tk.Text):
            widget.configure(
                background=palette.surface, foreground=palette.ink, insertbackground=palette.ink,
                selectbackground=palette.selection, selectforeground=palette.selection_ink,
                highlightbackground=palette.border, highlightcolor=palette.accent,
            )
        elif isinstance(widget, ttk.Combobox):
            update_combobox_list(str(widget))
        for child in widget.winfo_children():
            update_widgets(child)

    update_widgets(root)
