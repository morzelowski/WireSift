"""Violet and graphite palettes for the Tk desktop workspace."""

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
    divider: str
    highlight: str
    ink: str
    muted: str
    accent: str
    accent_hover: str
    accent_ink: str
    selection: str
    selection_ink: str
    alert: str
    menu_active: str


PALETTES = {
    "light": Palette(
        canvas="#f5f1fb", surface="#ffffff", control="#f4eefb", hover="#e4d9f5", border="#9483ac",
        divider="#dcd1eb", highlight="#ebdcfc",
        ink="#261b37", muted="#625474", accent="#6939b0", accent_hover="#4f2499", accent_ink="#ffffff",
        selection="#7958be", selection_ink="#ffffff", alert="#a93856", menu_active="#9988b8",
    ),
    "dark": Palette(
        canvas="#12101c", surface="#1c182a", control="#252036", hover="#403257", border="#615574",
        divider="#39304e", highlight="#362750",
        ink="#f5f0ff", muted="#b6abc9", accent="#b89bff", accent_hover="#c6b3ff", accent_ink="#22123e",
        selection="#9777d2", selection_ink="#180d28", alert="#ff9aaf", menu_active="#735f90",
    ),
    "graphite": Palette(
        canvas="#111317", surface="#1b1e25", control="#252a33", hover="#3c4a66", border="#646b79",
        divider="#3c4350", highlight="#313e59",
        ink="#f2f4f9", muted="#b0b9ca", accent="#bdd0ff", accent_hover="#d4e0ff", accent_ink="#182b55",
        selection="#9589b8", selection_ink="#171422", alert="#ffa5b7", menu_active="#6d677f",
    ),
}
RESIZABLE_PANES_STYLE = "Resizable.TPanedwindow"
SASH_THICKNESS = 10


def desktop_menu_options(root: tk.Misc, theme: str) -> dict[str, str]:
    if root.tk.call("tk", "windowingsystem") != "x11":
        return {}
    palette = PALETTES[theme]
    return {
        "background": palette.surface, "foreground": palette.ink, "activebackground": palette.menu_active,
        "activeforeground": palette.ink, "disabledforeground": palette.muted, "selectcolor": palette.ink,
    }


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
    style.configure("Brand.TLabel", background=palette.surface, foreground=palette.accent)
    style.configure("Muted.TLabel", foreground=palette.muted)
    style.configure("Notice.TLabel", foreground=palette.alert)
    style.configure("TSeparator", background=palette.divider)
    style.configure("TButton", padding=(10, 5), background=palette.control, relief="flat", borderwidth=1)
    style.map(
        "TButton",
        background=[("disabled", palette.canvas), ("pressed", palette.hover), ("active", palette.hover)],
        foreground=[("disabled", palette.muted)],
        bordercolor=[("focus", palette.accent)],
    )
    style.configure("PreviewAction.TButton", padding=(6, 2))
    style.configure("Workspace.Toolbutton", padding=(13, 6), background=palette.surface, borderwidth=1)
    style.map(
        "Workspace.Toolbutton",
        background=[("disabled", palette.canvas), ("selected", palette.highlight), ("active", palette.hover)],
        foreground=[("disabled", palette.muted), ("selected", palette.ink), ("active", palette.ink),
                    ("!selected", palette.muted)],
        bordercolor=[("disabled", palette.canvas), ("focus", palette.accent), ("selected", palette.accent),
                     ("!selected", palette.surface)],
    )
    style.configure("PreviewMode.Workspace.Toolbutton", padding=(4, 2))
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
    style.layout("Workspace.TNotebook.Tab", [])
    style.configure("TNotebook.Tab", padding=(14, 6), borderwidth=1, background=palette.control)
    style.map(
        "TNotebook.Tab", background=[("selected", palette.surface), ("active", palette.hover)],
        foreground=[("selected", palette.accent)],
    )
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
        foreground=palette.ink, borderwidth=1, bordercolor=palette.divider,
    )
    style.map(
        "Treeview",
        background=[("selected", palette.selection)], foreground=[("selected", palette.selection_ink)],
        bordercolor=[("focus", palette.accent)],
    )
    style.configure(
        "Treeview.Heading", padding=(9, 6), background=palette.control, foreground=palette.muted,
        bordercolor=palette.divider, relief="flat",
    )
    style.map(
        "Treeview.Heading", background=[("active", palette.hover)], foreground=[("active", palette.ink)],
    )
    style.configure("Compact.Treeview.Heading", padding=(9, 2))
    for scrollbar in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(
            scrollbar, arrowsize=11, borderwidth=1, background=palette.control,
            bordercolor=palette.divider, relief="flat",
        )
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
    menu_options = desktop_menu_options(root, theme)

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
        elif isinstance(widget, tk.Menu) and menu_options:
            widget.configure(**menu_options)
        for child in widget.winfo_children():
            update_widgets(child)

    update_widgets(root)
