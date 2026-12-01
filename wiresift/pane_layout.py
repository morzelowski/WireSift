"""Focus and bounds for native two-pane desktop splitters."""

from __future__ import annotations

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk

from .desktop_theme import RESIZABLE_PANES_STYLE, SASH_THICKNESS


def bind_splitter(
    panes: ttk.Panedwindow, minimums: Callable[[], tuple[int, int]], *, initial_percent: int | None = None,
) -> None:
    panes.configure(takefocus=True, style=RESIZABLE_PANES_STYLE)
    horizontal = str(panes.cget("orient")) == "horizontal"
    extent = panes.winfo_width if horizontal else panes.winfo_height
    backward, forward = ("<Left>", "<Right>") if horizontal else ("<Up>", "<Down>")

    def set_position(position: int) -> None:
        available = extent() - SASH_THICKNESS
        if available <= 0:
            return
        first, second = minimums()
        if available < first + second:
            # Share the available space when the window cannot fit both minimums.
            position = available * first // (first + second)
        else:
            position = min(max(position, first), available - second)
        if position != panes.sashpos(0):
            panes.sashpos(0, position)

    def nudge(delta: int) -> str:
        set_position(panes.sashpos(0) + delta)
        return "break"

    def focus_sash(event: tk.Event) -> None:
        if panes.identify(event.x, event.y) != "":
            panes.focus_set()

    def constrain(_event: tk.Event) -> None:
        nonlocal initial_percent
        if extent() <= SASH_THICKNESS:
            return
        if initial_percent is None:
            set_position(panes.sashpos(0))
        else:
            set_position(extent() * initial_percent // 100)
            initial_percent = None

    # Clamp the native drag in the same event, before Tk lays out either pane.
    widget_tag, class_tag, *remaining_tags = panes.bindtags()
    panes.bindtags((class_tag, widget_tag, *remaining_tags))
    panes.bind(backward, lambda _event: nudge(-16))
    panes.bind(forward, lambda _event: nudge(16))
    panes.bind("<ButtonPress-1>", focus_sash)
    panes.bind("<B1-Motion>", constrain)
    panes.bind("<Configure>", constrain)
