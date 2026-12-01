"""Focus, bounds, and optional preferred proportions for native two-pane splitters."""

from __future__ import annotations

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk

from .desktop_theme import RESIZABLE_PANES_STYLE, SASH_THICKNESS
from .l10n import TRAFFIC_SPLIT_SCALE


def bind_splitter(
    panes: ttk.Panedwindow, minimums: Callable[[], tuple[int, int]], *,
    ratio: int | None = None, on_change: Callable[[int], None] | None = None,
) -> Callable[[int | None], None]:
    panes.configure(takefocus=True, style=RESIZABLE_PANES_STYLE)
    horizontal = str(panes.cget("orient")) == "horizontal"
    extent = panes.winfo_width if horizontal else panes.winfo_height
    backward, forward = ("<Left>", "<Right>") if horizontal else ("<Up>", "<Down>")
    drag_start: int | None = None
    dragged = False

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

    def remember_change(before: int) -> None:
        nonlocal ratio
        available = extent() - SASH_THICKNESS
        position = panes.sashpos(0)
        if on_change is not None and available > 0 and panes.winfo_ismapped() and position != before:
            ratio = min(TRAFFIC_SPLIT_SCALE - 1, max(1, round(position * TRAFFIC_SPLIT_SCALE / available)))
            on_change(ratio)

    def nudge(delta: int) -> str:
        if len(panes.panes()) < 2:
            return "break"
        before = panes.sashpos(0)
        set_position(before + delta)
        remember_change(before)
        return "break"

    def focus_sash(event: tk.Event) -> None:
        nonlocal drag_start, dragged
        if len(panes.panes()) >= 2 and panes.identify(event.x, event.y) != "":
            panes.focus_set()
            drag_start = panes.sashpos(0)
            dragged = False

    def constrain_drag(_event: tk.Event) -> None:
        nonlocal dragged
        if drag_start is not None and len(panes.panes()) >= 2:
            set_position(panes.sashpos(0))
            if panes.sashpos(0) != drag_start:
                dragged = True

    def finish_drag(_event: tk.Event, *, commit: bool = True) -> None:
        nonlocal drag_start
        if commit and drag_start is not None and dragged and len(panes.panes()) >= 2:
            remember_change(drag_start)
        drag_start = None

    def apply_ratio(_event: tk.Event | None = None) -> None:
        available = extent() - SASH_THICKNESS
        if available <= 0 or len(panes.panes()) < 2:
            return
        if ratio is None:
            set_position(panes.sashpos(0))
        elif panes.winfo_ismapped() and drag_start is None:
            set_position(round(available * ratio / TRAFFIC_SPLIT_SCALE))

    def restore(new_ratio: int | None) -> None:
        nonlocal drag_start, ratio
        drag_start = None
        if new_ratio is not None:
            ratio = new_ratio
        apply_ratio()

    # Clamp the native drag in the same event, before Tk lays out either pane.
    widget_tag, class_tag, *remaining_tags = panes.bindtags()
    panes.bindtags((class_tag, widget_tag, *remaining_tags))
    panes.bind(backward, lambda _event: nudge(-16))
    panes.bind(forward, lambda _event: nudge(16))
    panes.bind("<ButtonPress-1>", focus_sash)
    panes.bind("<B1-Motion>", constrain_drag)
    panes.bind("<ButtonRelease-1>", finish_drag)
    panes.bind("<Configure>", apply_ratio)
    panes.bind("<Map>", apply_ratio)
    panes.bind("<Unmap>", lambda event: finish_drag(event, commit=False))
    return restore
