"""Show recorded events from one verified TCP reconstruction and its HTTP candidate."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import tkinter as tk
from tkinter import font, ttk

from .model import HttpTimelineTiming
from .packet_archive import (
    TcpEndpointPair, http_opening_matches_accept, is_http_opening_timestamp, is_tcp_opening,
)
from .packet_metadata import tcp_flag_names
from .tcp_reconstruction import TcpTimelineObservation


@dataclass(frozen=True, slots=True)
class HttpTimelineCandidate:
    exchange_id: int
    syn_ns: int
    timing: HttpTimelineTiming


@dataclass(frozen=True, slots=True)
class _Event:
    key: str
    time: int | None
    description: str
    frame: int | None = None


def _seconds(ns: int) -> str:
    seconds, fraction = divmod(abs(ns), 1_000_000_000)
    return f"{seconds}.{fraction:09d}"


def add_timeline_tab(
    tabs: ttk.Notebook, observations: tuple[TcpTimelineObservation, ...],
    pair: TcpEndpointPair, selected_frame: int, http: HttpTimelineCandidate | None,
    *, tr: Callable[..., str], format_time: Callable[[int | None], str], jump: Callable[[int], bool],
) -> None:
    panel = ttk.Frame(tabs, name="timeline", padding=8)
    tabs.add(panel, text=tr("timeline_tab"))
    panel.columnconfigure(0, weight=1)
    panel.rowconfigure(3, weight=1)

    forward = tr("tcp_stream_forward")
    reverse = tr("tcp_stream_reverse")
    directions = tr(
        "timeline_directions", first=pair.first, second=pair.second, forward=forward, reverse=reverse,
    )
    ttk.Label(panel, text=directions, wraplength=545, justify=tk.LEFT).grid(row=0, sticky="w")
    aligned = tk.BooleanVar(panel)
    opening = next((packet for packet in observations if packet.frame == selected_frame), None)
    anchor = opening.timestamp_ns if opening and is_http_opening_timestamp(opening.timestamp_ns) else None
    events: dict[str, _Event] = {}
    for packet in observations:
        flags = " ".join(tcp_flag_names(packet.flags)) or "—"
        description = tr(
            "timeline_tcp_observation", direction=forward if packet.forward else reverse,
            flags=flags, bytes=str(packet.payload_bytes),
        )
        key = f"tcp_{packet.frame}"
        events[key] = _Event(key, packet.timestamp_ns, description, packet.frame)

    summary = tr("timeline_http_unavailable")
    if http is not None and (
        opening is None or not opening.forward or not is_tcp_opening(opening.flags) or anchor != http.syn_ns
        or not http_opening_matches_accept(anchor, http.timing.accepted_ns)
    ):
        summary = tr("timeline_opening_mismatch")
        http = None
    if http is not None:
        timing = http.timing
        summary = tr("timeline_http_candidate", id=str(http.exchange_id), frame=str(selected_frame))
        events["http_accept"] = _Event("http_accept", timing.accepted_ns, tr("timeline_http_accept"))
        description = tr("timeline_http_start")
        if timing.duration_ns is not None:
            description += " · " + tr("timeline_elapsed", value=_seconds(timing.duration_ns))
        events["http_start"] = _Event("http_start", timing.started_ns, description)
        ttk.Checkbutton(
            panel, name="align_clocks", text=tr("timeline_align_clocks"), variable=aligned,
            command=lambda: render(),
        ).grid(row=2, sticky="w", pady=(2, 4))
    summary_label = ttk.Label(panel, name="summary", text=summary, wraplength=545, justify=tk.LEFT)
    summary_label.grid(row=1, sticky="w", pady=(4, 4))

    grid = ttk.Frame(panel)
    grid.grid(row=3, sticky="nsew")
    grid.columnconfigure(0, weight=1)
    grid.rowconfigure(0, weight=1)
    columns = ("frame", "event", "time", "offset")
    tree = ttk.Treeview(grid, name="events", columns=columns, show="headings", selectmode="browse", height=5)
    tree.grid(row=0, column=0, sticky="nsew")
    vertical = ttk.Scrollbar(grid, orient=tk.VERTICAL, command=tree.yview)
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal = ttk.Scrollbar(grid, orient=tk.HORIZONTAL, command=tree.xview)
    horizontal.grid(row=1, column=0, sticky="ew")
    tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    tree_font = font.Font(root=tree, font=ttk.Style(tree).lookup("Treeview", "font") or "TkDefaultFont")
    for column, key, sample in (
        ("frame", "packets_frame", str(max(packet.frame for packet in observations))),
        ("event", "timeline_event", ""),
        ("time", "diag_time", "2000-00-00T00:00:00.000000000Z"),
        ("offset", "timeline_relative", "−18446744073.709551615"),
    ):
        heading = tr(key)
        width = max(tree_font.measure(heading), tree_font.measure(sample), 235 if column == "event" else 0) + 18
        tree.heading(column, text=heading)
        tree.column(column, width=width, minwidth=width, stretch=column == "event")

    actions = ttk.Frame(panel)
    actions.grid(row=4, sticky="ew", pady=(4, 0))
    detail_text = tk.StringVar(panel)
    detail = ttk.Entry(actions, name="event_detail", textvariable=detail_text, state="readonly", width=1)
    detail.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
    open_frame = ttk.Button(actions, name="open_frame", text=tr("timeline_open_frame"))
    open_frame.pack(side=tk.RIGHT)

    def offset_for(event: _Event) -> str:
        if not aligned.get() or anchor is None or not is_http_opening_timestamp(event.time):
            return ""
        delta = event.time - anchor
        return ("−" if delta < 0 else "+" if delta else "") + _seconds(delta)

    def update_selection(_event: tk.Event | None = None) -> None:
        selection = tree.selection()
        event = events[selection[0]] if selection else None
        if event is None:
            detail_text.set("")
        else:
            offset = offset_for(event)
            detail_value = f"{format_time(event.time)} · {event.description}"
            detail_text.set(f"{tr('timeline_relative')} {offset} · {detail_value}" if offset else detail_value)
        open_frame.configure(state=tk.NORMAL if event is not None and event.frame is not None else tk.DISABLED)

    def visit_frame(_event: tk.Event | None = None) -> str:
        selection = tree.selection()
        if selection and (frame := events[selection[0]].frame) is not None and not jump(frame):
            detail_text.set(tr("tcp_stream_frame_unavailable"))
        return "break"

    def render() -> None:
        previous = tree.selection()
        tree.delete(*tree.get_children())
        comparable = aligned.get() and anchor is not None
        rows = list(events.values())
        if comparable:
            # Sort known values by recorded time. Stable ordering preserves capture order for ties and untimed rows.
            rows.sort(key=lambda event: (False, event.time) if is_http_opening_timestamp(event.time) else (True, 0))
        if http is not None:
            order = tr("timeline_offsets_from", frame=str(selected_frame)) if comparable else tr("timeline_separate_order")
            summary_label.configure(text=f"{summary} · {order}")
        tree.configure(displaycolumns=columns if comparable else columns[:-1])
        for event in rows:
            tree.insert("", tk.END, iid=event.key, values=(
                str(event.frame) if event.frame is not None else "", event.description,
                format_time(event.time), offset_for(event),
            ))
        selected = previous[0] if previous else f"tcp_{selected_frame}"
        if tree.exists(selected):
            tree.selection_set(selected)
            tree.focus(selected)
            tree.see(selected)
        update_selection()

    def initialize(_event: tk.Event) -> None:
        if tabs.select() == str(panel):
            tabs.unbind("<<NotebookTabChanged>>", initialization)
            render()

    def scroll_time(_event: tk.Event, direction: int) -> str:
        tree.xview_scroll(direction, "units")
        return "break"

    initialization = tabs.bind("<<NotebookTabChanged>>", initialize, add="+")
    tree.bind("<Shift-Left>", lambda event: scroll_time(event, -1))
    tree.bind("<Shift-Right>", lambda event: scroll_time(event, 1))
    tree.bind("<<TreeviewSelect>>", update_selection)
    tree.bind("<Return>", visit_frame)
    tree.bind("<KP_Enter>", visit_frame)
    open_frame.configure(command=visit_frame, state=tk.DISABLED)
