"""Compare the bounded previews of two saved HTTP exchanges."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from .message_inspector import (
    body_preview_text, body_size_text, preview_panel, recorded_header_text, set_preview_text, visible_text,
)
from .model import HttpExchangePreview, HttpMessagePreview


def _outcome(matches: bool) -> str:
    return "compare_match" if matches else "compare_different"


def _body_outcome(left: HttpMessagePreview, right: HttpMessagePreview) -> str:
    common = min(len(left.body), len(right.body))
    if left.body_bytes != right.body_bytes or left.body[:common] != right.body[:common]:
        return "compare_different"
    if common < left.body_bytes:
        return "compare_incomplete"
    return "compare_match"


def _preview(
    exchange: HttpExchangePreview, *, response: bool, as_hex: bool, language: str, tr: Callable[..., str],
) -> str:
    message = exchange.response if response else exchange.request
    fields = [visible_text(f"{exchange.method} {exchange.url}", multiline=False)]
    if exchange.summary_truncated:
        fields.append(tr("message_summary_truncated"))
    if response:
        fields.append(f"{tr('status')} {exchange.status}")
    headers = recorded_header_text(message.headers, tr) or tr("message_no_headers")
    body = body_preview_text(message, language, tr, as_hex=as_hex)
    if message.body:
        body = f"{body_size_text(message, language, tr)}\n{body}"
    return "\n\n".join(("\n".join(fields), f"{tr('message_headers')}\n{headers}", f"{tr('message_body')}\n{body}"))


def open_comparison(
    parent: tk.Tk, project_name: str, baseline: tuple[int, HttpExchangePreview], selected: tuple[int, HttpExchangePreview],
    *, language: str, tr: Callable[..., str], on_close: Callable[[], None],
) -> None:
    window = tk.Toplevel(parent, name="exchange_comparison")
    window.title(tr("compare_title"))
    window.transient(parent)
    window.geometry("880x590")
    window.minsize(620, 420)
    window.columnconfigure(0, weight=1)
    window.rowconfigure(0, weight=1)
    content = ttk.Frame(window, name="content", padding=12)
    content.grid(sticky="nsew")
    content.columnconfigure(0, weight=1)
    content.rowconfigure(1, weight=1)
    project = ttk.Entry(content, name="project", width=1, style="Inspector.TEntry")
    project.insert(0, visible_text(f"{tr('project')}  {project_name}", multiline=False))
    project.configure(state="readonly")
    project.grid(row=0, column=0, sticky="ew", pady=(0, 8))
    tabs = ttk.Notebook(content, name="messages", takefocus=True)
    tabs.grid(row=1, column=0, sticky="nsew")
    tabs.enable_traversal()

    left, right = baseline[1], selected[1]
    request_result = _outcome((left.method, left.url) == (right.method, right.url))
    if request_result == "compare_match" and (left.summary_truncated or right.summary_truncated):
        request_result = "compare_incomplete"
    for direction, field, result, a, b in (
        ("request", "compare_target", request_result, left.request, right.request),
        ("response", "status", _outcome(left.status == right.status), left.response, right.response),
    ):
        page = ttk.Frame(tabs, name=direction, padding=8)
        tabs.add(page, text=tr(direction))
        header_result = "compare_incomplete" if a.headers is None or b.headers is None else _outcome(a.headers == b.headers)
        _build_page(
            page, tabs, left, right,
            ((field, result), ("message_headers", header_result), ("message_body", _body_outcome(a, b))),
            left_title=tr("compare_baseline_id", id=str(baseline[0])),
            right_title=tr("compare_selected_id", id=str(selected[0])),
            language=language, tr=tr, response=direction == "response",
        )

    def close(_event: tk.Event | None = None) -> str:
        # Return focus while the comparison window still owns it on X11.
        on_close()
        window.destroy()
        return "break"

    ttk.Button(content, name="close", text=tr("close"), command=close).grid(
        row=2, column=0, sticky="e", pady=(8, 0),
    )
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", close)
    tabs.focus_set()


def _build_page(
    page: ttk.Frame, tabs: ttk.Notebook, left: HttpExchangePreview, right: HttpExchangePreview,
    outcomes: tuple[tuple[str, str], ...], *, left_title: str, right_title: str,
    language: str, tr: Callable[..., str], response: bool,
) -> None:
    page.columnconfigure(0, weight=1)
    page.rowconfigure(2, weight=1)
    results = ttk.Frame(page, name="results")
    results.grid(row=0, column=0, sticky="ew", pady=(0, 6))
    for column, (field, outcome) in enumerate(outcomes):
        results.columnconfigure(column, weight=1, uniform="result")
        ttk.Label(results, text=tr(field), style="Muted.TLabel").grid(row=0, column=column, sticky="w")
        ttk.Label(results, name=field, text=tr(outcome), style="Section.TLabel").grid(row=1, column=column, sticky="w")

    panes = ttk.Panedwindow(page, name="panes", orient="horizontal")
    panes.grid(row=2, column=0, sticky="nsew")
    panels = []
    for name, title in (("baseline", left_title), ("selected", right_title)):
        panel = ttk.LabelFrame(panes, name=name, padding=6, text=title)
        panel.rowconfigure(0, weight=1)
        panes.add(panel, weight=1)
        panels.append(preview_panel(panel, tabs, row=0, height=8))
    as_hex = tk.BooleanVar(page)

    def render() -> None:
        for widget, exchange in zip(panels, (left, right)):
            set_preview_text(widget, _preview(exchange, response=response, as_hex=as_hex.get(), language=language, tr=tr))

    ttk.Checkbutton(page, name="hex", text=tr("message_hex"), variable=as_hex, command=render).grid(
        row=1, column=0, sticky="e", pady=(0, 6),
    )
    render()
