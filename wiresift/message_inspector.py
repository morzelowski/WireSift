"""Read-only desktop inspection of recorded HTTP messages."""

from __future__ import annotations

import base64
import binascii
import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from .desktop_theme import INSPECTOR_PANES_STYLE, INSPECTOR_SASH_THICKNESS
from .l10n import number
from .model import HttpExchangePreview, HttpMessagePreview


def visible_text(text: str, *, multiline: bool = True) -> str:
    whitespace = "\n\t" if multiline else ""
    return "".join(char if char.isprintable() or char in whitespace else f"\\u{ord(char):04x}" for char in text)


def set_preview_text(widget: tk.Text, text: str) -> None:
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", visible_text(text))
    widget.configure(state="disabled")


def recorded_header_text(headers: tuple[tuple[str, str], ...] | None, tr: Callable[..., str]) -> str:
    if headers is None:
        return tr("message_headers_omitted")
    return "\n".join(
        f"{visible_text(name, multiline=False)}: {visible_text(value, multiline=False)}"
        for name, value in headers
    )


def body_size_text(message: HttpMessagePreview, language: str, tr: Callable[..., str]) -> str:
    total = number(language, message.body_bytes)
    if message.body_bytes and not message.body:
        return tr("message_preview_missing", total=total)
    size = "message_preview_truncated" if len(message.body) < message.body_bytes else "inspect_size"
    return tr(size, shown=number(language, len(message.body)), total=total)


def body_preview_text(
    message: HttpMessagePreview, language: str, tr: Callable[..., str], *, as_hex: bool,
) -> str:
    if not message.body:
        return tr("inspect_empty") if message.body_bytes == 0 else body_size_text(message, language, tr)
    return _preview_bytes(message.body, as_hex=as_hex)


def _preview_bytes(data: bytes, *, as_hex: bool) -> str:
    if as_hex:
        return "\n".join(data[offset:offset + 16].hex(" ") for offset in range(0, len(data), 16))
    return data.decode("utf-8", errors="backslashreplace")


def open_message_inspector(
    parent: tk.Tk, exchange: HttpExchangePreview, *, project_name: str, exchange_id: str,
    language: str, tr: Callable[..., str], on_close: Callable[[], None],
) -> None:
    window = tk.Toplevel(parent, name="message_inspector")
    window.title(tr("inspect_exchange"))
    window.transient(parent)
    window.minsize(480, 460)
    window.columnconfigure(0, weight=1)
    window.rowconfigure(0, weight=1)
    content = ttk.Frame(window, name="content", padding=12)
    content.grid(sticky="nsew")
    content.columnconfigure(0, weight=1)
    content.rowconfigure(0, weight=1)
    messages = ttk.Notebook(content, name="messages", takefocus=True)
    messages.grid(row=0, column=0, sticky="nsew")
    messages.enable_traversal()

    for direction, summary, message, truncated in (
        ("request", f"{exchange.method} {exchange.url}", exchange.request, exchange.summary_truncated),
        ("response", f"{tr('status')} {exchange.status}", exchange.response, False),
    ):
        page = ttk.Frame(messages, name=direction, padding=8)
        messages.add(page, text=tr(direction))
        _build_message(page, summary, message, language, tr, summary_truncated=truncated)

    def open_base64() -> None:
        direction = messages.nametowidget(messages.select()).winfo_name()
        message = exchange.request if direction == "request" else exchange.response
        if previous := window.children.get("base64_transform"):
            previous.destroy()
        source = tr("base64_source", project=project_name, id=exchange_id, direction=tr(direction))
        _open_base64(window, source, message, language, tr, on_close=base64_button.focus_set)

    def close(_event: tk.Event | None = None) -> str:
        # Return focus while the inspector still owns it on X11.
        on_close()
        window.destroy()
        return "break"

    base64_button = ttk.Button(content, name="base64", text=tr("base64_open"), command=open_base64)
    base64_button.grid(row=1, column=0, sticky="w", pady=(8, 0))
    ttk.Button(content, name="close", text=tr("close"), command=close).grid(
        row=1, column=0, sticky="e", pady=(8, 0),
    )
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", close)
    messages.focus_set()


def _open_base64(
    parent: tk.Toplevel, source: str, message: HttpMessagePreview, language: str, tr: Callable[..., str],
    *, on_close: Callable[[], None],
) -> None:
    window = tk.Toplevel(parent, name="base64_transform")
    window.title(tr("base64_title"))
    window.transient(parent)
    window.geometry("580x490")
    window.minsize(480, 430)
    window.columnconfigure(0, weight=1)
    window.rowconfigure(0, weight=1)
    content = ttk.Frame(window, name="content", padding=12)
    content.grid(sticky="nsew")
    content.columnconfigure(0, weight=1)
    content.rowconfigure(1, weight=1)
    content.rowconfigure(4, weight=1)

    name = ttk.Entry(content, name="source", width=1, style="Inspector.TEntry")
    name.insert(0, visible_text(source, multiline=False))
    name.configure(state="readonly")
    name.grid(row=0, column=0, sticky="ew", pady=(0, 8))

    original = ttk.LabelFrame(content, name="original", padding=6, text=tr("base64_original"))
    original.grid(row=1, column=0, sticky="nsew")
    original.rowconfigure(1, weight=1)
    ttk.Label(
        original, name="size", text=body_size_text(message, language, tr), style="Muted.TLabel",
        wraplength=420, justify="left",
    ).grid(row=0, column=0, sticky="w", pady=(0, 6))
    set_preview_text(preview_panel(original, row=1, height=4), body_preview_text(message, language, tr, as_hex=False))

    actions = ttk.Frame(content, name="actions")
    actions.grid(row=2, column=0, sticky="w", pady=(8, 6))
    notice = ttk.Label(content, name="notice", style="Notice.TLabel", wraplength=420, justify="left")
    notice.grid(row=3, column=0, sticky="w", pady=(0, 6))
    result = ttk.LabelFrame(content, name="result", padding=6, text=tr("base64_result"))
    result.grid(row=4, column=0, sticky="nsew")
    result.rowconfigure(1, weight=1)
    mode = ttk.Combobox(
        result, name="mode", state="disabled", width=12, takefocus=True,
        values=(tr("message_text"), tr("message_hex")),
    )
    mode.current(0)
    mode.grid(row=0, column=0, sticky="w", pady=(0, 6))
    output = preview_panel(result, row=1, height=4)
    transformed: bytes | None = None

    def render(_event: tk.Event | None = None) -> None:
        text = "" if transformed is None else _preview_bytes(transformed, as_hex=mode.current() == 1)
        set_preview_text(output, text)

    def transform(*, encode: bool) -> None:
        nonlocal transformed
        try:
            transformed = _base64_transform(message.body, encode=encode)
        except ValueError:
            transformed = None
            mode.configure(state="disabled")
            notice.configure(text=tr("base64_invalid"))
        else:
            mode.configure(state="readonly")
            mode.current(0)
            notice.configure(text="")
        render()

    complete = len(message.body) == message.body_bytes
    ready = complete and bool(message.body)
    state = "normal" if ready else "disabled"
    encode = ttk.Button(actions, name="encode", text=tr("base64_encode"), command=lambda: transform(encode=True), state=state)
    encode.grid(row=0, column=0, padx=(0, 8))
    ttk.Button(actions, name="decode", text=tr("base64_decode"), command=lambda: transform(encode=False), state=state).grid(
        row=0, column=1,
    )
    if not complete:
        notice.configure(text=tr("base64_incomplete"))
    mode.bind("<<ComboboxSelected>>", render)

    def close(_event: tk.Event | None = None) -> str:
        on_close()
        window.destroy()
        return "break"

    close_button = ttk.Button(content, name="close", text=tr("close"), command=close)
    close_button.grid(row=5, column=0, sticky="e", pady=(8, 0))
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", close)
    (encode if ready else close_button).focus_set()


def _base64_transform(data: bytes, *, encode: bool) -> bytes:
    if encode:
        return base64.b64encode(data)
    try:
        decoded = base64.b64decode(data, validate=True)
    except binascii.Error as error:
        raise ValueError("Invalid standard Base64") from error
    if base64.b64encode(decoded) != data:
        raise ValueError("Invalid standard Base64")
    return decoded


def _build_message(
    page: ttk.Frame, summary: str, message: HttpMessagePreview, language: str, tr: Callable[..., str],
    *, summary_truncated: bool,
) -> None:
    tabs = page.master
    page.columnconfigure(0, weight=1)
    page.rowconfigure(2, weight=1)
    heading = ttk.Entry(page, name="summary", width=58, style="Inspector.TEntry")
    heading.insert(0, visible_text(summary, multiline=False))
    heading.configure(state="readonly")
    heading.grid(row=0, column=0, sticky="ew")
    if summary_truncated:
        ttk.Label(page, name="summary_notice", text=tr("message_summary_truncated")).grid(
            row=1, column=0, sticky="w", pady=(6, 0),
        )

    panes = ttk.Panedwindow(page, name="panes", orient="vertical", takefocus=True, style=INSPECTOR_PANES_STYLE)
    panes.grid(row=2, column=0, sticky="nsew", pady=(8, 0))
    header_section = ttk.LabelFrame(panes, name="headers", padding=6, text=tr("message_headers"))
    header_section.rowconfigure(0, weight=1)
    panes.add(header_section, weight=0)
    header_text = preview_panel(header_section, tabs, row=0, height=4)
    recorded = recorded_header_text(message.headers, tr)
    set_preview_text(header_text, recorded or tr("message_no_headers"))

    body = ttk.LabelFrame(panes, name="body", padding=6, text=tr("message_body"))
    panes.add(body, weight=1)
    body.rowconfigure(1, weight=1)
    mode = ttk.Combobox(body, name="mode", state="readonly", width=12, takefocus=True,
                        values=(tr("message_text"), tr("message_hex")))
    mode.current(0)
    mode.grid(row=0, column=0, sticky="w", pady=(0, 6))
    size = body_size_text(message, language, tr)
    ttk.Label(body, name="size", text=size, wraplength=260, justify="right", style="Muted.TLabel").grid(
        row=0, column=1, columnspan=2, sticky="e", padx=(8, 0), pady=(0, 6),
    )
    body_text = preview_panel(body, tabs, row=1, height=4, content_columns=2)
    _bind_message_sash(panes, header_text, body_text)

    def render(_event: tk.Event | None = None) -> None:
        set_preview_text(body_text, body_preview_text(message, language, tr, as_hex=mode.current() == 1))

    mode.bind("<<ComboboxSelected>>", render)
    if not message.body:
        mode.configure(state="disabled")
    render()


def _bind_message_sash(panes: ttk.Panedwindow, headers: tk.Text, body: tk.Text) -> None:
    def set_position(position: int) -> None:
        # Leave room for each pane's controls and about two lines of preview text.
        top = headers.master.winfo_reqheight() - headers.winfo_reqheight() // 2
        bottom = body.master.winfo_reqheight() - body.winfo_reqheight() // 2
        maximum = panes.winfo_height() - INSPECTOR_SASH_THICKNESS - bottom
        if maximum >= top:
            bounded = min(max(position, top), maximum)
            if bounded != panes.sashpos(0):
                panes.sashpos(0, bounded)

    def nudge(delta: int) -> str:
        set_position(panes.sashpos(0) + delta)
        return "break"

    def focus_sash(event: tk.Event) -> None:
        if panes.identify(event.x, event.y) != "":
            panes.focus_set()

    def keep_previews_visible(_event: tk.Event) -> None:
        set_position(panes.sashpos(0))

    # Clamp the result of the native drag in the same event, before Tk lays out either pane.
    widget_tag, class_tag, *remaining_tags = panes.bindtags()
    panes.bindtags((class_tag, widget_tag, *remaining_tags))
    panes.bind("<Up>", lambda _event: nudge(-16))
    panes.bind("<Down>", lambda _event: nudge(16))
    panes.bind("<ButtonPress-1>", focus_sash)
    panes.bind("<B1-Motion>", keep_previews_visible)
    panes.bind("<Configure>", keep_previews_visible)


def preview_panel(
    parent: ttk.LabelFrame, tabs: ttk.Notebook | None = None, *, row: int, height: int, content_columns: int = 1,
) -> tk.Text:
    parent.columnconfigure(content_columns - 1, weight=1)
    text = tk.Text(parent, name="content", state="disabled", wrap="char", width=1, height=height,
                   font="TkFixedFont", takefocus=True, padx=6, pady=4)
    scroll = ttk.Scrollbar(parent, orient="vertical", command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    text.grid(row=row, column=0, columnspan=content_columns, sticky="nsew")
    scroll.grid(row=row, column=content_columns, sticky="ns")

    def move_focus(target: tk.Misc) -> str:
        target.focus_set()
        return "break"

    text.bind("<Tab>", lambda _event: move_focus(text.tk_focusNext()))
    text.bind("<Shift-Tab>", lambda _event: move_focus(text.tk_focusPrev()))
    text.bind("<ISO_Left_Tab>", lambda _event: move_focus(text.tk_focusPrev()))
    if tabs is not None:
        def switch_message(_event: tk.Event) -> str:
            tabs.select(1 - tabs.index("current"))
            return move_focus(tabs)

        for key in ("<Control-Tab>", "<Control-Shift-Tab>", "<Control-ISO_Left_Tab>"):
            text.bind(key, switch_message)
    return text
