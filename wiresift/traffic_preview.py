"""A bounded traffic preview with a docked or separate native view."""

from __future__ import annotations

from collections.abc import Callable
import sys
import tkinter as tk
from tkinter import ttk

from .message_inspector import bind_preview_traversal, set_preview_text, visible_text
from .preview_geometry import (
    DEFAULT_PREVIEW_PLACEMENT, PREVIEW_MIN_SIZE, WindowPlacement, capture_preview_geometry, restore_preview_geometry,
)


_INLINE_TOP_PAD = 6
_CAPTION_BOTTOM_PAD = 6


class _PreviewView:
    def __init__(self, frame: ttk.Frame, action: Callable[[], object]) -> None:
        self.frame = frame
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)
        self.heading = ttk.Label(frame, style="Section.TLabel")
        self.heading.grid(row=0, column=0, sticky="w")
        self.action = ttk.Button(frame, name="action", style="PreviewAction.TButton", command=action)
        self.action.grid(row=0, column=1, columnspan=2, sticky="e", padx=(6, 0))
        self.size = ttk.Label(frame, style="Muted.TLabel")
        self.size.grid(row=1, column=0, columnspan=3, sticky="w", pady=(0, _CAPTION_BOTTOM_PAD))
        frame.bind("<Configure>", lambda event: self.size.configure(wraplength=max(1, event.width - 4)))
        self.text = tk.Text(
            frame, name="text", wrap="word", state="disabled", width=22, height=9, padx=9, pady=8,
            relief="flat", font="TkFixedFont", highlightthickness=1, takefocus=True,
        )
        bind_preview_traversal(self.text)
        self.text.grid(row=2, column=0, columnspan=2, sticky="nsew")
        self.scroll = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        self.scroll.grid(row=2, column=2, sticky="ns")
        self.text.configure(yscrollcommand=self.scroll.set)

    def render(self, text: str, caption: str) -> None:
        if self.text.get("1.0", "end-1c") != text:
            set_preview_text(self.text, text)
        self.size.configure(text=caption)


def _transfer_view(source: tk.Text, target: tk.Text) -> None:
    top = source.index("@0,0")
    selected = source.tag_ranges("sel")
    target.mark_set("insert", source.index("insert"))
    target.tag_remove("sel", "1.0", "end")
    if selected:
        target.tag_add("sel", *selected)
    target.yview(top)


class RestoredPreviewFocus:
    """Keep Aqua startup window activation from moving focus away from the workspace."""

    _tag = "WireSiftRestoredPreviewFocus"
    _OBSERVATION_MS = 250

    def __init__(self, root: tk.Tk) -> None:
        self._root = root
        self._windows: set[tk.Toplevel] = set()
        self._waiting: set[tk.Toplevel] = set()
        self._widgets: list[tk.Misc] = []
        self._job: str | None = None
        self._lost_focus = False
        handlers = (
            ("<FocusIn>", self._focused), ("<FocusOut>", self._focus_left), ("<Destroy>", self._destroyed),
            ("<KeyPress>", self.cancel), ("<ButtonPress>", self.cancel), ("<MouseWheel>", self.cancel),
        )
        self._bindings = {sequence: root.bind_class(self._tag, sequence, handler) for sequence, handler in handlers}
        self._expiry: str | None = root.after(self._OBSERVATION_MS, self._expire)
        self._watch_input(root)

    def watch(self, window: tk.Toplevel) -> None:
        if not self._bindings:
            return
        self._windows.add(window)
        self._waiting.add(window)
        self._watch_input(window)

    def _watch_input(self, widget: tk.Misc) -> None:
        # Observe input before a widget or class binding can consume it.
        widget.bindtags((self._tag, *widget.bindtags()))
        self._widgets.append(widget)
        for child in widget.winfo_children():
            if not isinstance(child, tk.Toplevel):
                self._watch_input(child)

    def mapped(self, window: tk.Toplevel) -> None:
        if window not in self._waiting:
            return
        self._waiting.remove(window)
        if not self._waiting and self._expiry is not None:
            # Geometry can settle before Aqua delivers the key-window notification.
            # The timer ends observation. Focus corrections are driven by FocusIn.
            self._root.after_cancel(self._expiry)
            self._expiry = self._root.after(self._OBSERVATION_MS, self._expire)
        self._schedule()

    def _focused(self, event: tk.Event) -> None:
        if event.widget in self._windows:
            self._schedule()

    def _focus_left(self, event: tk.Event) -> None:
        if event.widget is self._root or event.widget in self._windows:
            self._lost_focus = True
            self._schedule()

    def _destroyed(self, event: tk.Event) -> None:
        if event.widget in self._windows:
            self._windows.discard(event.widget)
            self._waiting.discard(event.widget)
            if self._windows:
                self._schedule()
            else:
                self.cancel()
        elif event.widget is self._root:
            self.cancel()

    def _schedule(self) -> None:
        if self._bindings and self._windows and not self._waiting and self._job is None:
            self._job = self._root.after_idle(self._return_focus)

    def _return_focus(self) -> None:
        self._job = None
        root = self._root
        focused = root.focus_get()
        if focused is None and self._lost_focus:
            self.cancel()
            return
        self._lost_focus = False
        if focused is not None and focused.winfo_toplevel() in self._windows and root.winfo_viewable():
            workspace = root.focus_lastfor()
            (workspace if workspace is not None and workspace.winfo_viewable() else root).focus_set()

    def _expire(self) -> None:
        self._expiry = None
        self.cancel()

    def cancel(self, _event: tk.Event | None = None) -> None:
        if self._expiry is not None:
            self._root.after_cancel(self._expiry)
            self._expiry = None
        if self._job is not None:
            self._root.after_cancel(self._job)
            self._job = None
        for sequence, binding in self._bindings.items():
            self._root.unbind_class(self._tag, sequence)
            self._root.deletecommand(binding)
        self._bindings.clear()
        for widget in self._widgets:
            if widget.winfo_exists():
                widget.bindtags(tuple(tag for tag in widget.bindtags() if tag != self._tag))
        self._widgets.clear()
        self._windows.clear()
        self._waiting.clear()


class TrafficPreview:
    def __init__(
        self, parent: ttk.Panedwindow, title: str, tr: Callable[..., str], activate_tab: Callable[[], None],
        remember: Callable[[WindowPlacement | None], None], on_interaction: Callable[[], None],
    ) -> None:
        self._root = parent.winfo_toplevel()
        self._title = title
        self._tr = tr
        self._activate_tab = activate_tab
        self._remember = remember
        self._on_interaction = on_interaction
        self._placement: WindowPlacement | None = None
        self._restored_placement: WindowPlacement | None = None
        self._last_normal_placement: WindowPlacement | None = None
        self._window: tk.Toplevel | None = None
        self._separate: _PreviewView | None = None
        self._inline = _PreviewView(ttk.Frame(parent, padding=(0, _INLINE_TOP_PAD, 0, 0)), self.open)
        parent.add(self._inline.frame, weight=1)
        self._placeholder = ttk.Label(self._inline.frame, style="Muted.TLabel")
        self.heading, self.size, self.text = self._inline.heading, self._inline.size, self._inline.text
        self.translate()

    def minimum_width(self) -> int:
        return max(
            self.text.winfo_reqwidth() + self._inline.scroll.winfo_reqwidth(),
            self.heading.winfo_reqwidth() + self._inline.action.winfo_reqwidth() + 6,
        )

    def minimum_height(self) -> int:
        # Reserve room for the docked view even while its text widget is unmapped.
        heading = max(self.heading.winfo_reqheight(), self._inline.action.winfo_reqheight())
        content = (self.text.winfo_reqheight() + 1) // 2
        return _INLINE_TOP_PAD + heading + self.size.winfo_reqheight() + _CAPTION_BOTTOM_PAD + content

    def translate(self) -> None:
        title = self._tr(self._title)
        self.heading.configure(text=title)
        self._inline.action.configure(text=self._tr("preview_show" if self._window else "preview_detach"))
        self._placeholder.configure(text=self._tr("preview_detached"))
        if self._window is not None and self._separate is not None:
            self._window.title(self._tr("preview_window", name=title))
            self._separate.heading.configure(text=title)
            self._separate.action.configure(text=self._tr("preview_dock"))

    def render(self, text: str, caption: str) -> None:
        text = visible_text(text)
        self._inline.render(text, caption)
        if self._separate is not None:
            self._separate.render(text, caption)

    def open(self) -> None:
        self._on_interaction()
        if self._window is not None and self._separate is not None:
            self._window.deiconify()
            self._window.lift()
            self._separate.text.focus_set()
            return

        self._restored_placement = None
        self._open_window()
        self._remember(self._placement or DEFAULT_PREVIEW_PLACEMENT)

    def restore(
        self, placement: WindowPlacement, on_map: Callable[[tk.Toplevel], None],
        *, watch: Callable[[tk.Toplevel], None] | None = None,
    ) -> bool:
        if self._window is not None:
            return False
        self._placement = self._restored_placement = placement
        self._open_window(on_map=on_map, watch=watch)
        return True

    def changed_placement(self) -> WindowPlacement | None:
        if self._window is not None:
            actual = capture_preview_geometry(self._window) or self._last_normal_placement
            if actual != self._restored_placement:
                return actual
        return None

    def _remember_normal_placement(self, event: tk.Event) -> None:
        if event.widget is self._window and self._window is not None:
            if actual := capture_preview_geometry(self._window):
                self._last_normal_placement = actual

    def _record_restored_placement(self, event: tk.Event, on_map: Callable[[tk.Toplevel], None]) -> None:
        window = self._window
        if event.widget is not window or window is None:
            return
        window.unbind("<Map>")

        def record() -> None:
            if self._window is window:
                if actual := capture_preview_geometry(window):
                    self._restored_placement = self._last_normal_placement = actual
                on_map(window)

        self._root.after_idle(record)

    def _open_window(
        self, *, on_map: Callable[[tk.Toplevel], None] | None = None,
        watch: Callable[[tk.Toplevel], None] | None = None,
    ) -> None:
        self._last_normal_placement = None
        window = tk.Toplevel(self._root, name=f"detached_{self._title}")
        window.minsize(*PREVIEW_MIN_SIZE)
        window.geometry(restore_preview_geometry(self._root, self._placement))
        frame = ttk.Frame(window, name="content", padding=12)
        frame.pack(fill="both", expand=True)
        separate = _PreviewView(frame, self.dock)
        self._window, self._separate = window, separate
        self.translate()
        separate.render(self.text.get("1.0", "end-1c"), str(self.size.cget("text")))
        _transfer_view(self.text, separate.text)
        self.text.grid_remove()
        self._inline.scroll.grid_remove()
        self._placeholder.grid(row=2, column=0, columnspan=3, sticky="n", pady=(12, 0))
        window.protocol("WM_DELETE_WINDOW", self.dock)
        window.bind("<Escape>", self._dock_key)
        modifier = "Command" if sys.platform == "darwin" else "Control"
        window.bind(f"<{modifier}-w>", self._dock_key)
        window.bind("<Destroy>", self._window_destroyed)
        window.bind("<Configure>", self._remember_normal_placement)
        if on_map is None:
            separate.text.focus_set()
        else:
            if watch is not None:
                watch(window)
            window.bind("<Map>", lambda event: self._record_restored_placement(event, on_map))

    def dock(self, *, restore_focus: bool = True, remember: bool = True) -> None:
        window, separate = self._window, self._separate
        if window is None or separate is None:
            return
        if restore_focus or remember:
            self._on_interaction()
        self._placement = capture_preview_geometry(window) or self._last_normal_placement or self._placement
        self._restore_inline()
        _transfer_view(separate.text, self.text)
        if restore_focus:
            self._activate_tab()
            # Return focus while the separate window still owns it on X11.
            self.text.focus_set()
        window.destroy()
        if restore_focus:
            self.text.focus_force()
        if remember:
            self._remember(None)

    def reset(self, *, restore_focus: bool = False) -> None:
        self.dock(restore_focus=restore_focus, remember=False)
        self._placement = None

    def owns_focus(self, focused: tk.Misc) -> bool:
        return self._window is not None and focused.winfo_toplevel() is self._window

    def _dock_key(self, _event: tk.Event) -> str:
        self.dock()
        return "break"

    def _window_destroyed(self, event: tk.Event) -> None:
        if event.widget is self._window and self._inline.frame.winfo_exists():
            self._restore_inline()

    def _restore_inline(self) -> None:
        self._window = self._separate = None
        self._placeholder.grid_remove()
        self.text.grid()
        self._inline.scroll.grid()
        self.translate()
