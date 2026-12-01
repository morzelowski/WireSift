"""Capture normal preview bounds and restore only reachable positions."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import tkinter as tk

PREVIEW_MIN_SIZE = (360, 230)
_MAX_DIMENSION = 16_384
_MAX_OFFSET = 65_535
_SCREEN_INSET = 48
_POSITION = re.compile(r"[0-9]+x[0-9]+\+([0-9]{1,5})\+([0-9]{1,5})")


@dataclass(frozen=True)
class WindowPlacement:
    width: int
    height: int
    x: int | None = None
    y: int | None = None


DEFAULT_PREVIEW_PLACEMENT = WindowPlacement(640, 420)


def capture_preview_geometry(window: tk.Toplevel) -> WindowPlacement | None:
    if not window.winfo_exists() or not window.winfo_viewable() or window.state() != "normal":
        return None
    if window.tk.getboolean(window.attributes("-fullscreen")):
        return None
    backend = window.tk.call("tk", "windowingsystem")
    if backend == "x11" and window.tk.getboolean(window.attributes("-zoomed")):
        return None
    width, height = window.winfo_width(), window.winfo_height()
    if width < PREVIEW_MIN_SIZE[0] or height < PREVIEW_MIN_SIZE[1]:
        return None
    width, height = min(width, _MAX_DIMENSION), min(height, _MAX_DIMENSION)
    if backend in ("aqua", "win32") and (position := _POSITION.fullmatch(window.wm_geometry())):
        x, y = map(int, position.groups())
        return WindowPlacement(width, height, x, y)
    return WindowPlacement(width, height)


def restore_preview_geometry(root: tk.Misc, saved: WindowPlacement | None) -> str:
    defaults = DEFAULT_PREVIEW_PLACEMENT
    saved = saved or defaults
    width = _bound_dimension(saved.width, PREVIEW_MIN_SIZE[0], defaults.width)
    height = _bound_dimension(saved.height, PREVIEW_MIN_SIZE[1], defaults.height)
    x, y = saved.x, saved.y
    if type(x) is int and type(y) is int and 0 <= x <= _MAX_OFFSET and 0 <= y <= _MAX_OFFSET:
        right, bottom = x + width, y + height
        area = _position_area(root, x, y, right, bottom)
        if area is not None:
            left, top, max_right, max_bottom = area
            if left <= x and top <= y and right <= max_right and bottom <= max_bottom:
                return f"{width}x{height}+{x}+{y}"

    # Leave placement to the window manager with room for its frame and desktop controls.
    width = min(width, max(PREVIEW_MIN_SIZE[0], root.winfo_screenwidth() - _SCREEN_INSET * 2))
    height = min(height, max(PREVIEW_MIN_SIZE[1], root.winfo_screenheight() - _SCREEN_INSET * 2))
    return f"{width}x{height}"


def _bound_dimension(value: int, minimum: int, default: int) -> int:
    return min(max(value, minimum), _MAX_DIMENSION) if type(value) is int and value > 0 else default


def _position_area(
    root: tk.Misc, left: int, top: int, right: int, bottom: int,
) -> tuple[int, int, int, int] | None:
    backend = root.tk.call("tk", "windowingsystem")
    if backend == "win32":
        return _windows_work_area(left, top, right, bottom)
    if backend == "aqua":
        # Aqua's Tk screen is the primary NSScreen. Leave its edges available to the system.
        return (_SCREEN_INSET, _SCREEN_INSET, root.winfo_screenwidth() - _SCREEN_INSET,
                root.winfo_screenheight() - _SCREEN_INSET)
    # X11's virtual screen can contain gaps between monitors. Wayland placement belongs to the compositor.
    return None


def _windows_work_area(left: int, top: int, right: int, bottom: int) -> tuple[int, int, int, int] | None:
    import ctypes
    from ctypes import wintypes

    class MonitorInfo(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD), ("monitor", wintypes.RECT), ("work", wintypes.RECT), ("flags", wintypes.DWORD),
        ]

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    monitor_from_rect = user32.MonitorFromRect
    monitor_from_rect.argtypes = [ctypes.POINTER(wintypes.RECT), wintypes.DWORD]
    monitor_from_rect.restype = wintypes.HMONITOR
    get_info = user32.GetMonitorInfoW
    get_info.argtypes = [wintypes.HMONITOR, ctypes.POINTER(MonitorInfo)]
    get_info.restype = wintypes.BOOL

    rectangle = wintypes.RECT(left, top, right, bottom)
    monitor = monitor_from_rect(ctypes.byref(rectangle), 0)  # MONITOR_DEFAULTTONULL
    info = MonitorInfo(size=ctypes.sizeof(MonitorInfo))
    if not monitor or not get_info(monitor, ctypes.byref(info)):
        return None
    # wm geometry describes content dimensions with a frame-relative origin.
    return info.work.left, info.work.top, info.work.right - 16, info.work.bottom - _SCREEN_INSET
