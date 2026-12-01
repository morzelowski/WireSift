"""Connect the MCP stdio endpoint to native project consent on the desktop thread."""

from __future__ import annotations

import queue
import sys
import tkinter as tk
from collections.abc import Callable

from .mcp_history import ProjectHistoryReader
from .mcp_stdio import HistoryServer, Request, Stdio, _error
from .mcp_ui import McpApproval


def run_stdio() -> int:
    if sys.stdin is None or sys.stdout is None:
        return 1
    transport = Stdio(sys.stdin.fileno(), sys.stdout.fileno())
    desktop = None
    active_approval = None

    def approve(name: str | None, interrupted: Callable[[], bool]) -> ProjectHistoryReader | None:
        nonlocal desktop, active_approval
        if interrupted():
            return None
        if desktop is None:
            try:
                desktop = tk.Tk(className="WireSift")
            except tk.TclError:
                return None
            desktop.withdraw()
            desktop.report_callback_exception = lambda *_: transport.closed.set()
        root = desktop
        approval = McpApproval(root, transport.closed.set)
        timer = None

        def watch_approval() -> None:
            nonlocal timer
            timer = None
            if interrupted():
                approval.dismiss()
            else:
                timer = root.after(50, watch_approval)

        if interrupted():
            return None
        timer = root.after(50, watch_approval)
        try:
            reader = approval.approve(name)
        except tk.TclError:
            if interrupted():
                return None
            raise
        finally:
            if timer is not None:
                root.after_cancel(timer)
        if interrupted():
            approval.dismiss()
            if reader is not None:
                reader.close()
            return None
        if reader is not None:
            active_approval = approval
        return reader

    def dismiss_approval() -> None:
        nonlocal active_approval
        approval, active_approval = active_approval, None
        if approval is not None:
            approval.dismiss()

    server = HistoryServer(approve, dismiss_approval)

    def dispatch(request: Request) -> None:
        def interrupted() -> bool:
            return transport.closed.is_set() or request.cancelled.is_set()

        try:
            reply = server.respond(request, interrupted)
        except Exception:
            reply = _error(request.id, -32603, "WireSift could not process the request")
        transport.send(request, reply)

    def pump_desktop() -> None:
        if transport.closed.is_set():
            desktop.quit()
            return
        server.reconcile_approval()
        for _ in range(4):
            try:
                request = transport.requests.get_nowait()
            except queue.Empty:
                break
            dispatch(request)
        desktop.after(20, pump_desktop)

    try:
        while desktop is None and not transport.closed.is_set():
            try:
                request = transport.requests.get(timeout=0.1)
            except queue.Empty:
                continue
            dispatch(request)
        if desktop is not None and not transport.closed.is_set():
            desktop.after(0, pump_desktop)
            desktop.mainloop()
    finally:
        transport.closed.set()
        server.close()
        if desktop is not None:
            try:
                desktop.destroy()
            except tk.TclError:
                pass
    return 0
