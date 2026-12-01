"""Run the desktop capture path in an isolated, supervised Tk process."""

from __future__ import annotations

from dataclasses import asdict
import multiprocessing
from multiprocessing.connection import Connection
import os
from pathlib import Path
import signal
from threading import Event, Lock, Thread
from unittest.mock import patch


_START_TIMEOUT = 15
_DRAIN_TIMEOUT = 15
_GUI_POLL_MS = 100


def _watch_parent(channel: Connection, stop: Event, finished: Event) -> None:
    try:
        while not stop.is_set():
            if channel.poll(0.1):
                # The single command is Stop. EOF is also a request to clean up.
                channel.recv_bytes()
                break
    except (EOFError, OSError):
        pass
    stop.set()
    if not finished.wait(_DRAIN_TIMEOUT):
        # A stuck Tk callback must not leave the window or listener behind.
        os._exit(1)


def _capture_desktop(path: Path, origin_port: int, engine: str, channel: Connection) -> None:
    # The supervisor handles Ctrl+C, stops the load and asks this child to drain.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    stop, finished = Event(), Event()
    Thread(target=_watch_parent, args=(channel, stop, finished), daemon=True).start()
    app = None

    def report(kind: str, payload: object) -> None:
        try:
            channel.send((kind, payload))
        except OSError:
            stop.set()

    try:
        import tkinter as tk

        from wiresift.project import Project
        from wiresift.ui import WireSiftApp

        if path.exists():
            raise FileExistsError("Desktop soak requires a new disposable project.")
        Project(path).close()
        # Keep child settings and diagnostics inside the supervisor's disposable directory.
        preferences = path.parent / "preferences" / "preferences.json"
        with (
            patch("wiresift.l10n.configuration_path", return_value=preferences),
            patch("wiresift.ui.configuration_path", return_value=preferences),
        ):
            root = tk.Tk(className="WireSift")
            app = WireSiftApp(root, path, http_engine=engine)
            app.origin.set(f"http://127.0.0.1:{origin_port}")
            started = False
            stopping = False
            failed = False
            status = None

            def close_window() -> None:
                root.tk.call(root.protocol("WM_DELETE_WINDOW"))

            def callback_failed(_exception_type, exception, _traceback) -> None:
                nonlocal failed
                if not failed:
                    failed = True
                    stop.set()
                    report("error", f"{type(exception).__name__}: {exception}")
                    root.after_idle(close_window)

            def drive() -> None:
                nonlocal started, stopping, status
                if not started and stop.is_set():
                    close_window()
                    return
                if not started and root.winfo_viewable():
                    app.start_button.invoke()
                    if app.bound_port is None:
                        raise RuntimeError(f"Desktop capture failed to start ({app._notice or 'Start disabled'}).")
                    started = True
                    report("ready", app.bound_port)
                if started and stop.is_set():
                    if not stopping and app._session is not None:
                        app.start_button.invoke()
                        stopping = True
                    if app._session is None:
                        status = asdict(app._status)
                        close_window()
                        return
                elif started and app._session is None:
                    raise RuntimeError("The desktop stopped capturing before the supervisor requested Stop.")
                root.after(_GUI_POLL_MS, drive)

            root.report_callback_exception = callback_failed
            root.after_idle(drive)
            root.mainloop()
            if status is not None:
                report("stopped", status)
            elif not failed and not stop.is_set():
                raise RuntimeError("The desktop window closed before the supervisor requested Stop.")
    except Exception as exception:
        report("error", f"{type(exception).__name__}: {exception}")
    finally:
        if app is None or app._session is None:
            finished.set()
        else:
            # Keep the watchdog armed if unexpected shutdown left worker threads alive.
            stop.set()
        channel.close()


class DesktopCapture:
    """An owned desktop capture process for a synthetic local origin and project."""

    def __init__(self, path: Path, origin_port: int, engine: str):
        if type(origin_port) is not int or not 1 <= origin_port <= 65535:
            raise ValueError("Invalid loopback origin port.")
        if engine not in ("python", "rust"):
            raise ValueError("Unknown HTTP capture engine.")
        self.path = Path(path).absolute()
        if self.path.suffix.casefold() == ".wiresiftx":
            raise ValueError("Desktop soak requires a disposable plaintext project.")
        self._origin_port = origin_port
        self._engine = engine
        self._process = None
        self._process_lock = Lock()
        self._channel: Connection | None = None
        self.pid: int | None = None
        self.port = 0
        self._status: dict[str, int | bool] | None = None

    def __enter__(self) -> DesktopCapture:
        if self.pid is not None:
            raise RuntimeError("A desktop capture process cannot be started twice.")
        context = multiprocessing.get_context("spawn")
        self._channel, child_channel = context.Pipe()
        process = context.Process(
            target=_capture_desktop, args=(self.path, self._origin_port, self._engine, child_channel),
        )
        try:
            try:
                process.start()
                self._process = process
                self.pid = process.pid
            finally:
                child_channel.close()
            self.port = self._receive("ready", _START_TIMEOUT)
            return self
        except BaseException:
            self._cleanup()
            raise

    def is_alive(self) -> bool:
        with self._process_lock:
            process = self._process
            return process is not None and process.is_alive()

    def _receive(self, expected: str, timeout: int):
        channel = self._channel
        if channel is None:
            raise RuntimeError("The desktop capture has not started.")
        if not channel.poll(timeout):
            raise TimeoutError(f"The desktop capture did not report {expected}.")
        try:
            kind, payload = channel.recv()
        except EOFError as exception:
            raise RuntimeError(f"The desktop capture exited before reporting {expected}.") from exception
        if kind == "error":
            raise RuntimeError(f"Desktop capture error: {payload}")
        if kind != expected:
            raise RuntimeError(f"Unexpected desktop capture message: {kind}")
        return payload

    def finish(self) -> dict[str, int | bool]:
        if self._status is not None:
            return self._status
        channel, process = self._channel, self._process
        if channel is None or process is None:
            raise RuntimeError("The desktop capture has not started.")
        try:
            try:
                channel.send_bytes(b"stop")
            except OSError as exception:
                # The child may already have reported a terminal error before it closed its pipe.
                if not channel.poll():
                    raise RuntimeError("Could not request desktop capture Stop.") from exception
            status = self._receive("stopped", _DRAIN_TIMEOUT + 1)
            process.join(timeout=3)
            if process.exitcode != 0:
                raise RuntimeError(f"Desktop capture exit code: {process.exitcode}")
            self._status = status
            return status
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None
        with self._process_lock:
            process, self._process = self._process, None
        if process is not None:
            process.join(timeout=3)
            if process.is_alive():
                process.terminate()
                process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=2)
            if process.is_alive():
                with self._process_lock:
                    self._process = process
                raise TimeoutError("The desktop capture process did not exit after being killed.")
            process.close()

    def __exit__(self, error_type, _error, _traceback) -> None:
        if error_type is None:
            self.finish()
        else:
            self._cleanup()
