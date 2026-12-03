"""Private, deadline-bounded capture helper transport for the Linux desktop."""

from __future__ import annotations

import json
import os
import selectors
import subprocess
from threading import Event
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .capture import HttpListenerConfig

LIVE_READ_ACTIONS = frozenset({"history", "message", "messageHead", "messageChunk", "resources", "workbenchLoad", "replayPrepare", "diagnostics"})
HISTORY_COMMAND_LIMIT = 32 * 1024

_FRAME_LIMIT = 8192
_LIVE_READ_REPLY_LIMIT = 512 * 1024
_WORKSPACE_REPLY_LIMIT = 9 * 1024 * 1024
_GRACEFUL_CLOSE_SECONDS = 5


class CaptureClient:
    """Own one child and one request at a time on the host's worker thread."""

    def __init__(self, arguments: tuple[str, ...], *, listeners: tuple[HttpListenerConfig, ...] = ()) -> None:
        self._arguments = arguments
        self._process: subprocess.Popen | None = None
        self._closing = Event()
        self.listeners = listeners
        self.bound_addresses: tuple[str, ...] = ()
        self.inspect_tls = False

    @property
    def alive(self) -> bool:
        process = self._process
        return process is not None and process.poll() is None

    def request_close(self) -> None:
        self._closing.set()

    def exchange(self, fields: dict, *, timeout: float = 8.0) -> dict:
        action = fields["action"]
        frame = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(frame) > (HISTORY_COMMAND_LIMIT if action == "history" else _FRAME_LIMIT):
            raise ValueError("Invalid capture request frame")
        deadline = time.monotonic() + timeout
        if self._closing.is_set():
            raise OSError("Capture helper is closing")
        if action == "captureStart" and self._process is None:
            self._process = subprocess.Popen(
                self._arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, bufsize=0,
            )
            os.set_blocking(self._process.stdin.fileno(), False)
            os.set_blocking(self._process.stdout.fileno(), False)
        if not self.alive or self._process.stdin.closed or self._process.stdout.closed:
            raise OSError("Capture helper is unavailable")
        self._write(self._process.stdin.fileno(), frame, deadline)
        reply_limit = (_WORKSPACE_REPLY_LIMIT if action == "workbenchLoad" else
                       _LIVE_READ_REPLY_LIMIT if action in LIVE_READ_ACTIONS else _FRAME_LIMIT)
        return self._read(self._process.stdout.fileno(), deadline, reply_limit)

    @staticmethod
    def _wait(selector: selectors.BaseSelector, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not selector.select(remaining):
            raise TimeoutError("Capture helper is unavailable")

    @classmethod
    def _write(cls, fd: int, frame: bytes, deadline: float) -> None:
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_WRITE)
            data = memoryview(frame)
            while data:
                cls._wait(selector, deadline)
                try:
                    written = os.write(fd, data)
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise OSError("Capture helper is unavailable")
                data = data[written:]

    @classmethod
    def _read(cls, fd: int, deadline: float, limit: int) -> dict:
        data = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            while len(data) < limit:
                cls._wait(selector, deadline)
                try:
                    chunk = os.read(fd, limit - len(data))
                except BlockingIOError:
                    continue
                if not chunk:
                    raise OSError("Capture helper is unavailable")
                data.extend(chunk)
                if b"\n" in chunk:
                    if data[-1:] != b"\n" or data.count(b"\n") != 1:
                        break
                    result = json.loads(data)
                    if isinstance(result, dict) and type(result.get("ok")) is bool:
                        return result
                    break
        raise ValueError("Invalid capture reply frame")

    @classmethod
    def _discard_replies(cls, fd: int, deadline: float) -> None:
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            while True:
                cls._wait(selector, deadline)
                try:
                    if not os.read(fd, _FRAME_LIMIT):
                        return
                except BlockingIOError:
                    continue

    def close(self) -> bool:
        """Send EOF, allow the accepted write to drain, and reap a stalled helper."""
        self.request_close()
        process = self._process
        if process is None:
            return True
        first_close = not process.stdin.closed
        process.stdin.close()
        deadline = time.monotonic() + (_GRACEFUL_CLOSE_SECONDS if first_close else 0)
        try:
            if first_close and process.poll() is None:
                # The child may be waiting to finish an abandoned read reply before handling EOF.
                self._discard_replies(process.stdout.fileno(), deadline)
            orderly = process.wait(timeout=max(0.0, deadline - time.monotonic())) == 0
        except (OSError, subprocess.TimeoutExpired):
            orderly = False
            try:
                process.kill()
                process.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass
        process.stdout.close()
        if process.poll() is not None:
            self._process = None
        return orderly
