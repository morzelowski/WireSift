"""Connect the read-only MCP service to a bundled native approval window."""

from contextlib import suppress
import json
import os
import queue
from pathlib import Path
import subprocess
import sys
import threading

from .l10n import MESSAGES, load_language
from .mcp_history import ProjectHistoryReader
from .mcp_stdio import HistoryServer, Stdio, _error
from .project import PROJECT_ERRORS, ProjectChangedError, ProjectFormatError
from .project_cipher import ProjectEncryptionUnavailable, ProjectUnlockError

_PRIVATE_FRAME_LIMIT = 16_384
_POLL_INTERVAL = 0.05
_LABELS = (
    "mcp_approval_title", "mcp_approval_scope", "mcp_client_reported", "mcp_client_unknown",
    "mcp_choose_project", "mcp_deny", "mcp_allow", "mcp_sharing_title", "mcp_sharing_status",
    "mcp_shared_project", "mcp_stop_sharing", "project_open", "encrypted_unlock",
    "encrypted_password", "encrypted_unlock_action", "encrypted_unlock_failed",
    "encrypted_unavailable", "project", "project_invalid", "project_error",
)


def _write_frame(stream, message):
    frame = json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(frame) > _PRIVATE_FRAME_LIMIT:
        raise ValueError("Invalid native approval frame")
    stream.write(frame)
    stream.flush()


class _NativePeer:
    """Keep anonymous pipe reads cancellable on Windows and POSIX."""

    def __init__(self, launcher):
        self.process = subprocess.Popen(
            launcher, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={key: value for key, value in os.environ.items()
                 if not key.startswith(("DYLD_", "PYTHON", "_PYI_"))},
        )
        self.closed = threading.Event()
        self.frames = queue.Queue(maxsize=1)
        self.thread = threading.Thread(target=self._receive, daemon=True, name="WireSift native consent")
        self.thread.start()

    def _receive(self):
        try:
            while True:
                frame = self.process.stdout.readline(_PRIVATE_FRAME_LIMIT + 1)
                if len(frame) > _PRIVATE_FRAME_LIMIT or not frame.endswith(b"\n"):
                    return
                self.frames.put_nowait(json.loads(frame))
        except (OSError, ValueError, RecursionError, queue.Full):
            pass
        finally:
            self.closed.set()

    def read(self, interrupted):
        while not interrupted() and not self.closed.is_set():
            try:
                return self.frames.get(timeout=_POLL_INTERVAL)
            except queue.Empty:
                continue
        return None

    def write(self, payload):
        _write_frame(self.process.stdin, payload)

    def close(self):
        with suppress(OSError):
            self.process.stdin.close()
        if self.process.poll() is None:
            with suppress(OSError):
                self.process.terminate()
        try:
            self.process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            with suppress(OSError):
                self.process.kill()
            self.process.wait()
        self.thread.join(timeout=1)
        # A blocked read owns the buffered stream lock. The short-lived bundled
        # peer normally closes its pipe on exit, which releases the reader first.
        if not self.thread.is_alive():
            with suppress(OSError):
                self.process.stdout.close()


class DesktopApproval:
    def __init__(self, launcher, identify):
        self._launcher = launcher
        self._identify = identify
        self._peer = None

    def approve(self, name, interrupted):
        if interrupted():
            return None
        messages = MESSAGES[load_language()]
        display_name = "".join(character for character in (name or "")[:80] if character.isprintable()).strip()
        if display_name and len(name) > 80:
            display_name += "…"

        peer = None
        reader = None
        ready = False
        try:
            peer = _NativePeer(self._launcher)
            peer.write({
                "client": display_name or messages.get("mcp_client_unknown", MESSAGES["en"]["mcp_client_unknown"]),
                "labels": {key: messages.get(key, MESSAGES["en"][key]) for key in _LABELS},
            })
            selection = peer.read(interrupted)
            if not isinstance(selection, dict) or set(selection) - {"path", "identity", "password"}:
                return None
            path, password = selection.get("path"), selection.pop("password", None)
            identity = selection.get("identity")
            if (not isinstance(path, str) or not Path(path).is_absolute() or Path(path).suffix.lower()
                    not in (".wiresift", ".wiresiftx") or interrupted()
                    or not isinstance(identity, list) or len(identity) != 2 or not all(isinstance(part, str) for part in identity)
                    or (password is not None and not isinstance(password, str))):
                return None
            selected = Path(path)
            try:
                if self._identify(selected) != identity:
                    raise ProjectChangedError("The selected project changed before approval")
                reader = ProjectHistoryReader(selected, password=password, prefer_closed_snapshot=True)
                if self._identify(selected) != identity:
                    raise ProjectChangedError("The selected project changed while opening it")
            except ProjectEncryptionUnavailable:
                error = "encrypted_unavailable"
            except ProjectUnlockError:
                error = "encrypted_unlock_failed"
            except ProjectFormatError:
                error = "project_invalid"
            except PROJECT_ERRORS:
                error = "project_error"
            else:
                error = None
            finally:
                password = None
            if error is not None:
                peer.write({"error": error})
                peer.read(interrupted)
                return None
            peer.write({"approved": True})
            response = peer.read(interrupted)
            if (not isinstance(response, dict) or set(response) != {"sharing"}
                    or response["sharing"] is not True or interrupted() or peer.closed.is_set()):
                return None
            self._peer = peer
            ready = True
            return reader
        except (OSError, ValueError):
            return None
        finally:
            if not ready:
                try:
                    if reader is not None:
                        reader.close()
                finally:
                    if peer is not None:
                        peer.close()

    def lost(self):
        return self._peer is not None and (self._peer.closed.is_set() or not self._peer.frames.empty())

    def dismiss(self):
        peer, self._peer = self._peer, None
        if peer is not None:
            peer.close()


def run_stdio(launcher, identify):
    if sys.stdin is None or sys.stdout is None:
        return 1
    transport = Stdio(sys.stdin.fileno(), sys.stdout.fileno())
    approval = DesktopApproval(launcher, identify)
    server = HistoryServer(approval.approve, approval.dismiss)

    def closed():
        if approval.lost():
            transport.closed.set()
        return transport.closed.is_set()

    try:
        while not closed():
            server.reconcile_approval()
            try:
                request = transport.requests.get(timeout=_POLL_INTERVAL)
            except queue.Empty:
                continue

            def interrupted():
                return closed() or request.cancelled.is_set()

            try:
                reply = server.respond(request, interrupted)
            except Exception:
                reply = _error(request.id, -32603, "WireSift could not process the request")
            if not closed():
                transport.send(request, reply)
    finally:
        transport.closed.set()
        server.close()
        approval.dismiss()
    return 0
