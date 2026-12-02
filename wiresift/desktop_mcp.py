"""Connect the installed HTML desktop to the read-only MCP service."""

from contextlib import suppress
import json
import os
import queue
from pathlib import Path
from select import select
import subprocess
import sys

from .l10n import MESSAGES, load_language
from .mcp_history import ProjectHistoryReader
from .mcp_stdio import HistoryServer, Stdio, _error
from .project import PROJECT_ERRORS, ProjectChangedError, ProjectFormatError, _project_signature
from .project_cipher import ProjectEncryptionUnavailable, ProjectUnlockError

_PRIVATE_FRAME_LIMIT = 16_384
_POLL_INTERVAL = 0.05
_LABELS = (
    "mcp_approval_title", "mcp_approval_scope", "mcp_client_reported", "mcp_client_unknown",
    "mcp_choose_project", "mcp_deny", "mcp_allow", "mcp_sharing_title", "mcp_sharing_status",
    "mcp_shared_project", "mcp_stop_sharing", "project_open", "encrypted_unlock",
    "encrypted_password", "encrypted_unlock_action", "encrypted_unlock_failed",
    "encrypted_unavailable", "project_invalid", "project_error",
)


def _write_frame(stream, message):
    frame = json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(frame) > _PRIVATE_FRAME_LIMIT:
        raise ValueError("Invalid native approval frame")
    stream.write(frame)
    stream.flush()


def _read_frame(stream, interrupted):
    frame = bytearray()
    fd = stream.fileno()
    while not interrupted() and len(frame) < _PRIVATE_FRAME_LIMIT:
        if not select([fd], [], [], _POLL_INTERVAL)[0]:
            continue
        chunk = os.read(fd, _PRIVATE_FRAME_LIMIT - len(frame))
        if not chunk:
            break
        frame.extend(chunk)
        if frame.endswith(b"\n"):
            return json.loads(frame)
    return None


class DesktopApproval:
    def __init__(self, launcher):
        self._launcher = launcher
        self._process = None

    def approve(self, name, interrupted):
        if interrupted():
            return None
        messages = MESSAGES[load_language()]
        display_name = "".join(character for character in (name or "")[:80] if character.isprintable()).strip()
        if display_name and len(name) > 80:
            display_name += "…"

        process = None
        reader = None
        ready = False
        try:
            process = subprocess.Popen(
                self._launcher, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={key: value for key, value in os.environ.items()
                     if not key.startswith(("DYLD_", "PYTHON", "_PYI_"))},
            )
            _write_frame(process.stdin, {
                "client": display_name or messages["mcp_client_unknown"],
                "labels": {key: messages[key] for key in _LABELS},
            })
            selection = _read_frame(process.stdout, interrupted)
            if not isinstance(selection, dict) or set(selection) - {"path", "identity", "password"}:
                return None
            path, password = selection.get("path"), selection.pop("password", None)
            identity = selection.get("identity")
            if (not isinstance(path, str) or not path.startswith("/") or Path(path).suffix.lower()
                    not in (".wiresift", ".wiresiftx") or interrupted()
                    or not isinstance(identity, list) or len(identity) != 2 or not all(isinstance(part, str) for part in identity)
                    or (password is not None and not isinstance(password, str))):
                return None
            selected = Path(path)
            try:
                if list(map(str, _project_signature(selected, follow_symlinks=False)[:2])) != identity:
                    raise ProjectChangedError("The selected project changed before approval")
                reader = ProjectHistoryReader(selected, password=password, prefer_closed_snapshot=True)
                if list(map(str, _project_signature(selected, follow_symlinks=False)[:2])) != identity:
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
                _write_frame(process.stdin, {"error": error})
                _read_frame(process.stdout, interrupted)
                return None
            _write_frame(process.stdin, {"approved": True})
            response = _read_frame(process.stdout, interrupted)
            if (not isinstance(response, dict) or set(response) != {"sharing"}
                    or response["sharing"] is not True or interrupted()):
                return None
            self._process = process
            ready = True
            return reader
        except (OSError, ValueError):
            return None
        finally:
            if not ready:
                if reader is not None:
                    reader.close()
                if process is not None:
                    self._stop(process)

    def lost(self):
        process = self._process
        return process is not None and (
            process.poll() is not None or bool(select([process.stdout], [], [], 0)[0])
        )

    def dismiss(self):
        process, self._process = self._process, None
        if process is not None:
            self._stop(process)

    @staticmethod
    def _stop(process):
        for stream in (process.stdin, process.stdout):
            with suppress(OSError):
                stream.close()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_stdio(launcher):
    if sys.stdin is None or sys.stdout is None:
        return 1
    transport = Stdio(sys.stdin.fileno(), sys.stdout.fileno())
    approval = DesktopApproval(launcher)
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


def main():
    if len(sys.argv) != 1 or not getattr(sys, "frozen", False):
        raise SystemExit(2)
    executable = Path(sys.executable).resolve()
    if executable.parts[-6:] != ("Contents", "Helpers", "WireSiftRuntime.app", "Contents", "MacOS", "WireSift"):
        raise SystemExit(2)
    launcher = executable.parents[4] / "MacOS" / "WireSift"
    raise SystemExit(run_stdio((str(launcher), "--mcp-native-approval")))
