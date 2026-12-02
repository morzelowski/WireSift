"""Own one Rust loopback HTTP capture for a desktop window over private stdio."""

from functools import partial
import json
from pathlib import Path
import sys
from time import monotonic, sleep

from .capture import CaptureSession
from .desktop_project import _history, _history_request, _id, _passphrase, _reply_frame, _selected_exchange
from .native_proxy import NativeProxyUnavailable
from .project import (
    ENCRYPTED_PROJECT_SUFFIX, PROJECT_ERRORS, ProjectBusyError, ProjectChangedError,
    ProjectEncryptionUnavailable, ProjectUnlockError, closed_project_signature,
)

_FRAME_LIMIT = 8192
_STOP_TIMEOUT = 4
_LOOPBACK = ("127.0.0.1", "::1")


def _read_frame() -> dict | None:
    line = sys.stdin.buffer.readline(_FRAME_LIMIT + 1)
    if not line:
        return None
    if len(line) > _FRAME_LIMIT or not line.endswith(b"\n"):
        raise ValueError("Invalid capture command framing")
    command = json.loads(line)
    if not isinstance(command, dict):
        raise ValueError("Invalid capture command")
    return command


def _reply(**fields) -> None:
    sys.stdout.buffer.write(_reply_frame(fields))
    sys.stdout.buffer.flush()


def _error(code: str) -> None:
    _reply(ok=False, error=code)


def _status(session: CaptureSession, address: str, *, stopped: bool = False) -> dict:
    state = session.status
    return {
        "state": "stopped" if stopped else "running", "address": address,
        "saved": state.saved, "skipped": state.skipped, "failed": state.failed,
        "writerFailed": state.writer_failed,
    }


def _stop(session: CaptureSession) -> bool:
    session.stop()
    deadline = monotonic() + _STOP_TIMEOUT
    while not (session.stopped or session.stop_failed) and monotonic() < deadline:
        sleep(0.02)
    return session.stopped


def _start_details(command: dict) -> tuple[Path, str, str, int, str | None]:
    raw_path, stamp = command.get("_projectPath"), command.get("_projectStamp")
    if (command.keys() - {"action", "bindHost", "port", "_projectPath", "_projectStamp", "_passphrase"}
            or command.get("action") != "captureStart"
            or command.get("bindHost") not in _LOOPBACK
            or type(command.get("port")) is not int or not 0 <= command["port"] <= 65535
            or not isinstance(raw_path, str) or "\0" in raw_path
            or not isinstance(stamp, str) or not 1 <= len(stamp) <= 160):
        raise ValueError("Invalid capture settings")
    path = Path(raw_path)
    if not path.is_absolute() or path.suffix.casefold() not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        raise ValueError("Invalid project path")
    encrypted = path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        raise ValueError("Unexpected capture credential")
    password = _passphrase(command.pop("_passphrase", None)) if encrypted else None
    return path, stamp, command["bindHost"], command["port"], password


def main() -> None:
    if len(sys.argv) != 1:
        _error("invalid_request")
        return
    session = None
    try:
        try:
            command = _read_frame()
            if command is None:
                return
            selected, expected_stamp, host, port, password = _start_details(command)
        except ProjectUnlockError:
            raise
        except (ValueError, RecursionError):
            _error("invalid_request")
            return
        path = selected.resolve(strict=True)
        signature = closed_project_signature(path)
        if ":".join(map(str, signature)) != expected_stamp or path.suffix.casefold() != selected.suffix.casefold():
            raise ProjectChangedError("The capture project changed")
        session = CaptureSession(
            path, None, bind_host=host, port=port, http_engine="rust", password=password, project_signature=signature,
        )
        del password
        actual_port = session.start()
        address = f"[{host}]:{actual_port}" if host == "::1" else f"{host}:{actual_port}"
        _reply(ok=True, capture=_status(session, address))
        _serve_running(session, address, path)
    except NativeProxyUnavailable:
        _error("capture_unavailable")
    except ProjectBusyError:
        _error("project_busy")
    except (FileNotFoundError, ProjectChangedError):
        _error("project_changed")
    except ProjectUnlockError:
        _error("unlock_failed")
    except ProjectEncryptionUnavailable:
        _error("encryption_unavailable")
    except BrokenPipeError:
        pass
    except PROJECT_ERRORS:
        _error("capture_start_failed")
    finally:
        if session is not None and not session.stopped:
            _stop(session)


def _read_capture_project(session: CaptureSession, path: Path, command: dict) -> dict:
    try:
        if command["action"] == "history" and command.keys() <= {"action", "query", "before"}:
            query, before = _history_request(command)
            operation = partial(_history, path=path, query=query, before=before)
        elif command["action"] == "message" and command.keys() == {"action", "id"}:
            operation = partial(_selected_exchange, exchange_id=_id(command["id"]))
        else:
            raise ValueError("Invalid capture history request")
    except ValueError:
        return {"ok": False, "error": "invalid_request"}

    try:
        return session.read_project_snapshot(operation)
    except ProjectChangedError:
        return {"ok": False, "error": "project_changed"}
    except ProjectBusyError:
        return {"ok": False, "error": "busy"}
    except (*PROJECT_ERRORS, TypeError, RecursionError, OverflowError):
        return {"ok": False, "error": "project_read_failed"}


def _serve_running(session: CaptureSession, address: str, path: Path) -> None:
    while True:
        try:
            command = _read_frame()
        except (ValueError, RecursionError):
            _error("invalid_request")
            return
        if command is None:
            return
        if command == {"action": "captureStatus"}:
            _reply(ok=True, capture=_status(session, address))
        elif command.get("action") in ("history", "message"):
            reply = _read_capture_project(session, path, command)
            _reply(**reply)
            if reply.get("error") == "project_changed":
                return
        elif command == {"action": "captureStop"}:
            if _stop(session):
                settled = session.settled_signature
                if settled is None:
                    _error("capture_unconfirmed")
                else:
                    _reply(ok=True, capture=_status(session, address, stopped=True),
                           _projectStamp=":".join(map(str, settled)))
                return
            if not session.stop_failed:
                _error("capture_unconfirmed")
                return
            _error("capture_stop_failed")
        else:
            _error("invalid_request")
            return


if __name__ == "__main__":
    main()
