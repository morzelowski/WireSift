"""Own a Rust same-device HTTP capture session for a desktop window over private stdio."""

from contextlib import closing
from datetime import datetime, timezone
import errno
from functools import partial
import json
from pathlib import Path
import sys
from time import monotonic, sleep
from uuid import uuid4

from .ca_store import ca_directory, ensure_ca
from .capture import CaptureSession, CaptureStatus, HttpListenerConfig
from .desktop_project import (
    _history, _history_request, _history_selectors, _id, _message_chunk, _message_head, _passphrase,
    _reply_frame, _resources, _scope_only, _selected_exchange,
)
from .diagnostics import DiagnosticDetail, DiagnosticRecord, Event, _utc_text, capture_event_counts
from .listener_settings import HTTP_LISTENER_LIMIT, listener_endpoints, listener_network_settings
from .native_proxy import NativeProxyUnavailable
from .project import (
    ENCRYPTED_PROJECT_SUFFIX, PROJECT_ERRORS, DiagnosticSaveUnconfirmed, Project, ProjectBusyError, ProjectChangedError,
    ProjectEncryptionUnavailable, ProjectUnlockError, closed_project_signature, save_closed_diagnostic,
)

_FRAME_LIMIT = 8192
_HISTORY_FRAME_LIMIT = 32 * 1024
_STOP_TIMEOUT = 4
_FINAL_DIAGNOSTIC_LIMIT = 64


class _CaptureDiagnostics:
    """Best-effort operational events for one validated capture session."""

    def __init__(self, capture: CaptureSession) -> None:
        self._capture = capture
        self._session = str(uuid4())
        self._counts: dict[Event, int] = {}

    def record(self, event: Event, count: int = 1, detail: DiagnosticDetail | None = None) -> None:
        try:
            self._capture.record_diagnostic(self._new_record(event, count, detail))
        except (OSError, ValueError):
            pass

    def _new_record(self, event: Event, count: int = 1, detail: DiagnosticDetail | None = None) -> DiagnosticRecord:
        return DiagnosticRecord(_utc_text(datetime.now(timezone.utc)), event, self._session, count, detail)

    def record_bind_failure(
        self, path: Path, password: str | None, error: OSError,
        approved_signature: tuple[int, int, int, int, int],
    ) -> str | None:
        # A listener may fail before the project writer accepts any queued events.
        underlying = error.__cause__ if isinstance(error.__cause__, OSError) else error
        reason = {
            errno.EADDRINUSE: "address_in_use",
            errno.EADDRNOTAVAIL: "address_unavailable",
            errno.EACCES: "permission_denied",
        }.get(underlying.errno, "bind_failed")
        try:
            settled = save_closed_diagnostic(
                path,
                DiagnosticRecord(
                    _utc_text(datetime.now(timezone.utc)), Event.PROXY_BIND_FAILED,
                    self._session, detail=DiagnosticDetail(
                        code="proxy_bind_failed", stage="listener_bind", reason=reason),
                ), approved_signature=approved_signature, password=password,
            )
            return ":".join(map(str, settled))
        except (ProjectChangedError, DiagnosticSaveUnconfirmed):
            raise
        except PROJECT_ERRORS:
            return None

    def collect(self, status: CaptureStatus, *, stopped: bool = False) -> list[DiagnosticRecord]:
        details_records: list[DiagnosticRecord] = []
        details, dropped = self._capture.drain_failure_details()
        for item in details:
            try:
                event = Event(item["code"])
                if event not in (Event.PROXY_NETWORK_FAILED, Event.TLS_VERIFICATION_FAILED):
                    continue
                detail = DiagnosticDetail(item["code"], item["stage"], item["host"], item["reason"])
                details_records.append(self._new_record(event, detail=detail))
            except (KeyError, TypeError, ValueError):
                dropped += 1
        counters: list[DiagnosticRecord] = []
        for event, total in capture_event_counts(status):
            if event in (Event.PROXY_NETWORK_FAILED, Event.TLS_VERIFICATION_FAILED):
                continue
            recorded = self._counts.get(event, 0)
            if total > recorded:
                counters.append(self._new_record(event, total - recorded))
                self._counts[event] = total
        if stopped:
            without_summary = _FINAL_DIAGNOSTIC_LIMIT - len(counters) - 1
            if dropped or len(details_records) > without_summary:
                detail_limit = without_summary - 1
                omitted = max(0, len(details_records) - detail_limit)
                dropped += omitted
                details_records = details_records[-detail_limit:] if detail_limit else []
        records = details_records
        if dropped:
            records.append(self._new_record(Event.DIAGNOSTIC_DETAILS_DROPPED, count=dropped))
        records.extend(counters)
        if stopped:
            records.append(self._new_record(Event.CAPTURE_STOPPED))
        return records

    def observe(self, status: CaptureStatus) -> None:
        for record in self.collect(status):
            try:
                self._capture.record_diagnostic(record)
            except (OSError, ValueError):
                pass


def _read_frame() -> dict | None:
    line = sys.stdin.buffer.readline(_HISTORY_FRAME_LIMIT + 1)
    if not line:
        return None
    if len(line) > _HISTORY_FRAME_LIMIT or not line.endswith(b"\n"):
        raise ValueError("Invalid capture command framing")
    command = json.loads(line)
    if not isinstance(command, dict) or (len(line) > _FRAME_LIMIT and command.get("action") != "history"):
        raise ValueError("Invalid capture command")
    return command


def _reply(**fields) -> None:
    sys.stdout.buffer.write(_reply_frame(fields))
    sys.stdout.buffer.flush()


def _error(code: str) -> None:
    _reply(ok=False, error=code)


def _status(state: CaptureStatus, addresses: tuple[str, ...], *, stopped: bool = False) -> dict:
    status = {
        "state": "stopped" if stopped else "running", "address": addresses[0],
        "saved": state.saved, "skipped": state.skipped, "failed": state.failed,
        "writerFailed": state.writer_failed, "diagnosticDrops": state.diagnostic_drops,
    }
    if len(addresses) > 1:
        status["addresses"] = addresses
    return status


def _stop(session: CaptureSession, diagnostics: _CaptureDiagnostics | None = None) -> bool:
    if diagnostics is not None:
        diagnostics.observe(session.status)
    session.stop(on_listeners_stopped=(lambda: diagnostics.collect(session.status, stopped=True)) if diagnostics else None)
    deadline = monotonic() + _STOP_TIMEOUT
    while not (session.stopped or session.stop_failed) and monotonic() < deadline:
        sleep(0.02)
    stopped = session.stopped
    return stopped


def _capture_listeners(fields: dict) -> tuple[HttpListenerConfig, ...]:
    """Validate the public listener fields before any project or socket access."""
    additional = fields.get("additionalListeners", ())
    if "additionalListeners" in fields and (
        not isinstance(additional, list) or not 1 <= len(additional) < HTTP_LISTENER_LIMIT
    ):
        raise ValueError("Invalid additional capture listeners")
    endpoints = listener_endpoints([{"bindHost": fields.get("bindHost"), "port": fields.get("port")}, *additional])
    return tuple(HttpListenerConfig(port=port, bind_host=host, same_device_bind=True) for host, port in endpoints)


def _start_details(command: dict) -> tuple[Path, str, tuple[HttpListenerConfig, ...], str | None]:
    raw_path, stamp = command.get("_projectPath"), command.get("_projectStamp")
    if (command.keys() - {"action", "bindHost", "port", "additionalListeners", "_projectPath", "_projectStamp", "_passphrase"}
            or command.get("action") != "captureStart"
            or not isinstance(raw_path, str) or "\0" in raw_path
            or not isinstance(stamp, str) or not 1 <= len(stamp) <= 160):
        raise ValueError("Invalid capture settings")
    listeners = _capture_listeners(command)
    path = Path(raw_path)
    if not path.is_absolute() or path.suffix.casefold() not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
        raise ValueError("Invalid project path")
    encrypted = path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX
    if not encrypted and "_passphrase" in command:
        raise ValueError("Unexpected capture credential")
    password = _passphrase(command.pop("_passphrase", None)) if encrypted else None
    return path, stamp, listeners, password


def main() -> None:
    if len(sys.argv) != 1:
        _error("invalid_request")
        return
    session = None
    diagnostics = None
    started = False
    try:
        try:
            command = _read_frame()
            if command is None:
                return
            selected, expected_stamp, listeners, password = _start_details(command)
        except ProjectUnlockError:
            raise
        except (ValueError, RecursionError):
            _error("invalid_request")
            return
        path = selected.resolve(strict=True)
        signature = closed_project_signature(path)
        if ":".join(map(str, signature)) != expected_stamp or path.suffix.casefold() != selected.suffix.casefold():
            raise ProjectChangedError("The capture project changed")
        # The renderer sends listener controls only; the approved project determines the network route.
        with closing(Project(path, create=False, read_only=True, password=password)) as project:
            network = listener_network_settings(project.listener_settings())
        if closed_project_signature(path) != signature:
            raise ProjectChangedError("The capture project changed")
        ca_path = None
        if network.tls_inspection:
            ensure_ca()
            ca_path = ca_directory()
        listener = listeners[0]
        session = CaptureSession(
            path, None, bind_host=listener.bind_host, port=listener.port, additional_http_listeners=listeners[1:],
            http_engine="rust", password=password, project_signature=signature, same_device_bind=True,
            desktop_proxy=True, network=network, ca_directory=ca_path,
        )
        diagnostics = _CaptureDiagnostics(session)
        try:
            session.start()
        except (ProjectBusyError, ProjectChangedError, ProjectEncryptionUnavailable, ProjectUnlockError):
            raise
        except PROJECT_ERRORS as error:
            status = session.status
            if isinstance(error, OSError) and not status.writer_failed:
                deadline = monotonic() + _STOP_TIMEOUT
                while not session.stopped and monotonic() < deadline:
                    sleep(0.02)
                if session.stopped:
                    stamp = diagnostics.record_bind_failure(path, password, error, signature)
                    if stamp is not None:
                        _reply(ok=False, error="capture_start_failed", _projectStamp=stamp)
                        return
            raise
        finally:
            password = None
        started = True
        diagnostics.record(Event.PROXY_STARTED)
        addresses = tuple(
            f"[{config.bind_host}]:{port}" if ":" in config.bind_host else f"{config.bind_host}:{port}"
            for config, port in zip(listeners, session.ports, strict=True)
        )
        _reply(ok=True, capture=_status(session.status, addresses))
        _serve_running(session, addresses, path, diagnostics)
    except (NativeProxyUnavailable, ImportError):
        _error("capture_unavailable")
    except ProjectBusyError:
        _error("project_busy")
    except (FileNotFoundError, ProjectChangedError):
        _error("project_changed")
    except ProjectUnlockError:
        _error("unlock_failed")
    except DiagnosticSaveUnconfirmed:
        _error("capture_unconfirmed")
    except ProjectEncryptionUnavailable:
        _error("encryption_unavailable")
    except BrokenPipeError:
        pass
    except PROJECT_ERRORS:
        _error("capture_start_failed")
    finally:
        if session is not None and not session.stopped:
            _stop(session, diagnostics if started else None)


def _read_capture_project(session: CaptureSession, path: Path, command: dict) -> dict:
    try:
        if command["action"] == "history" and command.keys() <= {
            "action", "query", "before", "after", "through", "scopeOnly", "statusClass", "bookmarkedOnly", "source",
        }:
            query, before, after, through = _history_request(command)
            status_class, bookmarked_only, source = _history_selectors(command)
            operation = partial(
                _history, path=path, query=query, before=before, after=after, through=through,
                scope_only=_scope_only(command),
                status_class=status_class, bookmarked_only=bookmarked_only, source=source,
            )
        elif command["action"] == "message" and command.keys() == {"action", "id"}:
            operation = partial(_selected_exchange, exchange_id=_id(command["id"]))
        elif command["action"] == "messageHead" and command.keys() == {"action", "id", "side"}:
            side = command["side"]
            if side not in ("request", "response"):
                raise ValueError("Invalid message side")
            operation = partial(_message_head, exchange_id=_id(command["id"]), side=side)
        elif command["action"] == "messageChunk" and command.keys() == {"action", "id", "side", "offset", "limit"}:
            side, offset, limit = command["side"], command["offset"], command["limit"]
            if (side not in ("request", "response") or type(offset) is not int or not 0 <= offset <= 2**53 - 1
                    or type(limit) is not int or not 1 <= limit <= 32 * 1024):
                raise ValueError("Invalid message chunk")
            operation = partial(_message_chunk, exchange_id=_id(command["id"]), side=side,
                                offset=offset, limit=limit)
        elif command["action"] == "resources" and command.keys() <= {"action", "before", "scopeOnly"}:
            _, before, _, _ = _history_request(command)
            operation = partial(_resources, path=path, before=before, scope_only=_scope_only(command))
        elif command == {"action": "workbenchLoad"}:
            operation = lambda project: {"ok": True, "snapshot": project.workbench_snapshot()}
        elif command.get("action") == "replayPrepare" and command.keys() == {"action", "id"}:
            exchange_id = _id(command["id"])

            def operation(project: Project) -> dict:
                if project.get_exchange_preview(exchange_id) is None:
                    return {"ok": False, "error": "not_found"}
                return {"ok": True, "id": str(exchange_id), "settings": project.listener_settings()}
        elif command == {"action": "diagnostics"}:
            from .desktop_project import project_diagnostics
            operation = project_diagnostics
        else:
            raise ValueError("Invalid capture read request")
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


def _serve_running(session: CaptureSession, addresses: tuple[str, ...], path: Path, diagnostics: _CaptureDiagnostics) -> None:
    while True:
        try:
            command = _read_frame()
        except (ValueError, RecursionError):
            _error("invalid_request")
            return
        if command is None:
            return
        if command == {"action": "captureStatus"}:
            status = session.status
            diagnostics.observe(status)
            _reply(ok=True, capture=_status(status, addresses))
        elif command.get("action") in ("history", "message", "messageHead", "messageChunk", "resources", "workbenchLoad", "replayPrepare", "diagnostics"):
            if command["action"] == "diagnostics":
                diagnostics.observe(session.status)
            reply = _read_capture_project(session, path, command)
            _reply(**reply)
            if reply.get("error") == "project_changed":
                return
        elif command == {"action": "captureStop"}:
            if _stop(session, diagnostics):
                settled = session.settled_signature
                if settled is None:
                    _error("capture_unconfirmed")
                else:
                    _reply(ok=True, capture=_status(session.status, addresses, stopped=True),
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
