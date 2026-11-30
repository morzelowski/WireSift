"""Exercise the desktop diagnostic report for a synthetic local TLS failure."""

import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from tests.gui_smoke import Desktop, REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, SyntheticOrigin, run_phase
from tests.tls_fixture import local_tls_material, serve_tls_origin
from wiresift.diagnostics import Event
from wiresift.l10n import number

AUTH_MARKER = "wiresift-opaque-test-credential"
EXPECTED_FAILURES = 2


def reject_local_requests(port: int, origin: str):
    for _ in range(EXPECTED_FAILURES):
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request(
                "POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY,
                {"Content-Type": "application/json", "Authorization": f"Bearer {AUTH_MARKER}"},
            )
            with client.getresponse() as response:
                assert response.status == 502
                assert not response.read(), "The gateway rejection contained response data"


def diagnostics_window(desktop: Desktop):
    app = desktop.app
    app._support_menu.invoke(0)
    window = app._diagnostic_window
    assert window is not None, "The Support menu did not create its diagnostics window"
    desktop.until(window.window.winfo_viewable, "diagnostics window from the Support menu")
    return window


def preview(window):
    tree = window.history
    return [
        {column: tree.set(item, column) for column in tree.cget("columns")}
        for item in tree.get_children()
    ]


def export_visible(desktop: Desktop, window, path: Path):
    with patch("wiresift.diagnostic_ui.filedialog.asksaveasfilename", return_value=str(path)):
        window.export_button.invoke()
    desktop.until(path.is_file, "diagnostics JSON from the preview's export button")
    assert window._message.cget("text") == desktop.app.tr("diag_exported")
    text = path.read_text(encoding="utf-8")
    report = json.loads(text)
    assert set(report) == {"format", "version", "events"}
    assert report["format"] == "wiresift-diagnostics"
    assert report["version"] == 1
    assert all(set(record) == {"time_utc", "severity", "module", "event", "session", "count"} for record in report["events"])
    return text, report["events"]


def record_diagnostics(path: Path):
    with tempfile.TemporaryDirectory(prefix="wiresift-private-identity-") as directory:
        material = local_tls_material(Path(directory))
        with closing(Desktop()) as desktop, serve_tls_origin(material, SyntheticOrigin) as origin:
            app = desktop.app
            with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
                app._new_button.invoke()
            app.origin.set(origin)
            desktop.until(app._tls_options.winfo_viewable, "visible HTTPS settings")
            app.start_button.invoke()
            desktop.until(lambda: app.bound_port is not None, "local proxy for the untrusted TLS fixture")
            with ThreadPoolExecutor(max_workers=1) as clients:
                requests = clients.submit(reject_local_requests, app.bound_port, origin)
                desktop.until(requests.done, "two HTTP 502 responses from local TLS verification")
                requests.result()
            desktop.until(
                lambda: app._status.tls_failed == EXPECTED_FAILURES and app._notice_label.winfo_viewable(),
                "localized TLS diagnosis in the main window",
            )
            assert app._notice_label.cget("text") == app.tr("tls_verify_error")
            assert app._tls_counts.cget("text") == app.tr("tls_count", count=number(app.language, EXPECTED_FAILURES))
            assert not app.history.get_children(), "Rejected traffic appeared in HTTP history"
            app.start_button.invoke()
            desktop.until(lambda: app.bound_port is None, "capture stop and final diagnostic record")

            window = diagnostics_window(desktop)
            before_filter = preview(window)
            assert {row["severity"] for row in before_filter} == {app.tr("diag_info"), app.tr("diag_warning")}
            window.severity.set(app.tr("diag_warning"))
            window.severity.event_generate("<<ComboboxSelected>>")
            desktop.until(
                lambda: preview(window) and all(row["severity"] == app.tr("diag_warning") for row in preview(window)),
                "warning-only diagnostics preview",
            )
            warning_rows = preview(window)
            assert sum(int(row["count"]) for row in warning_rows) == EXPECTED_FAILURES
            assert {row["event"] for row in warning_rows} == {app.tr("diag_event_tls_verification_failed")}
            sessions = {row["session"] for row in before_filter}
            assert len(sessions) == 1
            (session,) = sessions
            assert str(UUID(session)) == session
            text, events = export_visible(desktop, window, path.with_suffix(".warnings.json"))
            assert [(event["time_utc"], event["count"]) for event in events] == [
                (row["time"], int(row["count"])) for row in warning_rows
            ]
            assert {event["event"] for event in events} == {Event.TLS_VERIFICATION_FAILED}
            assert {event["session"] for event in events} == {session}
            assert {event["severity"] for event in events} == {"warning"}
            assert {event["module"] for event in events} == {"tls"}

            private_markers = (
                AUTH_MARKER, REQUEST_PATH, "wire-check-request", "wire-check-response", RESPONSE_BODY.decode(),
                origin, str(path), path.name, str(material.key_pem), material.key_pem.name, "PRIVATE KEY",
            )
            for marker in private_markers:
                assert marker not in text and json.dumps(marker)[1:-1] not in text, "Private fixture data leaked into the report"

    print("Observed two local TLS failures, inspected their diagnostics, and exported the warning preview without private data.")


def reopen_diagnostics(path: Path):
    previous = json.loads(path.with_suffix(".warnings.json").read_text(encoding="utf-8"))["events"]
    with closing(Desktop()) as desktop:
        assert desktop.app._project is None, "The support log should be accessible from the initial workspace"
        window = diagnostics_window(desktop)
        _, all_events = export_visible(desktop, window, path.with_suffix(".reopened.json"))
        assert [event for event in all_events if event["severity"] == "warning"] == previous
        assert all_events[0]["event"] == Event.CAPTURE_STOPPED
        assert all_events[-1]["event"] == Event.PROXY_STARTED
        assert len(all_events) == len(previous) + 2
        assert all_events[0]["count"] == all_events[-1]["count"] == 1
        assert {event["session"] for event in all_events} == {event["session"] for event in previous}

    print("Reopened the same persisted diagnostics from the Support menu in a fresh desktop process.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_diagnostics, "reopen": reopen_diagnostics}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-diagnostics-gui-") as directory:
        project = Path(directory) / "private-project-marker.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_diagnostics_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )


if __name__ == "__main__":
    main()
