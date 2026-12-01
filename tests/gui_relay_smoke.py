"""Exercise a TCP half-close, bidirectional inspection, and project reopen in Tk."""

import socket
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase


CLIENT_BYTES = b"synthetic relay request\n"
UPSTREAM_BYTES = b"synthetic relay response after client FIN\n"


def receive_until_eof(connection: socket.socket) -> bytes:
    data = bytearray()
    while chunk := connection.recv(4096):
        data.extend(chunk)
    return bytes(data)


def reply_after_client_fin(origin: socket.socket) -> bytes:
    origin.settimeout(5)
    connection, _ = origin.accept()
    with connection:
        connection.settimeout(5)
        received = receive_until_eof(connection)
        connection.sendall(UPSTREAM_BYTES)
        connection.shutdown(socket.SHUT_WR)
        return received


def send_then_half_close(port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(CLIENT_BYTES)
        connection.shutdown(socket.SHUT_WR)
        return receive_until_eof(connection)


def select_relay_tab(desktop: Desktop):
    tabs = desktop.app._capture_tabs
    tabs.select(1)
    desktop.root.update()


def inspect_flow(desktop: Desktop, upstream: str | None = None, *, select=True):
    history = desktop.app.relay_history
    desktop.until(history.get_children, "completed TCP connection in history")
    (row,) = history.get_children()
    _, client_address, upstream_address, outcome, _ = history.item(row, "values")
    assert client_address.startswith("127.0.0.1:")
    assert upstream_address.startswith("127.0.0.1:")
    if upstream is not None:
        assert upstream_address == upstream
    assert outcome == desktop.app.tr("relay_complete"), outcome
    if select:
        history.selection_set(row)
    else:
        assert history.selection() == (row,)
    for panel, size_label, payload in (
        (desktop.app.relay_client_text, desktop.app._relay_client_size, CLIENT_BYTES),
        (desktop.app.relay_upstream_text, desktop.app._relay_upstream_size, UPSTREAM_BYTES),
    ):
        desktop.until(lambda: payload.decode().strip() in panel.get("1.0", "end"), "TCP preview")
        assert desktop.app.tr("relay_fin") in size_label.cget("text"), "Missing FIN in inspector"


def record_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            desktop.app._new_button.invoke()
        select_relay_tab(desktop)
        with socket.create_server(("127.0.0.1", 0)) as origin:
            upstream = f"127.0.0.1:{origin.getsockname()[1]}"
            desktop.app.relay_destination.set(upstream)
            desktop.app.relay_start_button.invoke()
            desktop.until(lambda: desktop.app.relay_bound_port is not None, "TCP relay listener")
            with ThreadPoolExecutor(max_workers=2) as sockets:
                received = sockets.submit(reply_after_client_fin, origin)
                response = sockets.submit(send_then_half_close, desktop.app.relay_bound_port)
                desktop.until(lambda: received.done() and response.done(), "bidirectional half-close exchange")
                assert received.result() == CLIENT_BYTES
                assert response.result() == UPSTREAM_BYTES
            inspect_flow(desktop, upstream)
    assert path.is_file(), "The project file was not created"
    print("Recorded both TCP directions and FINs in a project, displayed the connection, and closed the desktop.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        select_relay_tab(desktop)
        desktop.until(desktop.app.relay_history.get_children, "saved TCP connection")
        desktop.search_with_keyboard("no-such-endpoint", desktop.app.relay_history, matches=False)
        desktop.search_with_keyboard("127.0.0.1", desktop.app.relay_history, matches=True)
        inspect_flow(desktop, select=False)
    print("Reopened the project in a fresh process, found the TCP connection, and inspected both directions.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-relay-gui-") as temporary:
        project = Path(temporary) / "relay.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_relay_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )


if __name__ == "__main__":
    main()
