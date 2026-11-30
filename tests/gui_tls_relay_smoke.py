"""Verify end-to-end TLS through a raw TCP relay and inspect its opaque project data."""

import socket
import ssl
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPResponse
from pathlib import Path
from queue import Queue
from unittest.mock import patch
from urllib.parse import urlsplit

from tests.gui_relay_smoke import select_relay_tab
from tests.gui_smoke import Desktop, REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, SyntheticOrigin, run_phase
from tests.tls_fixture import TlsMaterial, local_tls_material, serve_tls_origin
from wiresift.project import Project


class CleanTlsOrigin(SyntheticOrigin):
    def do_POST(self):
        super().do_POST()
        self.close_connection = True
        self.wfile.flush()
        # Exchange TLS close_notify before closing the TCP write direction.
        with self.connection.unwrap() as channel:
            channel.shutdown(socket.SHUT_WR)


def verify_wrong_hostname(port: int, material: TlsMaterial):
    context = ssl.create_default_context(cafile=str(material.ca_pem))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as channel:
        try:
            context.wrap_socket(channel, server_hostname="wrong.invalid").close()
        except ssl.SSLCertVerificationError:
            return
    raise AssertionError("The TLS client accepted the fixture with a mismatched hostname")


def request_with_tls(port: int, origin: str, material: TlsMaterial) -> str:
    context = ssl.create_default_context(cafile=str(material.ca_pem))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as channel:
        endpoint = f"127.0.0.1:{channel.getsockname()[1]}"
        with context.wrap_socket(channel, server_hostname="localhost") as secured:
            certificate = ssl.PEM_cert_to_DER_cert(material.cert_pem.read_text(encoding="ascii"))
            assert secured.getpeercert(binary_form=True) == certificate, "The client did not receive the origin identity"
            secured.sendall(
                f"POST {REQUEST_PATH} HTTP/1.1\r\nHost: {urlsplit(origin).netloc}\r\n"
                f"Content-Length: {len(REQUEST_BODY)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + REQUEST_BODY
            )
            with HTTPResponse(secured) as response:
                response.begin()
                assert (response.status, response.read()) == (201, RESPONSE_BODY)
            # This succeeds when the origin's close_notify arrives through the relay.
            with secured.unwrap() as unwrapped:
                unwrapped.shutdown(socket.SHUT_WR)
    return endpoint


def inspect_opaque_flow(desktop: Desktop, endpoint: str | None = None):
    app = desktop.app
    history = app.relay_history
    desktop.until(lambda: len(history.get_children()) == 2, "both TLS TCP connections in relay history")
    record = max(history.get_children(), key=int)
    if endpoint is not None:
        assert history.set(record, "relay_client_address") == endpoint
    assert history.set(record, "relay_outcome") == app.tr("relay_complete")
    history.selection_set(record)
    for widget, label in (
        (app.relay_client_text, app._relay_client_size),
        (app.relay_upstream_text, app._relay_upstream_size),
    ):
        desktop.until(lambda: widget.get("1.0", "end").startswith(r"\u0016\u0003"), "opaque TLS record preview")
        preview = widget.get("1.0", "end")
        assert REQUEST_BODY.decode() not in preview
        assert RESPONSE_BODY.decode() not in preview
        assert app.tr("relay_fin") in label.cget("text")
    return int(record)


def verify_project(path: Path, connection_id: int):
    with closing(Project(path, create=False)) as project:
        assert not project.history(), "TLS passthrough unexpectedly created an HTTP exchange"
        connection = project.get_relay(connection_id)
        assert connection is not None, "The TCP connection was not persisted"
        assert connection.client_eof and connection.upstream_eof
        for preview, total in (
            (connection.client_preview, connection.client_bytes),
            (connection.upstream_preview, connection.upstream_bytes),
        ):
            assert len(preview) == total, "The small synthetic TLS exchange should fit in the preview"
            assert preview.startswith(b"\x16\x03"), "The persisted record does not start with a TLS handshake"
            assert REQUEST_BODY not in preview and RESPONSE_BODY not in preview


def record_project(path: Path):
    with tempfile.TemporaryDirectory(prefix="wiresift-relay-tls-keys-") as temporary:
        material = local_tls_material(Path(temporary))
        names: Queue[str | None] = Queue()

        def observe_server_name(_connection, name, _context):
            names.put_nowait(name)

        with (
            closing(Desktop()) as desktop,
            serve_tls_origin(material, CleanTlsOrigin, server_name_callback=observe_server_name) as origin,
        ):
            app = desktop.app
            with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
                app._new_button.invoke()
            select_relay_tab(desktop)
            app.relay_destination.set(f"127.0.0.1:{urlsplit(origin).port}")
            app.relay_start_button.invoke()
            desktop.until(lambda: app.relay_bound_port is not None, "numeric loopback TCP relay")
            with ThreadPoolExecutor(max_workers=1) as clients:
                rejected = clients.submit(verify_wrong_hostname, app.relay_bound_port, material)
                desktop.until(rejected.done, "client verification rejection for a wrong hostname")
                rejected.result()
                assert names.get(timeout=5) == "wrong.invalid"
                desktop.until(lambda: len(app.relay_history.get_children()) == 1, "rejected client's TCP record")
                request = clients.submit(request_with_tls, app.relay_bound_port, origin, material)
                desktop.until(request.done, "end-to-end verified HTTPS response and TLS closure")
                record = inspect_opaque_flow(desktop, request.result())
                assert names.get(timeout=5) == "localhost"
    verify_project(path, record)
    print("The relay forwarded client-verified TLS, stored opaque previews and both FINs, and closed the project.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        select_relay_tab(desktop)
        desktop.until(lambda: len(desktop.app.relay_history.get_children()) == 2, "persisted TLS connections")
        desktop.app.search.set("no-such-endpoint")
        desktop.until(lambda: not desktop.app.relay_history.get_children(), "nonmatching relay search")
        desktop.app.search.set("127.0.0.1")
        record = inspect_opaque_flow(desktop)
    verify_project(path, record)
    print("A fresh desktop found the same opaque TLS relay connection after deleting the endpoint keys.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    entry = ["-m", __spec__.name] if __spec__ else [str(Path(__file__).resolve())]
    with tempfile.TemporaryDirectory(prefix="wiresift-tls-relay-gui-") as temporary:
        project = Path(temporary) / "opaque-relay.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run([sys.executable, *entry, phase, str(project)], check=True, timeout=30)


if __name__ == "__main__":
    main()
