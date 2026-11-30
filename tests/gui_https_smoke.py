"""Exercise verified HTTPS upstream capture and project reopen in native Tk."""

import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests.gui_smoke import (
    Desktop,
    RESPONSE_BODY,
    SyntheticOrigin,
    request_through_proxy,
    run_phase,
)
from tests.tls_fixture import local_tls_material, serve_tls_origin
from wiresift.l10n import number


def start_capture(desktop: Desktop, origin: str) -> tuple[int, bytes]:
    app = desktop.app
    app.origin.set(origin)
    desktop.until(app._tls_options.winfo_viewable, "visible HTTPS upstream trust options")
    app.start_button.invoke()
    desktop.until(lambda: app.bound_port is not None, "local HTTP listener for the HTTPS origin")
    with ThreadPoolExecutor(max_workers=1) as clients:
        exchange = clients.submit(request_through_proxy, app.bound_port, origin)
        desktop.until(exchange.done, "HTTP client response from the HTTPS upstream session")
        return exchange.result()


def verify_rejection(desktop: Desktop, origin: str):
    app = desktop.app
    status, body = start_capture(desktop, origin)
    assert status == 502 and RESPONSE_BODY not in body
    desktop.until(
        lambda: app._status.tls_failed == 1 and app._notice_label.winfo_viewable(),
        "certificate verification failure and visible help",
    )
    assert app._notice_label.cget("text") == app.tr("tls_verify_error")
    assert app._tls_counts.cget("text") == app.tr("tls_count", count=number(app.language, 1))
    assert not app.history.get_children(), "An unverified exchange was saved in history"
    app.start_button.invoke()
    desktop.until(lambda: app.bound_port is None, "stopped HTTPS capture")


def verify_https_history(desktop: Desktop):
    desktop.inspect_exchange()
    history = desktop.app.history
    (selected,) = history.selection()
    assert history.set(selected, "url").startswith("https://localhost:")
    desktop.until(
        lambda: desktop.app.tls_details_button.instate(("!disabled",)), "enabled verified TLS details"
    )
    desktop.app.tls_details_button.invoke()
    details = desktop.root.nametowidget(".tls_details")
    desktop.until(details.winfo_viewable, "visible TLS certificate details")
    certificate = details.nametowidget("certificate")
    assert certificate.nametowidget("tls_protocol").get() in ("TLSv1.2", "TLSv1.3")
    assert certificate.nametowidget("tls_cipher").get()
    assert len(certificate.nametowidget("tls_fingerprint").get()) == 64
    assert certificate.nametowidget("tls_expiry").get() != desktop.app.tr("tls_unknown")
    details.destroy()


def record_project(path: Path):
    with tempfile.TemporaryDirectory(prefix="wiresift-local-tls-") as temporary:
        material = local_tls_material(Path(temporary))
        with (
            closing(Desktop()) as desktop,
            serve_tls_origin(material, SyntheticOrigin) as origin,
        ):
            app = desktop.app
            with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
                app._new_button.invoke()
            verify_rejection(desktop, origin)
            with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(material.ca_pem)):
                app._tls_ca_button.invoke()
            assert material.ca_pem.name in app._tls_trust_label.cget("text")
            verify_rejection(desktop, origin.replace("localhost", "127.0.0.1"))
            assert start_capture(desktop, origin) == (201, RESPONSE_BODY)
            verify_https_history(desktop)
            assert app._status.tls_failed == 0
    print("Rejected untrusted CA and hostname mismatch, then captured trusted HTTPS with the selected CA.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        desktop.app.search.set("https://localhost")
        verify_https_history(desktop)
    print("Reopened the HTTPS exchange in a fresh desktop after removing the temporary TLS fixture.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-https-gui-") as temporary:
        project = Path(temporary) / "tls-capture.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_https_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )


if __name__ == "__main__":
    main()
