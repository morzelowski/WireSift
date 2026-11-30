"""Launch an explicitly selected HTTP client in Tk and reopen its captured exchange."""

import os
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests.gui_smoke import Desktop, REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, run_phase, serve_origin


CLIENT_CODE = (
    "import sys; from pathlib import Path; from urllib.request import urlopen; "
    f"response = urlopen(sys.argv[1], data={REQUEST_BODY!r}, timeout=5); "
    "Path(sys.argv[2]).write_bytes(response.read()); response.close()"
)


def record_project(path: Path):
    with closing(Desktop()) as desktop, serve_origin() as origin:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        app.origin.set(origin)
        app.start_button.invoke()
        desktop.until(lambda: app.bound_port is not None, "active HTTP listener")
        desktop.until(lambda: app._client_button.instate(("!disabled",)), "active client launcher button")
        app._client_button.invoke()

        def launcher_is_visible():
            launcher = desktop.root.children.get("client_launch")
            return launcher is not None and launcher.winfo_viewable()

        desktop.until(launcher_is_visible, "visible client launcher dialog")
        launcher = desktop.root.nametowidget(".client_launch")
        with patch("wiresift.client_launch_ui.filedialog.askopenfilename", return_value=sys.executable):
            launcher.nametowidget("browse").invoke()
        output = path.with_name("selected client reply.bin")
        arguments = ("-c", CLIENT_CODE, f"{origin}{REQUEST_PATH}", str(output))
        launcher.nametowidget("arguments").insert("1.0", "\n".join(arguments))
        parent = dict(os.environ)
        source = app.tr("client_launched", name=Path(sys.executable).name)
        assert app._client_source_label.cget("text") != source
        launcher.nametowidget("launch").invoke()
        desktop.until(
            lambda: output.is_file() and output.stat().st_size == len(RESPONSE_BODY),
            "locally launched client's response file",
        )
        assert output.read_bytes() == RESPONSE_BODY
        assert dict(os.environ) == parent
        desktop.until(
            lambda: app._client_source_label.winfo_viewable() and app._client_source_label.cget("text") == source,
            "source hint after launching the selected executable",
        )
        desktop.inspect_exchange()
    print("Selected a local client executable, launched it with literal arguments, and inspected the proxied exchange.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            desktop.app._open_button.invoke()
        desktop.until(desktop.app.history.get_children, "saved client exchange in reopened project")
        desktop.app.search.set("no-such-fixture")
        desktop.until(lambda: not desktop.app.history.get_children(), "nonmatching search")
        desktop.app.search.set("inventory-check")
        desktop.inspect_exchange()
    print("A fresh desktop reopened the exchange. A launcher hint does not establish a socket's process or window.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    entry = ["-m", __spec__.name] if __spec__ else [str(Path(__file__).resolve())]
    with tempfile.TemporaryDirectory(prefix="wiresift-client-launch-gui-") as temporary:
        project = Path(temporary) / "client-launch.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run([sys.executable, *entry, phase, str(project)], check=True, timeout=30)


if __name__ == "__main__":
    main()
