"""Exercise the embedded listener settings and two actual loopback routes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.gui_smoke import Desktop, run_phase
from tests.http_fixture import REQUEST_PATH, RESPONSE_BODY, request_through_proxy, serve_origin
from wiresift.model import Exchange
from wiresift.project import Project


def open_settings(desktop: Desktop):
    app = desktop.app
    app._proxy_settings_button.invoke()
    panel = app._proxy_settings
    desktop.until(lambda: app._settings_active and panel.winfo_viewable() and panel.listeners.get_children(),
                  "listener settings open and load inside the workspace")
    assert panel.winfo_toplevel() is desktop.root
    return panel


def edit_listener(panel, origin: str, port: str = "0", bind_host: str = "127.0.0.1") -> None:
    fixed = panel.nametowidget("editor.fixed")
    if not fixed.instate(("selected",)):
        fixed.invoke()
    for name, value in (("origin", origin), ("port", port), ("bind_host", bind_host)):
        entry = panel.nametowidget(f"editor.{name}")
        entry.delete(0, "end")
        entry.insert(0, value)
    panel.nametowidget("editor.save").invoke()


def open_project(desktop: Desktop, path: Path) -> None:
    with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
        desktop.app._open_button.invoke()
    desktop.until(lambda: desktop.app._path == path and desktop.app.history.get_children(), "project history is visible")


def available_loopback() -> str:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
            listener.bind(("::1", 0))
    except OSError:
        return "127.0.0.1"
    return "::1"


def exercise_request_routing(desktop: Desktop, clients, origins: tuple[str, str]) -> None:
    app = desktop.app
    panel = open_settings(desktop)
    assert panel.listeners.set("0", "origin") == app.tr("proxy_listener_from_request")
    panel.nametowidget("actions.edit").invoke()
    desktop.until(panel.nametowidget("editor").winfo_viewable, "listener editor is visible")
    assert not panel.nametowidget("editor.fixed").instate(("selected",))
    assert not panel.nametowidget("editor.origin").winfo_viewable()
    panel.nametowidget("editor.save").invoke()
    panel.nametowidget("footer.save").invoke()
    desktop.until(lambda: not panel.winfo_viewable(), "save a browser listener with just address and port")
    assert app.origin.get() == ""

    app.start_button.invoke()
    desktop.until(lambda: app.bound_port is not None, "browser listener is running")
    port = app.bound_port
    requests = [clients.submit(request_through_proxy, port, origin, fixture="request-routed") for origin in origins]
    desktop.until(lambda: all(request.done() for request in requests), "both services respond through that listener")
    assert all(request.result() == (201, RESPONSE_BODY) for request in requests)
    desktop.until(lambda: app._status.saved == 2, "both requested destinations are recorded")
    exchanges = app._project.history("inventory-check")
    assert [row.status for row in exchanges] == [201, 201]
    assert {row.url for row in exchanges} == {f"{origin}{REQUEST_PATH}" for origin in origins}

    app.start_button.invoke()
    desktop.until(lambda: app._session is None, "browser listener stopped")


def exercise_settings(path: Path) -> None:
    primary_host = available_loopback()
    with closing(Project(path)) as project:
        existing = str(project.append(Exchange(
            1, 0, "GET", "http://127.0.0.1/synthetic-existing", 200, (), (), b"", b"", 0, 0,
        )))
    with serve_origin() as first, serve_origin() as second:
        with closing(Desktop()) as desktop, ThreadPoolExecutor(max_workers=2) as clients:
            app, root = desktop.app, desktop.root
            open_project(desktop, path)
            desktop.search_with_keyboard("synthetic-existing", app.history, matches=True)
            exercise_request_routing(desktop, clients, (first, second))
            panel = open_settings(desktop)
            tree = panel.listeners
            assert tree.get_children() == ("0",)
            assert panel.nametowidget("actions.remove").instate(("disabled",))
            assert panel.nametowidget("actions.copy").instate(("disabled",))

            panel.nametowidget("actions.edit").invoke()
            edit_listener(panel, first, bind_host="0.0.0.0")
            assert panel.nametowidget("notice").cget("text") == app.tr("proxy_listener_invalid_bind_host")
            edit_listener(panel, first, bind_host=primary_host)
            panel.nametowidget("actions.add").invoke()
            edit_listener(panel, "https://example.invalid")
            desktop.until(lambda: panel.nametowidget("editor").winfo_viewable() and
                          panel.nametowidget("notice").cget("text") == app.tr("proxy_listener_invalid_origin"),
                          "invalid origin stays in the inline editor")
            edit_listener(panel, second)
            assert [tree.set(row, "origin") for row in tree.get_children()] == [first, second]

            panel.nametowidget("footer.save").invoke()
            desktop.until(lambda: not panel.winfo_viewable() and root.focus_get() == app.history,
                          "saving returns focus to the previous history control")
            assert app.search.get() == "synthetic-existing" and app.history.selection() == (existing,)

            app.start_button.invoke()
            desktop.until(lambda: app.bound_port is not None, "listener group is running")
            panel = open_settings(desktop)
            addresses = [panel.listeners.set(row, "bound") for row in panel.listeners.get_children()]
            ports = [int(address.rsplit(":", 1)[1]) for address in addresses]
            assert len(ports) == 2 and len(set(addresses)) == 2 and ports[0] == app.bound_port
            assert addresses[0] == (f"[::1]:{ports[0]}" if primary_host == "::1" else f"127.0.0.1:{ports[0]}")
            assert addresses[1] == f"127.0.0.1:{ports[1]}"
            assert [panel.listeners.set(row, "bind_host") for row in panel.listeners.get_children()] == [
                primary_host, "127.0.0.1",
            ]
            assert app._origin_label.cget("text") == app.tr("proxy_listener_route")
            assert panel.nametowidget("actions.add").instate(("disabled",))
            assert panel.nametowidget("actions.edit").instate(("disabled",))
            for row, address in zip(panel.listeners.get_children(), addresses, strict=True):
                panel.listeners.selection_set(row)
                root.update()
                copy = panel.nametowidget("actions.copy")
                assert copy.instate(("!disabled",))
                with patch.object(panel, "clipboard_clear") as clear, patch.object(panel, "clipboard_append") as append:
                    copy.invoke()
                clear.assert_called_once_with()
                append.assert_called_once_with(address)
                assert panel.nametowidget("notice").cget("text") == app.tr("proxy_listener_address_copied")

            requests = [
                clients.submit(request_through_proxy, port, origin, fixture=f"listeners-{index}", proxy_host=host)
                for index, (port, origin, host) in enumerate(zip(ports, (first, second), (primary_host, "127.0.0.1"), strict=True))
            ]
            desktop.until(lambda: all(request.done() for request in requests), "both local services replied")
            assert all(request.result() == (201, RESPONSE_BODY) for request in requests)
            desktop.until(lambda: app._status.saved == 2, "both listeners committed to one project")

            panel.nametowidget("footer.close").invoke()
            desktop.until(lambda: not panel.winfo_viewable(), "return to history while capture runs")
            assert app.history.selection() == (existing,)
            session = app._session
            with patch.object(session._listeners[-1], "stop", side_effect=OSError("synthetic close failure")):
                app.start_button.invoke()
                assert panel.nametowidget("actions.copy").instate(("disabled",))
                desktop.until(lambda: session.stop_failed and not app._stopping,
                              "incomplete stop stays attached and makes retry available")
            assert app._session is session and session.ports == (0, ports[-1])
            assert app._capture_state.cget("text") == app.tr("capture_stop_error")
            assert app._client_button.instate(("disabled",))
            app.start_button.invoke()
            desktop.until(lambda: app._session is None, "retry stops the last listener and drains the writer")
            captured = app._project.history("inventory-check")
            assert {row.url for row in captured} == {f"{origin}{REQUEST_PATH}" for origin in (first, second)}

        with closing(Desktop()) as restarted:
            panel = open_settings(restarted)
            tree = panel.listeners
            assert [tree.set(row, "origin") for row in tree.get_children()] == [first, second]
            assert tree.set("0", "bind_host") == primary_host
            assert all(tree.set(row, "bound") == "—" for row in tree.get_children())
            assert panel.nametowidget("actions.copy").instate(("disabled",))
    print("The embedded settings recovered both listeners after restart and both live routes reached the same project.")


def main() -> None:
    if len(sys.argv) > 1:
        run_phase(exercise_settings, Path(sys.argv[1]))
        return
    with TemporaryDirectory(prefix="wiresift-listener-settings-gui-") as temporary:
        project = Path(temporary) / "fixture.wiresift"
        subprocess.run([sys.executable, "-m", "tests.gui_proxy_settings_smoke", str(project)], check=True, timeout=30)


if __name__ == "__main__":
    main()
