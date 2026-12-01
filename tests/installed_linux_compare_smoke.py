"""Drive the installed Linux comparison UI under a private xvfb-run display."""

from contextlib import closing
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time
import tkinter as tk

from wiresift.l10n import MESSAGES
from wiresift.model import Exchange
from wiresift.project import Project


LAUNCHER = Path("/usr/bin/wiresift")
ENGLISH = MESSAGES["en"]
TIMEOUT = 8


def write_fixture(path: Path) -> None:
    with closing(Project(path)) as project:
        for exchange_id, variant, status in ((1, "before", 200), (2, "after", 201)):
            request = f"Synthetic {variant} request".encode()
            response = f"Synthetic {variant} response".encode()
            exchange = Exchange(
                exchange_id, 0, "POST", f"http://127.0.0.1/compare-{variant}", status,
                (), (), request, response, len(request), len(response),
            )
            assert project.append(exchange) == exchange_id


def wait_for(process, probe, description):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"Installed WireSift exited before {description}")
        if result := probe():
            return result
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {description}")


def menu_entry(send, menu, label: str) -> int:
    for index in range(int(send(menu, "index", "end")) + 1):
        if (send(menu, "type", index) != "separator"
                and send(menu, "entrycget", index, "-label") == label):
            return index
    raise AssertionError(f"Menu entry {label!r} is missing")


def view_menu(send):
    menu = send(".", "cget", "-menu")
    return send(menu, "entrycget", menu_entry(send, menu, ENGLISH["view"]), "-menu")


def select_exchange(send, view, query: str, expected_id: str):
    find = menu_entry(send, view, ENGLISH["find_history"])
    send("focus", "-force", ".")
    send(view, "invoke", find)
    entry = send("focus")
    assert send("winfo", "class", entry) == "TEntry"
    send(entry, "delete", 0, "end")
    send(entry, "insert", 0, query)
    send("event", "generate", entry, "<Return>")
    history = send("focus")
    assert send("winfo", "class", history) == "Treeview"
    assert str(send(history, "selection")) == expected_id
    return history


def verify_comparison(process, send, fixture: Path) -> None:
    view = view_menu(send)
    select_exchange(send, view, "compare-before", "1")
    baseline = menu_entry(send, view, ENGLISH["compare_set_baseline"])
    send(view, "invoke", baseline)
    history = select_exchange(send, view, "compare-after", "2")
    compare = menu_entry(send, view, ENGLISH["compare_with_id"].format(id="1"))
    assert send(view, "entrycget", compare, "-state") == "normal"
    send(view, "invoke", compare)

    window = ".exchange_comparison"
    wait_for(process, lambda: int(send("winfo", "viewable", window)), "the comparison window")
    assert send("wm", "title", window) == ENGLISH["compare_title"]
    assert send(f"{window}.content.project", "get").endswith(fixture.name)
    tabs = f"{window}.content.messages"
    for direction, outcome in (("request", "compare_target"), ("response", "status")):
        page = f"{tabs}.{direction}"
        send(tabs, "select", page)
        for side, variant, exchange_id in (("baseline", "before", "1"), ("selected", "after", "2")):
            panel = f"{page}.panes.{side}"
            assert send(panel, "cget", "-text") == ENGLISH[f"compare_{side}_id"].format(id=exchange_id)
            preview = f"{panel}.content"
            wait_for(process, lambda: int(send("winfo", "viewable", preview)), f"the visible {side} {direction}")
            assert f"Synthetic {variant} {direction}" in send(preview, "get", "1.0", "end-1c")
        assert send(f"{page}.results.{outcome}", "cget", "-text") == ENGLISH["compare_different"]

    send("focus", "-force", tabs)
    send("event", "generate", tabs, "<Escape>")
    wait_for(process, lambda: not int(send("winfo", "exists", window)), "comparison to close")
    assert send("focus") == history and str(send(history, "selection")) == "2"

def run_installed_smoke(fixture_name: str, make_project, check_desktop) -> None:
    if not os.environ.get("DISPLAY") or not os.environ.get("XAUTHORITY"):
        raise SystemExit("Run this smoke under a private xvfb-run -a display.")
    with TemporaryDirectory(prefix="wiresift-desktop-install-") as temporary:
        directory = Path(temporary)
        fixture = directory / fixture_name
        make_project(fixture)
        original = fixture.read_bytes()
        config = directory / "config"
        preferences = config / "wiresift" / "preferences.json"
        preferences.parent.mkdir(parents=True)
        preferences.write_text('{"language":"en"}\n', encoding="utf-8")
        environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH"}}
        environment.update(XDG_CONFIG_HOME=str(config), PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")

        probe = tk.Tk(className="WireSiftPackageSmokeProbe")
        probe.withdraw()
        try:
            def interpreters():
                return set(probe.tk.splitlist(probe.tk.call("winfo", "interps")))

            existing = interpreters()
            with subprocess.Popen([LAUNCHER, fixture], cwd=directory, env=environment) as process:
                def call(receiver, *command):
                    # Send one Tcl list so arguments containing spaces are not evaluated as code.
                    return probe.tk.call("send", "--", receiver, probe.tk.call("list", *command))

                def installed_application():
                    for receiver in interpreters() - existing:
                        if int(call(receiver, "pid")) == process.pid:
                            return receiver
                    return None

                try:
                    receiver = wait_for(process, installed_application, "the installed X11 application")

                    def send(*command):
                        return call(receiver, *command)

                    wait_for(process, lambda: int(send("winfo", "viewable", ".")), "the installed desktop window")
                    check_desktop(process, send, fixture)
                    send("event", "generate", ".", "<Control-w>", "-when", "tail")
                    assert process.wait(timeout=TIMEOUT) == 0
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=3)
        finally:
            probe.destroy()

        assert fixture.read_bytes() == original


def main() -> None:
    run_installed_smoke("Synthetic comparison.wiresift", write_fixture, verify_comparison)
    print("The installed WireSift compared both synthetic exchanges and closed without changing the project.")


if __name__ == "__main__":
    main()
