"""Capture into an encrypted project, reject a wrong key, and reopen in native Tk."""

import sqlite3
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests.gui_smoke import (
    Desktop,
    REQUEST_BODY,
    RESPONSE_BODY,
    record_project as record_plain_project,
    request_through_proxy,
    run_phase,
    serve_origin,
)


PASSPHRASE = "Syntetyczna próba – Łódź • ação"
WRONG_PASSPHRASE = "Syntetyczna próba – nieprawidłowy klucz"
COPY_PASSPHRASE = "Syntetyczna kopia – bezpieczeństwo • ação"


def submit_passphrase(desktop: Desktop, action, passphrase: str, *, confirm: bool = False):
    root = desktop.root
    submitted = False
    pending = None

    def fill_dialog():
        nonlocal pending, submitted
        dialog = root.children.get("project_passphrase")
        if dialog is None:
            pending = root.after(20, fill_dialog)
            return
        try:
            dialog.nametowidget("passphrase").insert(0, passphrase)
            if confirm:
                dialog.nametowidget("confirmation").insert(0, passphrase)
            dialog.nametowidget("submit").invoke()
            submitted = True
        except Exception:
            dialog.destroy()
            raise

    def close_stalled_dialog():
        dialog = root.children.get("project_passphrase")
        if dialog is not None:
            dialog.destroy()
        raise AssertionError("The encrypted-project prompt did not finish")

    pending = root.after(20, fill_dialog)
    watchdog = root.after(6500, close_stalled_dialog)
    try:
        action()
        desktop.until(lambda: submitted, "submitted encrypted-project passphrase dialog")
        desktop.until(lambda: "project_passphrase" not in root.children, "closed passphrase prompt")
    finally:
        root.after_cancel(watchdog)
        root.after_cancel(pending)


def assert_private_project(path: Path, *, expect_wal: bool = False):
    assert path.is_file() and path.stat().st_size > 0, "The encrypted project was not written"
    wal = path.with_name(path.name + "-wal")
    if expect_wal:
        assert wal.is_file() and wal.stat().st_size > 0, "The open project did not exercise WAL storage"
    markers = (
        REQUEST_BODY, RESPONSE_BODY, b"wire-check-request", b"wire-check-response",
        *(password.encode(encoding) for password in (PASSPHRASE, COPY_PASSPHRASE)
          for encoding in ("utf-8", "utf-16-le", "utf-16-be")),
        WRONG_PASSPHRASE.encode("utf-8"),
    )
    for suffix in ("", "-wal", "-shm", "-journal"):
        artifact = path.with_name(path.name + suffix)
        if not artifact.is_file():
            continue
        raw = artifact.read_bytes()
        assert not any(marker in raw for marker in markers), f"Synthetic plaintext found in {artifact.name}"

    connect_uri = f"{path.resolve().as_uri()}?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(connect_uri, uri=True)) as unkeyed:
            unkeyed.execute("SELECT name FROM sqlite_master").fetchall()
    except sqlite3.DatabaseError as error:
        assert error.sqlite_errorcode == sqlite3.SQLITE_NOTADB, error
    else:
        raise AssertionError("Ordinary SQLite could read the encrypted database schema without a key")


def record_project(path: Path):
    with closing(Desktop()) as desktop, serve_origin() as origin:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            submit_passphrase(desktop, lambda: app._project_menu.invoke(2), PASSPHRASE, confirm=True)
        desktop.until(lambda: app._project is not None, "open encrypted project")
        app.origin.set(origin)
        app.start_button.invoke()
        desktop.until(lambda: app.bound_port is not None, "active HTTP listener")
        with ThreadPoolExecutor(max_workers=1) as clients:
            exchange = clients.submit(request_through_proxy, app.bound_port, origin)
            desktop.until(exchange.done, "synthetic HTTP response")
            assert exchange.result() == (201, RESPONSE_BODY)
        desktop.inspect_exchange()
        assert_private_project(path, expect_wal=True)
    assert_private_project(path)
    print("Captured HTTP in the encrypted project. The on-disk database and WAL exposed no synthetic plaintext.")


def reopen_project(path: Path, *, passphrase: str = PASSPHRASE, wrong: str = WRONG_PASSPHRASE):
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            submit_passphrase(desktop, app._open_button.invoke, wrong)
            desktop.until(lambda: app._notice == "encrypted_unlock_failed", "wrong-passphrase feedback")
            assert app._project is None and not app.history.get_children()
            submit_passphrase(desktop, app._open_button.invoke, passphrase)
        desktop.until(lambda: app._project is not None, "unlocked encrypted project")
        desktop.until(app.history.get_children, "saved exchange in the unlocked project")
        find_saved_exchange(desktop)
    assert_private_project(path)
    print("A fresh desktop rejected a wrong passphrase and reopened the same exchange with the Unicode passphrase.")


def find_saved_exchange(desktop: Desktop):
    app = desktop.app
    app.search.set("no-such-fixture")
    desktop.until(lambda: not app.history.get_children(), "nonmatching search")
    app.search.set("inventory-check")
    desktop.inspect_exchange()


def copy_project(path: Path, *, source: str, encrypted: bool):
    source_path = path.with_name(source)
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(source_path)):
            if encrypted:
                submit_passphrase(desktop, app._open_button.invoke, PASSPHRASE)
            else:
                app._open_button.invoke()
        desktop.until(lambda: app._path == source_path, "open source project")
        desktop.until(app.history.get_children, "saved exchange in the source project")
        find_saved_exchange(desktop)
        selection = app.history.selection()
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            submit_passphrase(
                desktop, lambda: app._project_menu.invoke(app.tr("encrypted_copy")), COPY_PASSPHRASE,
                confirm=True,
            )
        desktop.until(lambda: app._notice == "encrypted_copy_done", "encrypted copy verification and publication")
        assert app._path == source_path
        assert app.history.selection() == selection
    assert_private_project(path)
    print("Created an encrypted copy and kept the original project and inspector selection open.")


def main():
    if len(sys.argv) > 1:
        phase = {
            "record": record_project,
            "reopen": reopen_project,
            "record-plain": record_plain_project,
            "convert": lambda path: copy_project(path, source="plaintext.wiresift", encrypted=False),
            "backup": lambda path: copy_project(path, source="fixture.wiresiftx", encrypted=True),
            "verify-copy": lambda path: reopen_project(path, passphrase=COPY_PASSPHRASE, wrong=PASSPHRASE),
        }[sys.argv[1]]
        run_phase(phase, Path(sys.argv[2]))
        return

    entry = ["-m", __spec__.name] if __spec__ else [str(Path(__file__).resolve())]
    with tempfile.TemporaryDirectory(prefix="wiresift-encrypted-gui-") as temporary:
        for phase, name in (
            ("record", "fixture.wiresiftx"),
            ("reopen", "fixture.wiresiftx"),
            ("record-plain", "plaintext.wiresift"),
            ("convert", "converted.wiresiftx"),
            ("verify-copy", "converted.wiresiftx"),
            ("backup", "backup.wiresiftx"),
            ("verify-copy", "backup.wiresiftx"),
        ):
            subprocess.run([sys.executable, *entry, phase, str(Path(temporary) / name)], check=True, timeout=30)


if __name__ == "__main__":
    main()
