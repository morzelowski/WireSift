"""Verify an installed Linux evidence export through the real Tk save dialog."""

from contextlib import closing
import json
from pathlib import Path

from tests.installed_linux_compare_smoke import (
    ENGLISH, menu_entry, run_installed_smoke, select_exchange, view_menu, wait_for,
)
from wiresift.model import Annotation, Exchange
from wiresift.project import Project


NOTE = "Approved synthetic finding — Łódź"
PRIVATE_NOTE = "Synthetic private project note"
REQUEST = b"Synthetic private request"
RESPONSE = b"Synthetic private response"


def write_fixture(path: Path) -> None:
    exchange = Exchange(
        1, 3_900_000, "POST", "http://127.0.0.1/evidence-exchange?key=synthetic-secret", 422,
        (("Authorization", "Bearer synthetic-private"),), (("Set-Cookie", "synthetic-private"),),
        REQUEST, RESPONSE, len(REQUEST), len(RESPONSE),
    )
    with closing(Project(path)) as project:
        exchange_id = project.append(exchange)
        assert exchange_id == 1
        project.save_annotation(exchange_id, Annotation(PRIVATE_NOTE, True))


def choose_report(process, send, window: str, destination: Path | None) -> None:
    def visible(path: str) -> bool:
        return bool(int(send("winfo", "exists", path)) and int(send("winfo", "viewable", path)))

    # Invoke after the send returns so the test can drive the modal Tk dialog.
    send("after", 0, send("list", f"{window}.content.actions.save", "invoke"))
    dialog = f"{window}.__tk_filedialog"
    wait_for(process, lambda: visible(dialog), "the installed save dialog")

    def filename_entry():
        focus = send("focus")
        if focus and send("winfo", "toplevel", focus) == dialog and send("winfo", "class", focus) in ("Entry", "TEntry"):
            return focus
        return None

    entry = wait_for(process, filename_entry, "focus in the file name field")
    if destination is None:
        send("event", "generate", entry, "<Escape>", "-when", "tail")
    else:
        send(entry, "delete", 0, "end")
        send(entry, "insert", 0, str(destination))
        send("event", "generate", entry, "<Return>", "-when", "tail")
    wait_for(process, lambda: not visible(dialog), "the installed save dialog to close")


def verify_evidence(process, send, fixture: Path) -> None:
    view = view_menu(send)
    history = select_exchange(send, view, "evidence-exchange", "1")
    evidence = menu_entry(send, view, ENGLISH["evidence_preview"])
    assert send(view, "entrycget", evidence, "-state") == "normal"
    assert send(view, "entrycget", evidence, "-accelerator") == "Ctrl+Shift+E"
    send("event", "generate", history, "<Control-Shift-E>")

    window = ".evidence_preview"
    wait_for(process, lambda: int(send("winfo", "viewable", window)), "the installed evidence preview")
    assert send("wm", "title", window) == ENGLISH["evidence_preview"]
    preview = f"{window}.content.payload.content"
    note = f"{window}.content.public_note"
    message = f"{window}.content.message"
    assert send(preview, "cget", "-state") == "disabled"
    assert not send(note, "get")
    send(note, "insert", 0, NOTE)
    document = send(preview, "get", "1.0", "end-1c")
    assert json.loads(document) == {
        "format": "wiresift-http-evidence", "version": 1, "method": "POST", "status": 422,
        "duration_ms": 3, "request_body_bytes": len(REQUEST), "response_body_bytes": len(RESPONSE),
        "public_note": NOTE,
    }

    choose_report(process, send, window, None)
    assert not tuple(fixture.parent.glob("*.json")), "Cancelling export wrote a file"

    output = fixture.with_name("Évidence WireSift.json")
    choose_report(process, send, window, output)
    wait_for(process, lambda: send(message, "cget", "-text") == ENGLISH["evidence_saved"], "report saved status")
    assert output.read_bytes() == document.encode("utf-8")
    output.write_bytes(b"synthetic existing file")
    choose_report(process, send, window, output)
    wait_for(process, lambda: send(message, "cget", "-text") == ENGLISH["evidence_exists"], "existing file status")
    assert output.read_bytes() == b"synthetic existing file"

    send("focus", "-force", preview)
    send("event", "generate", preview, "<Escape>", "-when", "tail")
    wait_for(process, lambda: not int(send("winfo", "exists", window)), "evidence preview to close")
    assert send("focus") == history and str(send(history, "selection")) == "1"


def main() -> None:
    run_installed_smoke("Synthetic evidence.wiresift", write_fixture, verify_evidence)
    print("The installed desktop saved the exact redacted preview and preserved the project and existing output.")


if __name__ == "__main__":
    main()
