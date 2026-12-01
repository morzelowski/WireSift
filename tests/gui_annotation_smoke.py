"""Annotate and reopen a project, then share a redacted report from the desktop."""

import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests.gui_smoke import Desktop, RESPONSE_BODY, request_through_proxy, run_phase, serve_origin
from wiresift.http_evidence import PUBLIC_NOTE_LIMIT
from wiresift.l10n import MESSAGES


NOTE = "QA – Łódź • ação • naïve\nSynthetic inventory check: compare the request and response."


def open_annotation(desktop: Desktop):
    desktop.app.annotation_button.invoke()

    def dialog_is_visible():
        dialog = desktop.root.children.get("annotation")
        return dialog is not None and dialog.winfo_viewable()

    desktop.until(dialog_is_visible, "visible note and bookmark editor")
    return desktop.root.nametowidget(".annotation")


def check_locales(desktop: Desktop, selected: str):
    app = desktop.app
    menu = app._language_menu
    entries = {str(menu.entrycget(index, "value")): index for index in range(menu.index("end") + 1)}
    for tag in ("de", "fr", "pt-BR"):
        menu.invoke(entries[tag])
        assert app.language == tag
        assert app._new_button.cget("text") == MESSAGES[tag]["new"]
        assert app._view_menu.entrycget(0, "label") == MESSAGES[tag]["find_history"]
        assert app._bookmark_filter.cget("text") == MESSAGES[tag]["bookmark_filter"]
        assert app.annotation_button.cget("text") == MESSAGES[tag]["annotation"]
        assert app.history.heading("bookmark", "text") == MESSAGES[tag]["bookmark"]
        assert app.history.selection() == (selected,), "Changing locale dropped the original exchange selection"


def record_project(path: Path):
    with closing(Desktop()) as desktop:
        app = desktop.app
        with patch("wiresift.ui.filedialog.asksaveasfilename", return_value=str(path)):
            app._new_button.invoke()
        with serve_origin() as origin:
            app.origin.set(origin)
            app.start_button.invoke()
            desktop.until(lambda: app.bound_port is not None, "HTTP proxy listener")
            with ThreadPoolExecutor(max_workers=1) as clients:
                for _ in range(2):
                    exchange = clients.submit(request_through_proxy, app.bound_port, origin)
                    desktop.until(exchange.done, "HTTP response through the actual proxy")
                    assert exchange.result() == (201, RESPONSE_BODY)
            desktop.until(lambda: len(app.history.get_children()) == 2, "two distinct saved requests")
            desktop.inspect_exchange()

            (selected,) = app.history.selection()
            assert selected == max(app.history.get_children(), key=int)
            editor = open_annotation(desktop)
            note = editor.nametowidget("note_text")
            bookmark = editor.nametowidget("bookmarked")
            assert note.get("1.0", "end-1c") == ""
            assert not bookmark.instate(("selected",))
            note.insert("1.0", NOTE)
            bookmark.invoke()
            editor.nametowidget("actions.save").invoke()
            desktop.until(lambda: "annotation" not in desktop.root.children, "saved annotation dialog to close")
            assert app.history.set(selected, "bookmark") == "★"
            check_locales(desktop, selected)
    print("Saved a Unicode note and bookmark on the newer exchange, switched locales, and closed the desktop.")


def reopen_project(path: Path):
    with closing(Desktop()) as desktop:
        app = desktop.app
        assert app.language == "pt-BR", "The UI language selection did not persist across desktop processes"
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            app._open_button.invoke()
        desktop.until(lambda: len(app.history.get_children()) == 2, "both captured exchanges in the reopened project")
        original = max(app.history.get_children(), key=int)
        assert app.search.get() == ""
        assert not app._bookmark_filter.instate(("selected",))
        app._bookmark_filter.invoke()
        desktop.until(lambda: app.history.get_children() == (original,), "only the bookmarked exchange")
        desktop.inspect_exchange()
        assert app.history.selection() == (original,)
        editor = open_annotation(desktop)
        assert editor.nametowidget("note_text").get("1.0", "end-1c") == NOTE
        assert editor.nametowidget("bookmarked").instate(("selected",))
        editor.destroy()
        check_evidence_export(desktop, path, original)
    print("Found the same bookmarked exchange without a search query and read its original Unicode note.")


def check_evidence_export(desktop: Desktop, path: Path, selected: str):
    app = desktop.app
    menu = app._view_menu
    index = menu.index(app.tr("evidence_preview"))
    output = path.with_name("Evidência.JSON")
    original = path.read_bytes()
    assert menu.entrycget(index, "state") == "normal"
    desktop.root.focus_force()
    app.history.focus_set()
    desktop.until(lambda: desktop.root.focus_get() == app.history, "history owns focus before opening its View action")
    modifier = "Command" if sys.platform == "darwin" else "Control"
    app.history.event_generate(f"<{modifier}-Shift-E>")
    window = desktop.root.nametowidget("evidence_preview")
    desktop.until(window.winfo_viewable, "visible evidence preview")
    assert window.title() == app.tr("evidence_preview")
    window.geometry("510x355")
    preview = window.nametowidget("content.payload.content")
    note = window.nametowidget("content.public_note")
    save = window.nametowidget("content.actions.save")
    message = window.nametowidget("content.message")
    desktop.until(
        lambda: window.winfo_width() == 510 and window.winfo_height() == 355 and save.winfo_viewable(),
        "minimum evidence dialog shows the save action",
    )
    contents = preview.get("1.0", "end-1c")
    data = json.loads(contents)
    assert set(data) == {
        "format", "version", "method", "status", "duration_ms", "request_body_bytes", "response_body_bytes",
    }
    assert (data["format"], data["version"], data["method"], data["status"]) == (
        "wiresift-http-evidence", 1, "POST", 201,
    )
    assert data["response_body_bytes"] == len(RESPONSE_BODY)
    assert preview.cget("state") == "disabled"
    desktop.until(lambda: desktop.root.focus_get() == preview, "keyboard focus in the evidence preview")
    assert note.get() == ""
    preview.event_generate("<Shift-Tab>")
    desktop.until(lambda: desktop.root.focus_get() == note, "keyboard focus on the optional public note")
    note.insert(0, "x" * (PUBLIC_NOTE_LIMIT + 1))
    assert note.get() == ""
    public = "Synthetic résumé – Łódź"
    note.insert(0, public)
    contents = preview.get("1.0", "end-1c")
    assert json.loads(contents)["public_note"] == public
    assert NOTE not in contents
    with patch("wiresift.evidence_ui.filedialog.asksaveasfilename", return_value=""):
        save.invoke()
    assert not output.exists()
    with patch("wiresift.evidence_ui.filedialog.asksaveasfilename", return_value=str(path)):
        save.invoke()
    assert message.cget("text") == app.tr("evidence_save_error")
    with patch("wiresift.evidence_ui.filedialog.asksaveasfilename", return_value=str(output)):
        save.invoke()
        assert message.cget("text") == app.tr("evidence_saved")
        assert output.read_bytes() == contents.encode("utf-8")
        save.invoke()
    assert message.cget("text") == app.tr("evidence_exists")
    assert path.read_bytes() == original
    note.event_generate("<Escape>")
    desktop.until(lambda: not window.winfo_exists(), "evidence preview closed by Escape")
    desktop.until(lambda: desktop.root.focus_get() == app.history, "returned to the selected exchange")
    assert app.history.selection() == (selected,)
    menu.invoke(index)
    window = desktop.root.nametowidget("evidence_preview")
    save = window.nametowidget("content.actions.save")
    late_output = path.with_name("dismissed-preview.json")

    def replace_preview_during_save(**options):
        assert options["confirmoverwrite"] is False
        window.nametowidget("content.actions.close").invoke()
        menu.invoke(index)
        return str(late_output)

    with patch("wiresift.evidence_ui.filedialog.asksaveasfilename", side_effect=replace_preview_during_save):
        save.invoke()
    replacement = desktop.root.children["evidence_preview"]
    assert replacement is not window and not late_output.exists()
    replacement.nametowidget("content.actions.close").invoke()
    print("Saved the exact redacted preview and preserved both the project and any existing output.")


def main():
    if len(sys.argv) > 1:
        phase = {"record": record_project, "reopen": reopen_project}[sys.argv[1]]
        project = Path(sys.argv[2])
        with patch("wiresift.l10n.configuration_path", return_value=project.with_suffix(".preferences.json")):
            run_phase(phase, project)
        return

    with tempfile.TemporaryDirectory(prefix="wiresift-handoff-gui-") as temporary:
        project = Path(temporary) / "handoff.wiresift"
        for phase in ("record", "reopen"):
            subprocess.run(
                [sys.executable, "-m", "tests.gui_annotation_smoke", phase, str(project)],
                check=True,
                timeout=30,
            )


if __name__ == "__main__":
    main()
