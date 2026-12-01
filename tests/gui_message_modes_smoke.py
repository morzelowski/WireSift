"""Switch the native HTTP message views and retain them through docking."""

from contextlib import closing
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.gui_http_workspace_smoke import press_space
from tests.gui_smoke import Desktop, run_phase
from wiresift.l10n import LANGUAGES
from wiresift.model import Exchange
from wiresift.project import Project


_REQUEST = br'{"count":1e+2,"count":-0,"value":"\u0041"}'
_RESPONSE = b'{"fixture":[1,2],"ready":true}'
_BINARY = b"sample\x00\xffbytes\n"
_PARTIAL = b'{"incomplete":true}'
_MODES = (("pretty", "msg_pretty"), ("raw", "msg_raw"), ("hex", "message_hex"))


def saved_exchange(path: str, request: bytes, response: bytes, *, incomplete: bool = False) -> Exchange:
    headers = (("Content-Type", "application/json"), ("X-Fixture", "first"), ("X-Fixture", "second"))
    return Exchange(
        1, 0, "POST", f"http://127.0.0.1{path}", 201, headers, headers,
        request, response, len(request), len(response) + (100 if incomplete else 0),
    )


def contents(text) -> str:
    return text.get("1.0", "end-1c")


def mode(text, name: str):
    return text.master.nametowidget(f"modes.{name}")


def check_compact_modes(desktop: Desktop) -> None:
    root, app = desktop.root, desktop.app
    previous_geometry, previous_language = root.geometry(), app.language
    width, height = root.minsize()
    root.geometry(f"{width}x{height}")
    desktop.until(lambda: (root.winfo_width(), root.winfo_height()) == (width, height), "minimum HTTP mode workspace")
    try:
        for language in LANGUAGES:
            app._language.set(language)
            app._translate()
            root.update()
            for text in (app.request_text, app.response_text):
                frame = text.master
                for key, label in _MODES:
                    button = mode(text, key)
                    assert button.winfo_viewable() and button.cget("text") == app.tr(label), (language, key)
                    assert button.winfo_width() >= button.winfo_reqwidth(), (language, key)
                    assert button.winfo_rootx() + button.winfo_width() <= frame.winfo_rootx() + frame.winfo_width()
                assert text.winfo_viewable() and text.winfo_height() > 1, language
                assert text.cget("state") == "disabled"
    finally:
        app._language.set(previous_language)
        app._translate()
        root.geometry(previous_geometry)
        root.update_idletasks()


def inspect_modes(path: Path) -> None:
    with closing(Project(path)) as project:
        project.append(saved_exchange("/mode-fixture-complete", _REQUEST, _RESPONSE))
        project.append(saved_exchange("/mode-fixture-partial", _BINARY, _PARTIAL, incomplete=True))
    with closing(Desktop()) as desktop:
        app, root = desktop.app, desktop.root
        request, response = app.request_text, app.response_text
        with patch("wiresift.ui.filedialog.askopenfilename", return_value=str(path)):
            app._open_button.invoke()
        desktop.until(lambda: len(app.history.get_children()) == 2, "recorded mode fixtures visible")
        assert mode(request, "pretty").instate(("disabled",))
        assert "modes" not in app.relay_client_text.master.children

        desktop.search_with_keyboard("mode-fixture-complete", app.history, matches=True)
        selected = app.history.selection()
        desktop.until(lambda: '  "count": 1e+2,\n  "count": -0,' in contents(request),
                      "Pretty keeps duplicate keys and number tokens")
        assert mode(request, "pretty").instate(("selected",))
        assert '  "fixture": [\n    1,' in contents(response)
        press_space(desktop, mode(request, "raw"))
        desktop.until(lambda: contents(request).partition("\n\n")[2] == _REQUEST.decode(), "Raw keeps original body text")
        assert mode(response, "pretty").instate(("selected",)) and app.history.selection() == selected
        assert "X-Fixture: first\nX-Fixture: second" in contents(request)

        press_space(desktop, mode(response, "hex"))
        expected = f"000000  {_RESPONSE[:16].hex(' ')}"
        desktop.until(lambda: expected in contents(response), "Hex reads actual captured body bytes")
        assert "000010" in contents(response) and response.cget("wrap") == "none"
        assert f"\n\n{app.tr('msg_hex_body')}\n" in contents(response)
        saved = contents(response)

        response.master.nametowidget("action").invoke()
        detached = root.nametowidget("detached_response")
        floating = detached.nametowidget("content.text")
        desktop.until(lambda: detached.winfo_viewable() and root.focus_get() == floating, "detached message focus")
        assert contents(floating) == saved and mode(floating, "hex").instate(("selected",))
        assert not mode(response, "hex").winfo_viewable()
        mode(floating, "raw").invoke()
        assert contents(floating).partition("\n\n")[2] == _RESPONSE.decode()
        floating.tag_add("sel", "1.0", "1.4")
        detached.nametowidget("content.action").invoke()
        desktop.until(lambda: not detached.winfo_exists() and root.focus_get() == response, "dock restores message focus")
        assert mode(response, "raw").instate(("selected",)) and response.get("sel.first", "sel.last") == "HTTP"
        assert app.history.selection() == selected

        desktop.search_with_keyboard("mode-fixture-partial", app.history, matches=True)
        mode(response, "pretty").invoke()
        desktop.until(lambda: contents(response).partition("\n\n")[2] == _PARTIAL.decode(),
                      "Pretty leaves a truncated JSON preview unchanged")
        mode(request, "hex").invoke()
        desktop.until(lambda: f"000000  {_BINARY.hex(' ')}" in contents(request), "Hex keeps captured binary octets")
        check_compact_modes(desktop)
        desktop.search_with_keyboard("missing-mode-fixture", app.history, matches=False)
        desktop.until(lambda: mode(request, "hex").instate(("disabled",)), "missing selection disables mode controls")
        assert _PARTIAL.decode() not in contents(response)
    print("Inline HTTP Preview exercised Pretty, Raw, Hex, read-only rendering, and detached transfer.")


def main() -> None:
    if len(sys.argv) > 1:
        run_phase(inspect_modes, Path(sys.argv[1]))
        return
    with TemporaryDirectory(prefix="wiresift-message-modes-") as temporary:
        subprocess.run([sys.executable, "-m", "tests.gui_message_modes_smoke", str(Path(temporary) / "fixture.wiresift")],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
