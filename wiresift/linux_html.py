"""Run the bundled desktop workspace in GTK and WebKitGTK on Linux."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .linux_capture import CaptureClient
from .project import ENCRYPTED_PROJECT_SUFFIX, valid_annotation_note

_PAGE_URI = "wiresift://desktop/index.html"
_ASSETS = {
    "index.html": "text/html",
    "styles.css": "text/css",
    "app.js": "text/javascript",
    "locales.js": "text/javascript",
}
_POLICY = (
    "default-src 'none'; script-src wiresift:; style-src 'unsafe-inline' wiresift:; "
    "base-uri 'none'; form-action 'none'; frame-src 'none'; child-src 'none'; frame-ancestors 'none'; "
    "connect-src 'none'; worker-src 'none'; object-src 'none'; img-src 'none'"
)
_PROJECT_ACTIONS = {"open", "create"}
_CAPTURE_ACTIONS = {"captureStart", "captureStatus", "captureStop"}
_CAPTURE_ERRORS = {
    "capture_unavailable", "capture_start_failed", "capture_stop_failed", "capture_unconfirmed",
    "project_busy", "project_changed", "unlock_failed", "encryption_unavailable", "invalid_request",
}
_REQUEST_KEYS = {
    "open": {"action", "locale"}, "create": {"action", "locale"},
    "history": {"action", "query", "before"}, "resources": {"action", "before"},
    "message": {"action", "id"}, "annotate": {"action", "id", "note", "bookmarked"},
    "captureStart": {"action", "bindHost", "port"},
    "captureStatus": {"action"}, "captureStop": {"action"},
}
_ERRORS = {
    "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
    "unlock_failed", "encryption_unavailable", "project_create_failed", "project_created_unavailable", "project_exists",
    "annotation_save_failed", "annotation_save_unconfirmed",
}
_COMMAND_LIMIT = 8192
_ANNOTATION_LIMIT = 32768
_REPLY_LIMIT = 512 * 1024
_STDIN_HELPER = (
    "import runpy, sys; sys.path[:0] = sys.argv[1:3]; del sys.argv[1:3]; "
    "runpy.run_module(sys.argv.pop(1), run_name='__main__')"
)
_CAPABILITIES = f"""
if (window === window.top && location.href === {json.dumps(_PAGE_URI)}) {{
    Object.defineProperty(window, "wiresiftCapabilities", {{ value: Object.freeze({{capture: true}}) }});
}}
"""
_LABELS = {
    "en": ("Open project", "Open", "New project", "Create", "Cancel", "Unlock encrypted project", "Passphrase", "Unlock"),
    "pl": ("Otwórz projekt", "Otwórz", "Nowy projekt", "Utwórz", "Anuluj", "Odblokuj zaszyfrowany projekt", "Hasło", "Odblokuj"),
    "de": ("Projekt öffnen", "Öffnen", "Neues Projekt", "Erstellen", "Abbrechen",
           "Verschlüsseltes Projekt entsperren", "Passphrase", "Entsperren"),
    "fr": ("Ouvrir un projet", "Ouvrir", "Nouveau projet", "Créer", "Annuler",
           "Déverrouiller le projet chiffré", "Phrase secrète", "Déverrouiller"),
    "pt-BR": ("Abrir projeto", "Abrir", "Novo projeto", "Criar", "Cancelar",
              "Desbloquear projeto criptografado", "Senha", "Desbloquear"),
}


@dataclass(frozen=True)
class _Selection:
    path: Path
    stamp: str | None = None
    passphrase: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _Request:
    fields: dict
    context: object
    reply: object

    @property
    def action(self) -> str:
        return self.fields["action"]


def _gtk_bindings():
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    gi.require_version("JavaScriptCore", "4.1")
    gi.require_version("Soup", "3.0")
    from gi.repository import Gio, GLib, Gtk, JavaScriptCore, Soup, WebKit2

    return Gio, GLib, Gtk, JavaScriptCore, Soup, WebKit2


def _valid_identifier(value) -> bool:
    return (
        isinstance(value, str) and 1 <= len(value) <= 19 and value.isascii() and value.isdecimal()
        and value[0] != "0" and int(value) <= 2**63 - 1
    )


def _valid_passphrase(value: str) -> bool:
    return 0 < len(value) <= 1024 and "\0" not in value and len(value.encode("utf-8")) <= 1024


def _parse_request(raw: str | None) -> dict | None:
    try:
        if not isinstance(raw, str) or len(raw) > _ANNOTATION_LIMIT:
            return None
        fields = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict) or not isinstance(action := fields.get("action"), str):
        return None
    allowed = _REQUEST_KEYS.get(action)
    if allowed is None or fields.keys() - allowed:
        return None
    if action in _PROJECT_ACTIONS:
        if "locale" in fields and (not isinstance(fields["locale"], str) or fields["locale"] not in _LABELS):
            return None
    elif action in _CAPTURE_ACTIONS:
        if fields.keys() != allowed:
            return None
        if action == "captureStart" and (
            fields["bindHost"] not in ("127.0.0.1", "::1") or type(fields["port"]) is not int
            or not 0 <= fields["port"] <= 65535
        ):
            return None
    elif action in ("history", "resources"):
        before = fields.get("before")
        query = fields.get("query", "")
        if before is not None and not _valid_identifier(before):
            return None
        if not isinstance(query, str) or len(query) > 256 or "\0" in query:
            return None
        try:
            query.encode("utf-8")
        except UnicodeEncodeError:
            return None
    else:
        if not _valid_identifier(fields.get("id")):
            return None
        if action == "annotate" and (
            not valid_annotation_note(fields.get("note")) or type(fields.get("bookmarked")) is not bool
        ):
            return None
    return fields


def _failure(error: str) -> dict:
    return {"ok": False, "error": error}


def _default_error(action: str) -> str:
    if action == "create":
        return "project_create_failed"
    if action == "annotate":
        return "annotation_save_unconfirmed"
    return "project_read_failed"


def _helper_arguments(module: str, *arguments: str) -> tuple[str, ...]:
    root = Path(__file__).resolve().parents[1]
    companion = root.with_name("wiresift") if root == Path("/usr/lib/wiresift-html") else root
    return (sys.executable, "-I", "-c", _STDIN_HELPER, str(root), str(companion), module, *arguments)


def _run_project(selection: _Selection, fields: dict) -> dict:
    """Use the shared project backend with an 8-second process deadline and private stdin."""
    action = fields["action"]
    mode = {"create": "create", "annotate": "annotate"}.get(action, "read")
    payload = {key: value for key, value in fields.items() if key != "locale"}
    if selection.passphrase is not None:
        payload["_passphrase"] = selection.passphrase
    stamp = (selection.stamp,) if selection.stamp is not None else ()
    arguments = _helper_arguments("wiresift.desktop_project", f"--desktop-project-{mode}", str(selection.path), *stamp)
    error = _default_error(action)
    try:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) > (_ANNOTATION_LIMIT if action == "annotate" else _COMMAND_LIMIT):
            return _failure("invalid_request")
        result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=8)
        if len(result.stdout) > _REPLY_LIMIT:
            return _failure(error)
        reply = json.loads(result.stdout)
        if isinstance(reply, dict) and type(reply.get("ok")) is bool:
            return reply
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    return _failure(error)


def _stopped_capture() -> dict:
    return {"state": "stopped", "address": "", "saved": 0, "skipped": 0, "failed": 0, "writerFailed": False}


def _verify_capture(result: dict, action: str) -> dict:
    if not result["ok"]:
        code = result.get("error")
        allowed = _CAPTURE_ERRORS if action == "captureStart" else {"capture_stop_failed", "project_changed"}
        return _failure(code if isinstance(code, str) and code in allowed else "capture_unconfirmed")
    capture = result.get("capture")
    keys = {"state", "address", "saved", "skipped", "failed", "writerFailed"}
    if not isinstance(capture, dict) or capture.keys() != keys:
        return _failure("capture_unconfirmed")
    state, address = capture["state"], capture["address"]
    if state not in ("running", "stopped") or not isinstance(address, str) or type(capture["writerFailed"]) is not bool:
        return _failure("capture_unconfirmed")
    if state == "running" or address:
        authority, separator, port = address.rpartition(":")
        if (not separator or authority not in ("127.0.0.1", "[::1]") or not 1 <= len(port) <= 5
                or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535 or str(int(port)) != port):
            return _failure("capture_unconfirmed")
    if any(type(capture[key]) is not int or not 0 <= capture[key] <= 2**53 - 1 for key in ("saved", "skipped", "failed")):
        return _failure("capture_unconfirmed")
    if (action == "captureStart" and state != "running") or (action == "captureStop" and state != "stopped"):
        return _failure("capture_unconfirmed")
    if state == "stopped":
        stamp = result.get("_projectStamp")
        if not isinstance(stamp, str) or not 1 <= len(stamp) <= 160:
            return _failure("capture_unconfirmed")
        return {"ok": True, "capture": capture, "_projectStamp": stamp}
    return {"ok": True, "capture": capture}


def _run_capture(client: CaptureClient, selection: _Selection, fields: dict) -> tuple[dict, bool]:
    action = fields["action"]
    payload = dict(fields)
    if action == "captureStart":
        payload.update(_projectPath=str(selection.path), _projectStamp=selection.stamp)
        if selection.passphrase is not None:
            payload["_passphrase"] = selection.passphrase
    try:
        result = _verify_capture(client.exchange(payload), action)
    except (OSError, ValueError, RecursionError):
        result = _failure("capture_unconfirmed")
    keep = (result.get("error") == "capture_stop_failed" or result.get("capture", {}).get("state") == "running")
    if keep and client.alive:
        return result, True
    orderly = client.close()
    if keep or not orderly:
        result = _failure("capture_unconfirmed")
    return result, client.alive


def _cleanup_capture(client: CaptureClient) -> tuple[dict, bool]:
    client.close()
    return _failure("capture_unconfirmed"), client.alive


class DesktopWindow:
    """Own one isolated WebKit view and the project scope granted by its native chooser."""

    def __init__(self) -> None:
        self.Gio, self.GLib, self.Gtk, self.JavaScriptCore, self.Soup, self.WebKit = _gtk_bindings()
        if not self.Gtk.init_check(None)[0]:
            raise RuntimeError("The GTK desktop display is unavailable.")
        self._selected = None
        self._pending = None
        self._dialog = None
        self._capture: CaptureClient | None = None
        self._settled_capture = _stopped_capture()
        self._closed = False
        self._navigation_allowed = False
        self._document_ready = False
        self._shown = False
        self.startup_failed = False
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="wiresift-html")
        assets = Path(__file__).with_name("desktop_html").resolve(strict=True)
        self._assets = {}
        for filename, mime in _ASSETS.items():
            path = (assets / filename).resolve(strict=True)
            if path.parent != assets or path.stat().st_size > _REPLY_LIMIT:
                raise RuntimeError("A bundled desktop asset is invalid.")
            self._assets[f"wiresift://desktop/{filename}"] = (path.read_bytes(), mime)

        self._context = self.WebKit.WebContext.new_ephemeral()
        security = self._context.get_security_manager()
        security.register_uri_scheme_as_secure("wiresift")
        security.register_uri_scheme_as_cors_enabled("wiresift")
        self._context.register_uri_scheme("wiresift", self._serve_asset)
        self._manager = self.WebKit.UserContentManager()
        self._manager.add_script(self.WebKit.UserScript.new(
            _CAPABILITIES, self.WebKit.UserContentInjectedFrames.TOP_FRAME,
            self.WebKit.UserScriptInjectionTime.START, [_PAGE_URI], None,
        ))
        self._bridge_handler = self._manager.connect("script-message-with-reply-received::wiresift", self._receive)
        if not self._manager.register_script_message_handler_with_reply("wiresift", None):
            raise RuntimeError("The desktop bridge could not be registered.")
        self.web_view = self.WebKit.WebView(web_context=self._context, user_content_manager=self._manager)
        settings = self.web_view.get_settings()
        settings.set_enable_developer_extras(False)
        settings.set_javascript_can_open_windows_automatically(False)
        settings.set_javascript_can_access_clipboard(False)
        self.web_view.connect("decide-policy", self._navigation_policy)
        self.web_view.connect("load-changed", self._load_changed)
        self.web_view.connect("load-failed", self._load_failed)
        self.web_view.connect("web-process-terminated", self._web_process_terminated)
        self.web_view.connect("permission-request", self._deny_permission)
        self.web_view.connect("context-menu", lambda *_args: True)
        self.window = self.Gtk.Window(title="WireSift")
        self.window.set_default_size(1200, 780)
        self.window.set_size_request(720, 480)
        self.window.add(self.web_view)
        self.window.connect("destroy", self._closed_window)
        self._filter_cache = TemporaryDirectory(prefix="wiresift-html-policy-")
        self._filter_store = self.WebKit.UserContentFilterStore.new(self._filter_cache.name)
        self._filter_cancellable = self.Gio.Cancellable.new()

    def show(self) -> None:
        if self._closed or self._shown:
            return
        self._shown = True
        self.window.show_all()
        rules = [{"trigger": {"url-filter": ".*"}, "action": {"type": "block"}}]
        for uri in self._assets:
            pattern = "^" + uri.replace(".", "\\.") + "$"
            rules.append({
                "trigger": {"url-filter": pattern, "url-filter-is-case-sensitive": True},
                "action": {"type": "ignore-previous-rules"},
            })
        source = self.GLib.Bytes.new(json.dumps(rules).encode("utf-8"))
        self._filter_store.save("bundled-only", source, self._filter_cancellable, self._policy_ready, None)

    def _policy_ready(self, store, result, _data) -> None:
        if self._closed:
            return
        try:
            self._manager.add_filter(store.save_finish(result))
        except self.GLib.Error:
            self.startup_failed = True
            self.window.destroy()
            return
        self._navigation_allowed = True
        self.web_view.load_uri(_PAGE_URI)

    def _serve_asset(self, request, *_args) -> None:
        asset = self._assets.get(request.get_uri())
        if self._closed or request.get_web_view() != self.web_view or request.get_http_method() != "GET" or asset is None:
            request.finish_error(self.GLib.Error.new_literal(self.Gio.io_error_quark(), "Unavailable", self.Gio.IOErrorEnum.NOT_FOUND))
            return
        data, mime = asset
        stream = self.Gio.MemoryInputStream.new_from_bytes(self.GLib.Bytes.new(data))
        response = self.WebKit.URISchemeResponse.new(stream, len(data))
        response.set_content_type(mime)
        response.set_status(200, None)
        headers = self.Soup.MessageHeaders.new(self.Soup.MessageHeadersType.RESPONSE)
        headers.append("Content-Type", f"{mime}; charset=UTF-8")
        headers.append("Content-Security-Policy", _POLICY)
        headers.append("X-Content-Type-Options", "nosniff")
        response.set_http_headers(headers)
        request.finish_with_response(response)

    def _navigation_policy(self, _view, decision, kind) -> bool:
        policy = self.WebKit.PolicyDecisionType
        if kind == policy.RESPONSE and decision.get_request().get_uri() in self._assets:
            decision.use()
        elif kind == policy.NAVIGATION_ACTION and self._navigation_allowed:
            uri = decision.get_navigation_action().get_request().get_uri()
            self._navigation_allowed = False
            if uri == _PAGE_URI:
                decision.use()
            else:
                decision.ignore()
        else:
            decision.ignore()
        return True

    def _load_changed(self, view, event) -> None:
        if event == self.WebKit.LoadEvent.COMMITTED:
            self._document_ready = view.get_uri() == _PAGE_URI

    def _load_failed(self, _view, _event, uri, _error) -> bool:
        if not self._document_ready and uri == _PAGE_URI:
            self.startup_failed = True
            self.window.destroy()
        return True

    def _web_process_terminated(self, _view, _reason) -> None:
        if not self._closed:
            self.startup_failed = True
            self.window.destroy()

    @staticmethod
    def _deny_permission(_view, request) -> bool:
        request.deny()
        return True

    def _closed_window(self, _window) -> None:
        self._closed = True
        self._pending = self._selected = None
        self._manager.unregister_script_message_handler("wiresift")
        self._manager.disconnect(self._bridge_handler)
        if self._dialog is not None:
            self._dialog.destroy()
            self._dialog = None
        self._filter_cancellable.cancel()
        self._filter_cache.cleanup()
        capture, self._capture = self._capture, None
        if capture is not None:
            capture.request_close()
            self._executor.submit(capture.close)
        # A helper already executing an authorized operation has its own 8-second deadline.
        self._executor.shutdown(wait=False, cancel_futures=capture is None)
        if self.Gtk.main_level():
            self.Gtk.main_quit()

    def _send_reply(self, context, reply, result: dict) -> None:
        value = self.JavaScriptCore.Value.new_from_json(context, json.dumps(result, ensure_ascii=True))
        reply.return_value(value)

    def _receive(self, _manager, value, reply) -> bool:
        if self._closed:
            return True
        context = value.get_context()
        if not self._document_ready or self.web_view.get_uri() != _PAGE_URI or not value.is_object():
            self._send_reply(context, reply, _failure("invalid_request"))
            return True
        try:
            fields = _parse_request(value.to_json(0))
        except (TypeError, self.GLib.Error):
            fields = None
        if self._pending is None and self._capture is not None and self._selected is None and not self._capture.alive:
            self._capture = None
        if fields is None:
            self._send_reply(context, reply, _failure("invalid_request"))
        elif self._pending is not None:
            self._send_reply(context, reply, _failure("busy"))
        elif self._capture is not None and fields["action"] not in {"captureStatus", "captureStop"}:
            self._send_reply(context, reply, _failure("capture_unconfirmed" if self._selected is None else "project_busy"))
        elif fields["action"] not in _PROJECT_ACTIONS and self._selected is None and self._capture is None:
            self._send_reply(context, reply, _failure("no_project"))
        else:
            self._pending = _Request(fields, context, reply.ref())
            if self._pending.action in _PROJECT_ACTIONS:
                self._choose_project()
            elif self._pending.action in _CAPTURE_ACTIONS:
                self._start_capture_worker(self._selected)
            else:
                self._start_worker(self._selected)
        return True

    def _dialog_labels(self):
        requested = self._pending.fields.get("locale")
        if requested is not None:
            return _LABELS[requested]
        for tag in self.GLib.get_language_names():
            language = tag.lower().split("_", 1)[0].split("-", 1)[0]
            key = "pt-BR" if language == "pt" else language
            if key in _LABELS:
                return _LABELS[key]
        return _LABELS["en"]

    def _choose_project(self) -> None:
        opening = self._pending.action == "open"
        open_title, open_label, new_title, create_label, cancel, *_rest = self._dialog_labels()
        actions = self.Gtk.FileChooserAction
        responses = self.Gtk.ResponseType
        dialog = self.Gtk.FileChooserDialog(
            title=open_title if opening else new_title, transient_for=self.window, modal=True,
            action=actions.OPEN if opening else actions.SAVE,
        )
        dialog.set_name("project-chooser")
        dialog.set_local_only(True)
        dialog.set_select_multiple(False)
        project_filter = self.Gtk.FileFilter()
        project_filter.set_name("WireSift")
        for suffix in ((".wiresift", ENCRYPTED_PROJECT_SUFFIX) if opening else (".wiresift",)):
            project_filter.add_pattern("*" + "".join(f"[{char}{char.upper()}]" if char.isalpha() else char for char in suffix))
        dialog.add_filter(project_filter)
        dialog.add_button(cancel, responses.CANCEL)
        dialog.add_button(open_label if opening else create_label, responses.ACCEPT)
        dialog.set_default_response(responses.ACCEPT)
        if not opening:
            dialog.set_current_name("WireSift.wiresift")
            dialog.set_do_overwrite_confirmation(False)
        dialog.connect("response", self._chosen_project)
        self._dialog = dialog
        dialog.show()

    def _chosen_project(self, dialog, response) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        filename = dialog.get_filename() if accepted else None
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
            return
        path = Path(filename) if filename else Path()
        suffix = path.suffix.casefold()
        if self._pending.action == "create" and path.is_absolute() and not suffix:
            path = path.with_suffix(".wiresift")
            suffix = ".wiresift"
        if not path.is_absolute() or (
            suffix != ".wiresift" and not (self._pending.action == "open" and suffix == ENCRYPTED_PROJECT_SUFFIX)
        ):
            self._complete(_failure("unsupported_project"))
        elif suffix == ENCRYPTED_PROJECT_SUFFIX:
            self._prompt_passphrase(path)
        else:
            self._start_worker(_Selection(path))

    def _prompt_passphrase(self, path: Path) -> None:
        _open_title, _open_label, _new_title, _create_label, cancel, title, label, unlock = self._dialog_labels()
        responses = self.Gtk.ResponseType
        dialog = self.Gtk.Dialog(title=title, transient_for=self.window, modal=True)
        dialog.set_name("project-unlock")
        dialog.add_button(cancel, responses.CANCEL)
        dialog.add_button(unlock, responses.ACCEPT)
        dialog.set_default_response(responses.ACCEPT)
        entry = self.Gtk.Entry()
        entry.set_name("project-passphrase")
        entry.set_visibility(False)
        entry.set_max_length(1025)
        entry.set_input_purpose(self.Gtk.InputPurpose.PASSWORD)
        entry.set_placeholder_text(label)
        entry.get_accessible().set_name(label)
        entry.set_activates_default(True)
        entry.set_margin_top(12)
        entry.set_margin_bottom(12)
        entry.set_margin_start(12)
        entry.set_margin_end(12)
        dialog.get_content_area().add(entry)
        dialog.connect("response", self._entered_passphrase, entry, path)
        self._dialog = dialog
        dialog.show_all()
        entry.grab_focus()

    def _entered_passphrase(self, dialog, response, entry, path: Path) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        passphrase = entry.get_text() if accepted else ""
        entry.set_text("")
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
        elif not _valid_passphrase(passphrase):
            self._complete(_failure("unlock_failed"))
        else:
            self._start_worker(_Selection(path, passphrase=passphrase))

    def _start_worker(self, selection: _Selection) -> None:
        request = self._pending

        def queue_reply(finished):
            if not self._closed:
                self.GLib.idle_add(self._operation_ready, request, selection, finished)

        future = self._executor.submit(_run_project, selection, request.fields)
        future.add_done_callback(queue_reply)

    def _start_capture_worker(self, selection: _Selection | None) -> None:
        request = self._pending
        if request.action == "captureStart":
            if selection is None or selection.stamp is None:
                self._complete(_failure("project_changed"))
                return
            self._capture = CaptureClient(_helper_arguments("wiresift.desktop_capture"))
        client = self._capture
        if client is None:
            self._complete({"ok": True, "capture": self._settled_capture})
            return

        def queue_reply(finished):
            if not self._closed:
                self.GLib.idle_add(self._capture_ready, request, selection, client, finished)

        future = (self._executor.submit(_run_capture, client, selection, request.fields)
                  if selection is not None else self._executor.submit(_cleanup_capture, client))
        future.add_done_callback(queue_reply)

    def _capture_ready(self, request: _Request, selection: _Selection | None, client: CaptureClient, future) -> bool:
        if self._closed or self._pending is not request or self._capture is not client:
            return False
        try:
            result, keep = future.result()
        except Exception:
            result, keep = _failure("capture_unconfirmed"), True
            self._executor.submit(client.close)
        self._capture = client if keep else None
        if result.get("error") in {"project_changed", "capture_unconfirmed"}:
            self._selected = None
        stamp = result.pop("_projectStamp", None)
        if stamp is not None and selection is not None:
            self._selected = _Selection(selection.path, stamp, selection.passphrase)
            self._settled_capture = result["capture"]
        self._complete(result)
        return False

    def _operation_ready(self, request: _Request, selection: _Selection, future) -> bool:
        if self._closed or self._pending is not request:
            return False
        try:
            result = future.result()
        except Exception:
            result = _failure(_default_error(request.action))
        action = request.action
        fallback = _default_error(action)
        if not result["ok"]:
            error = result.get("error")
            if not isinstance(error, str) or error not in _ERRORS:
                error = fallback
            if action not in _PROJECT_ACTIONS and error in {"project_changed", "annotation_save_unconfirmed"}:
                self._selected = None
            self._complete(_failure(error))
            return False
        stamp = result.pop("_projectStamp", None)
        result.pop("_passphrase", None)
        if action in _PROJECT_ACTIONS or action == "annotate":
            if not isinstance(stamp, str) or not 1 <= len(stamp) <= 160 or (
                action == "annotate" and (result.get("id") != request.fields["id"] or not isinstance(result.get("annotation"), dict))
            ):
                if action == "annotate":
                    self._selected = None
                self._complete(_failure(fallback))
                return False
            self._selected = _Selection(selection.path, stamp, selection.passphrase)
            if action in _PROJECT_ACTIONS:
                self._settled_capture = _stopped_capture()
        self._complete(result)
        return False

    def _complete(self, result: dict) -> None:
        request, self._pending = self._pending, None
        if not self._closed and request is not None:
            self._send_reply(request.context, request.reply, result)


def main() -> None:
    try:
        desktop = DesktopWindow()
        desktop.show()
        desktop.Gtk.main()
    except (ImportError, OSError, RuntimeError, ValueError):
        raise SystemExit("WireSift requires GTK 3 and WebKitGTK 4.1 with a graphical session.") from None
    if desktop.startup_failed:
        raise SystemExit("WireSift could not load its bundled desktop workspace.")


if __name__ == "__main__":
    main()
