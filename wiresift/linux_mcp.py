"""Run the read-only MCP session with native GTK project consent."""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
import os
from pathlib import Path
from queue import Empty
import stat
import sys

from .l10n import load_language, translate
from .linux_project_dialogs import passphrase_dialog, project_dialog, valid_passphrase
from .mcp_history import ProjectHistoryReader
from .mcp_stdio import HistoryServer, Stdio, _error
from .project import PROJECT_ERRORS, ProjectFormatError
from .project_cipher import (
    ENCRYPTED_PROJECT_SUFFIX, ProjectEncryptionUnavailable, ProjectUnlockError, require_sqlcipher,
)

_POLL_SECONDS = 0.05
_CLIENT_DISPLAY_LIMIT = 80


def _regular_identity(info: os.stat_result) -> tuple[int, int]:
    if not stat.S_ISREG(info.st_mode):
        raise OSError("Expected a regular project file")
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class _Selection:
    path: Path
    identity: tuple[int, int]
    descriptor: int

    @classmethod
    def choose(cls, path: Path) -> _Selection:
        resolved = path.resolve(strict=True)
        if resolved.suffix.casefold() not in (".wiresift", ENCRYPTED_PROJECT_SUFFIX):
            raise OSError("Unsupported project extension")
        # Keep the selected inode alive until the verified reader owns its connection.
        descriptor = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            return cls(resolved, _regular_identity(os.fstat(descriptor)), descriptor)
        except BaseException:
            os.close(descriptor)
            raise

    def close(self) -> None:
        os.close(self.descriptor)

    def still_selected(self) -> bool:
        try:
            return _regular_identity(self.path.stat(follow_symlinks=False)) == self.identity
        except OSError:
            return False


class GtkApproval:
    """Keep the project chooser, reader and stop control on the native thread."""

    def __init__(self, revoke):
        self._revoke = revoke
        self._tr = partial(translate, load_language())
        self._sharing = None
        self._picker = None
        self.Gtk = None
        self.GLib = None

    def _init_desktop(self):
        if self.Gtk is None:
            try:
                import gi

                gi.require_version("Gtk", "3.0")
                from gi.repository import GLib, Gtk
            except (ImportError, ValueError):
                return False
            if not Gtk.init_check(None)[0]:
                return False
            self.GLib, self.Gtk = GLib, Gtk
        return True

    def _text(self, content, text):
        label = self.Gtk.Label(label=text, xalign=0, wrap=True)
        content.pack_start(label, False, False, 0)
        return label

    def _content(self, dialog):
        content = dialog.get_content_area()
        content.set_spacing(8)
        content.set_border_width(14)
        dialog.set_default_size(420, -1)
        return content

    def _choose(self, parent):
        tr = self._tr
        dialog = project_dialog(self.Gtk, parent, tr("project_open"), tr("open"), tr("cancel"), opening=True)
        self._picker = dialog
        try:
            filename = dialog.get_filename() if dialog.run() == self.Gtk.ResponseType.ACCEPT else None
            return Path(filename) if filename else None
        finally:
            self._picker = None
            dialog.destroy()

    def _unlock(self, parent):
        tr = self._tr
        dialog, entry = passphrase_dialog(
            self.Gtk, parent, tr("encrypted_unlock"), tr("encrypted_password"), tr("encrypted_unlock_action"), tr("cancel"),
        )
        self._picker = dialog
        try:
            dialog.show_all()
            entry.grab_focus()
            return entry.get_text() if dialog.run() == self.Gtk.ResponseType.ACCEPT else None
        finally:
            entry.set_text("")
            self._picker = None
            dialog.destroy()

    def approve(self, client_name, interrupted):
        if interrupted() or not self._init_desktop():
            return None
        name = client_name or ""
        display_name = "".join(character for character in name[:_CLIENT_DISPLAY_LIMIT] if character.isprintable()).strip()
        tr = self._tr
        if display_name and len(name) > _CLIENT_DISPLAY_LIMIT:
            display_name += "…"
        display_name = display_name or tr("mcp_client_unknown")
        Gtk, GLib = self.Gtk, self.GLib
        dialog = Gtk.Dialog(title=tr("mcp_approval_title"), modal=True)
        content = self._content(dialog)
        self._text(content, tr("mcp_approval_scope"))
        self._text(content, tr("mcp_client_reported"))
        self._text(content, display_name)
        self._text(content, tr("project"))
        selected = self._text(content, "—")
        error = self._text(content, "")
        browse = dialog.add_button(tr("mcp_choose_project"), Gtk.ResponseType.APPLY)
        dialog.add_button(tr("mcp_deny"), Gtk.ResponseType.CANCEL)
        dialog.add_button(tr("mcp_allow"), Gtk.ResponseType.ACCEPT)
        dialog.set_response_sensitive(Gtk.ResponseType.ACCEPT, False)
        dialog.show_all()
        browse.grab_focus()

        def watch_approval():
            if interrupted():
                if self._picker is not None:
                    self._picker.response(Gtk.ResponseType.CANCEL)
                dialog.response(Gtk.ResponseType.CANCEL)
                return GLib.SOURCE_REMOVE
            return GLib.SOURCE_CONTINUE

        timer = GLib.timeout_add(round(_POLL_SECONDS * 1000), watch_approval)
        selection, reader = None, None
        try:
            while not interrupted():
                response = dialog.run()
                if response == Gtk.ResponseType.APPLY:
                    chosen = self._choose(dialog)
                    if chosen is not None and not interrupted():
                        if selection is not None:
                            selection.close()
                            selection = None
                        try:
                            selection = _Selection.choose(chosen)
                        except (OSError, RuntimeError):
                            selection = None
                        path = selection.path if selection is not None else chosen
                        selected.set_text("".join(char for char in str(path) if char.isprintable()))
                        dialog.set_response_sensitive(Gtk.ResponseType.ACCEPT, selection is not None)
                        error.set_text("" if selection is not None else tr("project_invalid"))
                elif response == Gtk.ResponseType.ACCEPT and selection is not None and not interrupted():
                    reader = self._open_reader(dialog, selection, error)
                    if reader is not None:
                        break
                else:
                    break
        finally:
            if selection is not None:
                selection.close()
            if GLib.MainContext.default().find_source_by_id(timer) is not None:
                GLib.source_remove(timer)
            dialog.destroy()

        if reader is None:
            return None
        try:
            if interrupted():
                reader.close()
                return None
            self._show_sharing(display_name, selection.path.name)
        except Exception:
            reader.close()
            self.dismiss()
            raise
        return reader

    def _open_reader(self, parent, selection, error):
        tr = self._tr
        password = None
        path = selection.path
        if not selection.still_selected():
            error.set_text(tr("project_invalid"))
            return None
        try:
            if path.suffix.casefold() == ENCRYPTED_PROJECT_SUFFIX:
                require_sqlcipher()
                password = self._unlock(parent)
                if password is None:
                    return None
                if not valid_passphrase(password):
                    error.set_text(tr("encrypted_unlock_failed"))
                    return None
                if not selection.still_selected():
                    error.set_text(tr("project_invalid"))
                    return None
            reader = ProjectHistoryReader(path, password=password, prefer_closed_snapshot=True)
            if selection.still_selected():
                return reader
            reader.close()
            error.set_text(tr("project_invalid"))
        except ProjectEncryptionUnavailable:
            error.set_text(tr("encrypted_unavailable"))
        except ProjectUnlockError:
            error.set_text(tr("encrypted_unlock_failed"))
        except ProjectFormatError:
            error.set_text(tr("project_invalid"))
        except PROJECT_ERRORS:
            error.set_text(tr("project_error"))
        return None

    def _show_sharing(self, name, project_name):
        Gtk, tr = self.Gtk, self._tr
        dialog = Gtk.Dialog(title=tr("mcp_sharing_title"))
        self._sharing = dialog
        dialog.set_keep_above(True)
        content = self._content(dialog)
        self._text(content, tr("mcp_sharing_status"))
        self._text(content, tr("mcp_client_reported"))
        self._text(content, name)
        self._text(content, tr("mcp_shared_project", name="".join(char for char in project_name if char.isprintable())))
        dialog.add_button(tr("mcp_stop_sharing"), Gtk.ResponseType.CLOSE)
        dialog.set_default_response(Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda window, _response: window.destroy())
        dialog.connect("destroy", self._closed_sharing)
        dialog.show_all()

    def _closed_sharing(self, dialog):
        if self._sharing is dialog:
            self._sharing = None
            self._revoke()

    def dismiss(self):
        sharing, self._sharing = self._sharing, None
        if sharing is not None:
            sharing.destroy()

    def poll_desktop(self):
        if self.GLib is not None:
            context = self.GLib.MainContext.default()
            for _ in range(8):
                if not context.pending():
                    break
                context.iteration(False)


def run_stdio() -> int:
    if sys.stdin is None or sys.stdout is None:
        return 1
    transport = Stdio(sys.stdin.fileno(), sys.stdout.fileno())
    approval = GtkApproval(transport.closed.set)
    server = HistoryServer(approval.approve, approval.dismiss)
    try:
        while not transport.closed.is_set():
            approval.poll_desktop()
            server.reconcile_approval()
            try:
                request = transport.requests.get(timeout=_POLL_SECONDS)
            except Empty:
                continue
            approval.poll_desktop()

            def interrupted():
                return transport.closed.is_set() or request.cancelled.is_set()

            try:
                reply = server.respond(request, interrupted)
            except Exception:
                reply = _error(request.id, -32603, "WireSift could not process the request")
            approval.poll_desktop()
            transport.send(request, reply)
    finally:
        transport.closed.set()
        server.close()
        approval.dismiss()
    return 0
