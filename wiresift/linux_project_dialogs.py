"""Native GTK project selection and passphrase controls."""

from .project_cipher import ENCRYPTED_PROJECT_SUFFIX


def project_dialog(Gtk, parent, title, accept, cancel, *, opening, encrypted_copy=False):
    dialog = Gtk.FileChooserDialog(
        title=title, transient_for=parent, modal=True,
        action=Gtk.FileChooserAction.OPEN if opening else Gtk.FileChooserAction.SAVE,
    )
    dialog.set_name("project-chooser")
    dialog.set_local_only(True)
    dialog.set_select_multiple(False)
    project_filter = Gtk.FileFilter()
    project_filter.set_name("WireSift")
    save_suffix = ENCRYPTED_PROJECT_SUFFIX if encrypted_copy else ".wiresift"
    for suffix in ((".wiresift", ENCRYPTED_PROJECT_SUFFIX) if opening else (save_suffix,)):
        project_filter.add_pattern("*" + "".join(f"[{char}{char.upper()}]" if char.isalpha() else char for char in suffix))
    dialog.add_filter(project_filter)
    dialog.add_button(cancel, Gtk.ResponseType.CANCEL)
    dialog.add_button(accept, Gtk.ResponseType.ACCEPT)
    dialog.set_default_response(Gtk.ResponseType.ACCEPT)
    if not opening:
        dialog.set_current_name("WireSift-copy" + save_suffix if encrypted_copy else "WireSift" + save_suffix)
        dialog.set_do_overwrite_confirmation(False)
    return dialog


def passphrase_dialog(Gtk, parent, title, label, unlock, cancel):
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.set_name("project-unlock")
    dialog.add_button(cancel, Gtk.ResponseType.CANCEL)
    dialog.add_button(unlock, Gtk.ResponseType.ACCEPT)
    dialog.set_default_response(Gtk.ResponseType.ACCEPT)
    entry = _password_entry(Gtk, label, "project-passphrase")
    dialog.get_content_area().add(entry)
    return dialog, entry


def _password_entry(Gtk, label, name):
    entry = Gtk.Entry()
    entry.set_name(name)
    entry.set_visibility(False)
    entry.set_max_length(1025)
    entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
    entry.set_placeholder_text(label)
    entry.get_accessible().set_name(label)
    entry.set_activates_default(True)
    entry.set_margin_top(12)
    entry.set_margin_bottom(12)
    entry.set_margin_start(12)
    entry.set_margin_end(12)
    return entry


def copy_passphrase_dialog(Gtk, parent, title, label, confirm_label, mismatch, save, cancel):
    dialog, entry = passphrase_dialog(Gtk, parent, title, label, save, cancel)
    dialog.set_name("project-copy-passphrase")
    confirmation = _password_entry(Gtk, confirm_label, "project-copy-confirmation")
    contents = dialog.get_content_area()
    contents.add(confirmation)
    warning = Gtk.Label(label=mismatch)
    warning.set_line_wrap(True)
    warning.set_margin_start(12)
    warning.set_margin_end(12)
    warning.set_margin_bottom(12)
    warning.set_no_show_all(True)
    contents.add(warning)

    def update(_entry):
        phrase, repeat = entry.get_text(), confirmation.get_text()
        accepted = valid_passphrase(phrase) and phrase == repeat
        dialog.set_response_sensitive(Gtk.ResponseType.ACCEPT, accepted)
        warning.set_visible(bool(phrase and repeat and not accepted))

    entry.connect("changed", update)
    confirmation.connect("changed", update)
    update(entry)
    return dialog, entry, confirmation


def valid_passphrase(value: str) -> bool:
    try:
        return 0 < len(value) <= 1024 and "\0" not in value and len(value.encode("utf-8")) <= 1024
    except UnicodeEncodeError:
        return False
