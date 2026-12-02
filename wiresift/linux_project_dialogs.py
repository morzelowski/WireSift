"""Native GTK project selection and passphrase controls."""

from .project_cipher import ENCRYPTED_PROJECT_SUFFIX


def project_dialog(Gtk, parent, title, accept, cancel, *, opening):
    dialog = Gtk.FileChooserDialog(
        title=title, transient_for=parent, modal=True,
        action=Gtk.FileChooserAction.OPEN if opening else Gtk.FileChooserAction.SAVE,
    )
    dialog.set_name("project-chooser")
    dialog.set_local_only(True)
    dialog.set_select_multiple(False)
    project_filter = Gtk.FileFilter()
    project_filter.set_name("WireSift")
    for suffix in ((".wiresift", ENCRYPTED_PROJECT_SUFFIX) if opening else (".wiresift",)):
        project_filter.add_pattern("*" + "".join(f"[{char}{char.upper()}]" if char.isalpha() else char for char in suffix))
    dialog.add_filter(project_filter)
    dialog.add_button(cancel, Gtk.ResponseType.CANCEL)
    dialog.add_button(accept, Gtk.ResponseType.ACCEPT)
    dialog.set_default_response(Gtk.ResponseType.ACCEPT)
    if not opening:
        dialog.set_current_name("WireSift.wiresift")
        dialog.set_do_overwrite_confirmation(False)
    return dialog


def passphrase_dialog(Gtk, parent, title, label, unlock, cancel):
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.set_name("project-unlock")
    dialog.add_button(cancel, Gtk.ResponseType.CANCEL)
    dialog.add_button(unlock, Gtk.ResponseType.ACCEPT)
    dialog.set_default_response(Gtk.ResponseType.ACCEPT)
    entry = Gtk.Entry()
    entry.set_name("project-passphrase")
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
    dialog.get_content_area().add(entry)
    return dialog, entry


def valid_passphrase(value: str) -> bool:
    return 0 < len(value) <= 1024 and "\0" not in value and len(value.encode("utf-8")) <= 1024
