"""Verify GTK's approval remains bound to the file selected by the user."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import Mock, patch

from wiresift.linux_mcp import GtkApproval, _Selection


@unittest.skipUnless(os.name == "posix", "requires POSIX descriptor pinning")
class SelectedProjectTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "selected.wiresift"
        self.path.write_bytes(b"selected synthetic file")
        self.selection = _Selection.choose(self.path)
        self.addCleanup(self.selection.close)
        self.approval = GtkApproval(Mock())
        self.error = Mock()

    def replace_selected_file(self):
        replacement = self.path.with_name("replacement.wiresift")
        replacement.write_bytes(self.path.read_bytes())
        replacement.replace(self.path)

    def test_selected_identity_survives_writes_but_detects_path_replacement(self):
        with self.path.open("ab") as stream:
            stream.write(b"committed fixture updates")
        self.assertTrue(self.selection.still_selected())
        self.replace_selected_file()
        self.assertFalse(self.selection.still_selected())
        original = os.fstat(self.selection.descriptor)
        self.assertEqual((original.st_dev, original.st_ino), self.selection.identity)
        self.assertFalse(os.get_inheritable(self.selection.descriptor))

    def test_replacement_before_open_denies_without_constructing_a_reader(self):
        self.replace_selected_file()
        with patch("wiresift.linux_mcp.ProjectHistoryReader") as reader:
            self.assertIsNone(self.approval._open_reader(None, self.selection, self.error))
            reader.assert_not_called()
        self.error.set_text.assert_called_once()

    def test_replacement_as_reader_opens_closes_the_unapproved_reader(self):
        reader = Mock()

        def replaced(*_args, **_kwargs):
            self.replace_selected_file()
            return reader

        with patch("wiresift.linux_mcp.ProjectHistoryReader", side_effect=replaced):
            self.assertIsNone(self.approval._open_reader(None, self.selection, self.error))
        reader.close.assert_called_once_with()
        self.error.set_text.assert_called_once()

    def test_approval_closes_descriptors_on_reselection_and_cancellation(self):
        gtk, glib = Mock(), Mock()
        self.approval.Gtk, self.approval.GLib = gtk, glib
        dialog = gtk.Dialog.return_value
        responses = gtk.ResponseType
        interrupted = Event()
        chosen = []
        original_choose = _Selection.choose

        def remember_selection(path):
            if chosen:
                with self.assertRaises(OSError):
                    os.fstat(chosen[-1].descriptor)
            selection = original_choose(path)
            chosen.append(selection)
            return selection

        def respond():
            if len(chosen) < 2:
                return responses.APPLY
            os.fstat(chosen[-1].descriptor)
            interrupted.set()
            watch_approval = glib.timeout_add.call_args.args[1]
            self.assertIs(watch_approval(), glib.SOURCE_REMOVE)
            dialog.response.assert_called_once_with(responses.CANCEL)
            return responses.CANCEL

        dialog.run.side_effect = respond
        with patch.object(self.approval, "_choose", return_value=self.path), patch.object(
            _Selection, "choose", side_effect=remember_selection,
        ):
            self.assertIsNone(self.approval.approve(None, interrupted.is_set))
        self.assertEqual(len(chosen), 2)
        with self.assertRaises(OSError):
            os.fstat(chosen[-1].descriptor)
