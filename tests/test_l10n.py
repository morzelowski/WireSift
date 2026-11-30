from pathlib import Path
from string import Formatter
import tempfile
import unittest
from unittest.mock import patch

from wiresift.l10n import LANGUAGES, MESSAGES, load_language, save_language


class LocalizationTest(unittest.TestCase):
    def test_selectable_languages_match_english_keys_and_parameters(self):
        self.assertEqual(LANGUAGES.keys(), MESSAGES.keys())
        for language, messages in MESSAGES.items():
            self.assertEqual(messages.keys(), MESSAGES["en"].keys(), language)
            for key, message in messages.items():
                with self.subTest(language=language, key=key):
                    self.assertTrue(message.strip())
                    fields = {field for _, field, _, _ in Formatter().parse(message) if field}
                    source = {field for _, field, _, _ in Formatter().parse(MESSAGES["en"][key]) if field}
                    self.assertEqual(fields, source)

    def test_language_preference_is_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings" / "preferences.json"
            with patch("wiresift.l10n.configuration_path", return_value=path):
                save_language("pl")
                self.assertEqual(load_language(), "pl")
                save_language("en")
                self.assertEqual(load_language(), "en")
            self.assertEqual(list(path.parent.iterdir()), [path])
