from collections import Counter
from pathlib import Path
from string import Formatter
import tempfile
import unittest
from unittest.mock import patch

from wiresift.l10n import DATE_FORMATS, LANGUAGES, MESSAGES, load_language, number, save_language


class LocalizationTest(unittest.TestCase):
    def test_selectable_languages_match_english_keys_and_parameters(self):
        self.assertEqual(LANGUAGES.keys(), MESSAGES.keys())
        self.assertEqual(LANGUAGES.keys(), DATE_FORMATS.keys())
        for language, messages in MESSAGES.items():
            self.assertEqual(messages.keys(), MESSAGES["en"].keys(), language)
            for key, message in messages.items():
                with self.subTest(language=language, key=key):
                    self.assertTrue(message.strip())
                    fields = Counter((field, spec, conv) for _, field, spec, conv in Formatter().parse(message) if field)
                    source = Counter(
                        (field, spec, conv) for _, field, spec, conv in Formatter().parse(MESSAGES["en"][key]) if field
                    )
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

    def test_selects_brazilian_portuguese_and_falls_back_to_english(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.json"
            with patch("wiresift.l10n.configuration_path", return_value=path), patch("sys.platform", "linux"):
                with patch.dict("os.environ", {"LC_ALL": "pt_BR.UTF-8"}):
                    self.assertEqual(load_language(), "pt-BR")
                with patch.dict("os.environ", {"LC_ALL": "pt_PT.UTF-8"}):
                    self.assertEqual(load_language(), "en")

    def test_formats_grouping_and_decimal_separator(self):
        self.assertEqual(number("en", 1234.5, 1), "1,234.5")
        self.assertEqual(number("pl", 1234.5, 1), "1\u00a0234,5")
        self.assertEqual(number("de", 1234.5, 1), "1.234,5")
        self.assertEqual(number("fr", 1234.5, 1), "1\u202f234,5")
        self.assertEqual(number("pt-BR", 1234.5, 1), "1.234,5")
