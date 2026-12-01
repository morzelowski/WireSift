from collections import Counter
from pathlib import Path
from string import Formatter
import json
import tempfile
import unittest
from unittest.mock import patch

from wiresift.l10n import DATE_FORMATS, LANGUAGES, MESSAGES, load_language, load_theme, number, save_language, save_theme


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

    def test_theme_and_language_updates_preserve_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            appearance = path.with_name("appearance.json")
            path.write_text('{"language": "pl", "example": ["żółć"]}', encoding="utf-8")
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_theme(), "light")
                save_theme("dark")
                self.assertEqual(load_language(), "pl")
                save_language("pt-BR")
                self.assertEqual(load_theme(), "dark")
                save_theme("light")
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {
                "language": "pt-BR", "example": ["żółć"],
            })
            self.assertEqual(json.loads(appearance.read_text(encoding="utf-8")), {"theme": "light"})
            self.assertEqual(set(path.parent.iterdir()), {path, appearance})

    def test_theme_defaults_to_light_when_preference_is_missing_or_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            appearance = path.with_name("appearance.json")
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_theme(), "light")
                self.assertFalse(appearance.exists())
                for data in ('{', '"dark"', '{"theme": ["dark"]}', '{"theme": "automatic"}'):
                    with self.subTest(data=data):
                        appearance.write_text(data, encoding="utf-8")
                        self.assertEqual(load_theme(), "light")
                save_theme("dark")
                with self.assertRaises(ValueError):
                    save_theme("automatic")
                self.assertEqual(load_theme(), "dark")

    def test_failed_preference_write_preserves_the_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            appearance = path.with_name("appearance.json")
            language_data = b'{"language": "pl"}'
            theme_data = b'{"theme": "light"}'
            path.write_bytes(language_data)
            appearance.write_bytes(theme_data)
            with patch("wiresift.l10n.configuration_path", return_value=path):
                for method in ("read_text", "replace"):
                    with self.subTest(method=method), patch.object(Path, method, side_effect=PermissionError):
                        with self.assertRaises(PermissionError):
                            save_theme("dark")
                    self.assertEqual(path.read_bytes(), language_data)
                    self.assertEqual(appearance.read_bytes(), theme_data)
                    self.assertEqual(set(path.parent.iterdir()), {path, appearance})

    def test_formats_grouping_and_decimal_separator(self):
        self.assertEqual(number("en", 1234.5, 1), "1,234.5")
        self.assertEqual(number("pl", 1234.5, 1), "1\u00a0234,5")
        self.assertEqual(number("de", 1234.5, 1), "1.234,5")
        self.assertEqual(number("fr", 1234.5, 1), "1\u202f234,5")
        self.assertEqual(number("pt-BR", 1234.5, 1), "1.234,5")
