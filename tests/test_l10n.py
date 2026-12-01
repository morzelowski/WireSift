from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from string import Formatter
from threading import Event
import json
import tempfile
import unittest
from unittest.mock import patch

from wiresift import l10n
from wiresift.l10n import (
    DATE_FORMATS, LANGUAGES, MESSAGES, DetachedPreviewState, load_language, load_theme, load_traffic_layout,
    load_traffic_workspace,
    number, save_language, save_theme, save_traffic_layout,
)
from wiresift.preview_geometry import WindowPlacement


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
                self.assertEqual(load_theme(), "dark")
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

    def test_theme_defaults_to_dark_when_preference_is_missing_or_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            appearance = path.with_name("appearance.json")
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_theme(), "dark")
                self.assertFalse(appearance.exists())
                for data in ('{', '"dark"', '{"theme": ["dark"]}', '{"theme": "automatic"}'):
                    with self.subTest(data=data):
                        appearance.write_text(data, encoding="utf-8")
                        self.assertEqual(load_theme(), "dark")
                for theme in ("light", "dark", "graphite"):
                    with self.subTest(theme=theme):
                        save_theme(theme)
                        self.assertEqual(load_theme(), theme)
                with self.assertRaises(ValueError):
                    save_theme("automatic")
                self.assertEqual(load_theme(), "graphite")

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

    def test_traffic_layout_changes_and_reset_preserve_other_preferences(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            appearance = path.with_name("appearance.json")
            layout = path.with_name("traffic-layout.json")
            path.write_bytes(b'{"language": "pl"}')
            appearance.write_bytes(b'{"theme": "dark"}')
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_traffic_layout(), {})
                self.assertFalse(layout.exists())
                save_traffic_layout({"http_history": 610, "tcp_preview": 300})
                save_traffic_layout({"http_preview": 682})
                self.assertEqual(load_traffic_layout(), {"http_history": 610, "http_preview": 682, "tcp_preview": 300})
                saved = layout.read_bytes()
                with patch.object(Path, "replace", side_effect=PermissionError):
                    with self.assertRaises(PermissionError):
                        save_traffic_layout()
                self.assertEqual(layout.read_bytes(), saved)
                self.assertEqual(set(path.parent.iterdir()), {path, appearance, layout, layout.with_suffix(".lock")})
                save_traffic_layout()
                self.assertEqual(load_traffic_layout(), {})
            self.assertEqual(path.read_bytes(), b'{"language": "pl"}')
            self.assertEqual(appearance.read_bytes(), b'{"theme": "dark"}')

    def test_traffic_layout_falls_back_for_missing_or_invalid_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            layout = path.with_name("traffic-layout.json")
            with patch("wiresift.l10n.configuration_path", return_value=path):
                for invalid in ('{', '[]', '{"traffic_v1": null}', '{"traffic_v2": {"http_history": 510}}'):
                    with self.subTest(invalid=invalid):
                        layout.write_text(invalid, encoding="utf-8")
                        self.assertEqual(load_traffic_layout(), {})
                layout.write_text(json.dumps({"traffic_v1": {
                    "http_history": True, "http_preview": 999, "tcp_history": 1000, "tcp_preview": -1, "unknown": 600,
                }}), encoding="utf-8")
                self.assertEqual(load_traffic_layout(), {"http_preview": 999})
                save_traffic_layout({"tcp_history": 300})
                self.assertEqual(load_traffic_layout(), {"http_preview": 999, "tcp_history": 300})

                layout.write_text('{"nested": ' + '[' * 10_000 + '0' + ']' * 10_000 + '}', encoding="utf-8")
                self.assertEqual(load_traffic_layout(), {})
                save_traffic_layout({"http_preview": 550})
                self.assertEqual(load_traffic_layout(), {"http_preview": 550})

                layout.write_text(json.dumps({"traffic_v2": "\ud800"}), encoding="utf-8")
                save_traffic_layout({"http_preview": 720})
                self.assertEqual(load_traffic_layout(), {"http_preview": 720})
                self.assertEqual(json.loads(layout.read_text(encoding="utf-8"))["traffic_v2"], "\ud800")

    def test_traffic_layout_write_failure_preserves_deep_preferences(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            layout = path.with_name("traffic-layout.json")
            original = '{"traffic_v1": {"http_history": 600}, "unknown": ' + '[' * 1_200 + '0' + ']' * 1_200 + '}'
            layout.write_text(original, encoding="utf-8")
            with patch("wiresift.l10n.configuration_path", return_value=path), patch(
                "wiresift.l10n.json.dump", side_effect=RecursionError,
            ):
                with self.assertRaises(OSError):
                    save_traffic_layout({"http_preview": 700})
            self.assertEqual(layout.read_text(encoding="utf-8"), original)
            self.assertEqual(set(path.parent.iterdir()), {layout, layout.with_suffix(".lock")})

    def test_traffic_layout_serializes_competing_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            layout = path.with_name("traffic-layout.json")
            writing = Event()

            def second_write() -> None:
                writing.set()
                save_traffic_layout({"tcp_preview": 370})

            with patch("wiresift.l10n.configuration_path", return_value=path), ThreadPoolExecutor(1) as pool:
                with l10n._locked_layout(layout):
                    second = pool.submit(second_write)
                    self.assertTrue(writing.wait(timeout=3))
                    with self.assertRaises(TimeoutError):
                        second.result(timeout=0.01)
                    l10n._write_preferences(layout, {"traffic_v1": {"http_history": 610}})
                second.result(timeout=3)
                self.assertEqual(load_traffic_layout(), {"http_history": 610, "tcp_preview": 370})

    def test_detached_previews_merge_with_dividers_and_reset_together(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            preferences = path.with_name("traffic-layout.json")
            preferences.write_text('{"traffic_v1": {"http_history": 612}, "future": {"flag": true}}', encoding="utf-8")
            request = DetachedPreviewState("a" * 32, WindowPlacement(650, 400, 55, 60))
            response = DetachedPreviewState("b" * 32, WindowPlacement(480, 310))
            resized = DetachedPreviewState("c" * 32, WindowPlacement(720, 400))
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_traffic_workspace(), ({"http_history": 612}, {}))
                save_traffic_layout(detached={"request": request, "response": response})
                save_traffic_layout({"tcp_preview": 739})
                self.assertEqual(load_traffic_workspace(), (
                    {"http_history": 612, "tcp_preview": 739}, {"request": request, "response": response},
                ))
                save_traffic_layout(detached={"request": None})
                save_traffic_layout(detached={"request": request, "response": resized},
                                    expected_detached={"request": request.revision, "response": response.revision})
                self.assertEqual(load_traffic_workspace()[1], {"response": resized})
                save_traffic_layout()
                reopened = DetachedPreviewState("d" * 32, request.placement)
                save_traffic_layout(detached={"request": reopened})
                save_traffic_layout(detached={"request": resized, "response": response},
                                    expected_detached={"request": request.revision, "response": response.revision})
                self.assertEqual(load_traffic_workspace(), ({}, {"request": reopened}))
            self.assertEqual(json.loads(preferences.read_text(encoding="utf-8"))["future"], {"flag": True})

    def test_detached_previews_ignore_invalid_geometry_and_unknown_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preferences.json"
            preferences = path.with_name("traffic-layout.json")
            revision = "f" * 32
            preferences.write_text(json.dumps({"detached_v1": {
                "request": {"revision": revision, "width": True, "height": 380},
                "response": {"revision": revision, "width": 540, "height": 350, "x": False, "y": 73},
                "relay_client": {"revision": revision, "width": 700, "height": 450, "x": 70, "y": 80},
                "relay_upstream": {"revision": revision, "width": 42_000, "height": 240},
                "other": {"revision": revision, "width": 470, "height": 310},
            }}), encoding="utf-8")
            with patch("wiresift.l10n.configuration_path", return_value=path):
                self.assertEqual(load_traffic_workspace()[1], {
                    "response": DetachedPreviewState(revision, WindowPlacement(540, 350)),
                    "relay_client": DetachedPreviewState(revision, WindowPlacement(700, 450, 70, 80)),
                })

    def test_formats_grouping_and_decimal_separator(self):
        self.assertEqual(number("en", 1234.5, 1), "1,234.5")
        self.assertEqual(number("en", 2**63 - 1), "9,223,372,036,854,775,807")
        self.assertEqual(number("pl", 1234.5, 1), "1\u00a0234,5")
        self.assertEqual(number("de", 1234.5, 1), "1.234,5")
        self.assertEqual(number("fr", 1234.5, 1), "1\u202f234,5")
        self.assertEqual(number("pt-BR", 1234.5, 1), "1.234,5")
