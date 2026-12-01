"""Verify ordered listener settings without opening a network connection."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from wiresift.capture import HTTP_LISTENER_LIMIT, HttpListenerConfig
from wiresift.proxy_preferences import load_http_listener_settings, save_http_listener_settings


_LISTENERS = (
    HttpListenerConfig("http://127.0.0.1:8000", 43210),
    HttpListenerConfig("https://localhost:8443"),
    HttpListenerConfig("http://[::1]:8001"),
)


class ProxyPreferencesTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="wiresift-proxy-preferences-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "proxy-listeners.json"

    def test_round_trip_saves_only_ordered_targets_and_ports(self):
        preferences = self.path.with_name("preferences.json")
        preferences.write_text('{"language":"pl"}', encoding="utf-8")
        self.assertIsNone(load_http_listener_settings(self.path))
        self.assertFalse(self.path.exists())
        save_http_listener_settings(self.path, _LISTENERS)
        self.assertEqual(load_http_listener_settings(self.path), _LISTENERS)
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), {"http_listeners": [
            {"origin": item.origin, "port": item.port} for item in _LISTENERS
        ]})
        self.assertEqual(preferences.read_text(encoding="utf-8"), '{"language":"pl"}')

    def test_unreadable_invalid_and_oversized_files_use_defaults(self):
        good = {"origin": _LISTENERS[0].origin, "port": _LISTENERS[0].port}
        invalid = (
            {}, {"http_listeners": []}, {"http_listeners": "unavailable"},
            {"http_listeners": [good, good]}, {"http_listeners": [{**good, "port": True}]},
            {"http_listeners": [{**good, "port": 65536}]}, {"http_listeners": [{**good, "origin": "https://example.invalid"}]},
            {"http_listeners": [{**good, "origin": 12}]}, {"http_listeners": [good, None]},
            {"http_listeners": [{"origin": good["origin"]}]},
            {"http_listeners": [{**good, "unknown": "synthetic"}]},
            {"http_listeners": [{**good, "bind_host": "0.0.0.0"}]},
            {"http_listeners": [{**good, "port": 0}] * (HTTP_LISTENER_LIMIT + 1)},
        )
        for data in invalid:
            with self.subTest(data=data):
                self.path.write_text(json.dumps(data), encoding="utf-8")
                self.assertIsNone(load_http_listener_settings(self.path))
        for content in (b"{", b"\x80", b"[" * 2500 + b"0" + b"]" * 2500):
            self.path.write_bytes(content)
            self.assertIsNone(load_http_listener_settings(self.path))

        save_http_listener_settings(self.path, _LISTENERS)
        original = self.path.read_bytes()
        with patch("wiresift.proxy_preferences.os.open", side_effect=PermissionError):
            self.assertIsNone(load_http_listener_settings(self.path))
        self.path.write_bytes(original + b" " * (64 * 1024))
        self.assertIsNone(load_http_listener_settings(self.path))

    def test_round_trip_accepts_legacy_and_specific_address_together(self):
        fixed = HttpListenerConfig("http://127.0.0.1:8002", 9001, "0:0:0:0:0:0:0:1")
        configs = (_LISTENERS[0], fixed)
        save_http_listener_settings(self.path, configs)
        rows = json.loads(self.path.read_text(encoding="utf-8"))["http_listeners"]
        self.assertNotIn("bind_host", rows[0])
        self.assertEqual(rows[1]["bind_host"], "::1")
        self.assertEqual(load_http_listener_settings(self.path), configs)

    def test_request_selected_route_round_trips_alongside_a_fixed_route(self):
        fixed = _LISTENERS[0]
        automatic = HttpListenerConfig(port=0, bind_host="::1")
        save_http_listener_settings(self.path, (fixed, automatic))
        rows = json.loads(self.path.read_text(encoding="utf-8"))["http_listeners"]
        self.assertIsNone(rows[1]["origin"])
        self.assertEqual(rows[1]["bind_host"], "::1")
        self.assertEqual(load_http_listener_settings(self.path), (fixed, automatic))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO creation is unavailable")
    def test_nonregular_settings_file_returns_without_waiting_for_a_writer(self):
        os.mkfifo(self.path)
        self.assertIsNone(load_http_listener_settings(self.path))

    def test_invalid_or_failed_save_preserves_the_previous_settings(self):
        save_http_listener_settings(self.path, _LISTENERS)
        original = self.path.read_bytes()
        for configs in ((), (_LISTENERS[0],) * 2, (_LISTENERS[1],) * (HTTP_LISTENER_LIMIT + 1), ("wrong type",)):
            with self.subTest(configs=configs), self.assertRaises(ValueError):
                save_http_listener_settings(self.path, configs)
        with patch("wiresift.proxy_preferences._MAX_SETTINGS_BYTES", 8), self.assertRaises(ValueError):
            save_http_listener_settings(self.path, (_LISTENERS[1],))
        with patch.object(Path, "replace", side_effect=PermissionError), self.assertRaises(PermissionError):
            save_http_listener_settings(self.path, (_LISTENERS[1],))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
