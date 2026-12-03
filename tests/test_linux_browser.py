"""Exercise the Linux browser supervisor with a local synthetic process."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from wiresift.linux_browser import DesktopBrowser, _prepare_ca, _public_ca, browser_proxy


class LinuxBrowserTest(unittest.TestCase):
    def test_wildcard_uses_a_concrete_client_address(self):
        self.assertEqual(browser_proxy("0.0.0.0:42542"), "127.0.0.1:42542")
        self.assertEqual(browser_proxy("[::1]:42542"), "[::1]:42542")

    def wait_for(self, predicate):
        deadline = monotonic() + 4
        while monotonic() < deadline:
            if predicate():
                return
            sleep(0.05)
        self.fail("The browser process did not reach the expected state.")

    @unittest.skipUnless(sys.platform == "linux", "NSS certutil fixture requires Linux")
    def test_public_ca_is_staged_in_a_disposable_nss_home(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            certificate = root / "cert.pem"
            certificate.write_text("-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----\n", encoding="ascii")
            self.assertIsNotNone(_public_ca(certificate))
            log = root / "certutil-arguments.jsonl"
            utility = root / "certutil"
            utility.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"with Path({str(log)!r}).open('a') as output:\n"
                "    output.write(json.dumps({'args': sys.argv[1:], 'home': os.environ['HOME'], "
                "'xdg': os.environ['XDG_DATA_HOME']}) + '\\n')\n",
                encoding="utf-8",
            )
            utility.chmod(0o755)
            profile = root / "profile"
            profile.mkdir()
            with patch.dict(os.environ, {"XDG_DATA_HOME": "/outside/user/data", "SSLKEYLOGFILE": "/outside/keylog"}):
                environment = _prepare_ca(profile, certificate, utility)
            self.assertIsNotNone(environment)
            assert environment is not None
            home = profile / "home"
            self.assertEqual(environment["HOME"], str(home))
            self.assertEqual(environment["XDG_DATA_HOME"], str(home / ".local" / "share"))
            self.assertNotIn("SSLKEYLOGFILE", environment)
            calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(call["home"] == str(home) and call["xdg"] == str(home / ".local" / "share")
                                for call in calls))
            self.assertEqual(calls[0]["args"][:2], ["-N", "--empty-password"])
            self.assertEqual(calls[1]["args"][-2:], ["-i", str(certificate)])
            self.assertIn("C,,", calls[1]["args"])

    def test_rejects_non_public_ca_inputs(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            private = root / "key.pem"
            private.write_text("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n", encoding="ascii")
            self.assertIsNone(_public_ca(private))
            certificate = root / "cert.pem"
            certificate.write_text("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", encoding="ascii")
            link = root / "linked.pem"
            link.symlink_to(certificate)
            self.assertIsNone(_public_ca(link))

    def test_browser_refuses_ca_when_nss_import_is_unavailable(self):
        with TemporaryDirectory() as folder:
            certificate = Path(folder) / "cert.pem"
            certificate.write_text("-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----\n", encoding="ascii")
            with patch("wiresift.linux_browser._bundled_executable", return_value=Path("/unused/chrome")), \
                    patch("wiresift.linux_browser._certutil_executable", return_value=None):
                self.assertEqual(DesktopBrowser().open("127.0.0.1:42624", certificate),
                                 "browser_ca_unavailable")

    def test_browser_refuses_a_private_key_as_a_ca(self):
        with TemporaryDirectory() as folder:
            private = Path(folder) / "key.pem"
            private.write_text("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n", encoding="ascii")
            with patch("wiresift.linux_browser._bundled_executable", return_value=Path("/unused/chrome")):
                self.assertEqual(DesktopBrowser().open("127.0.0.1:42624", private),
                                 "browser_ca_invalid")

    @unittest.skipUnless(sys.platform == "linux", "The Chromium supervisor uses Linux process groups")
    def test_owns_only_one_private_profile_and_reaps_it_on_stop(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            command = root / "chrome"
            probe = root / "arguments.json"
            command.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys, time\n"
                "from pathlib import Path\n"
                f"Path({str(probe)!r}).write_text(json.dumps({{'arguments': sys.argv[1:], 'pid': os.getpid(), "
                "'group': os.getpgid(0)}))\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            command.chmod(0o755)
            browser = DesktopBrowser()
            try:
                with patch("wiresift.linux_browser._bundled_executable", return_value=command):
                    self.assertIsNone(browser.open("127.0.0.1:42624"))
                    self.wait_for(probe.is_file)
                    launched = json.loads(probe.read_text(encoding="utf-8"))
                    arguments = launched["arguments"]
                    profile = Path(next(argument.split("=", 1)[1] for argument in arguments
                                        if argument.startswith("--user-data-dir=")))
                    self.assertEqual(profile.stat().st_mode & 0o777, 0o700)
                    self.assertEqual(launched["pid"], launched["group"])
                    self.assertIn("--proxy-server=http://127.0.0.1:42624", arguments)
                    self.assertIn("--guest", arguments)
                    self.assertNotIn("--no-sandbox", arguments)
                    self.assertIsNone(browser.open("127.0.0.1:42624"))
                    self.assertEqual(browser.open("127.0.0.1:42625"), "browser_listener_in_use")
                    browser.stop()
                    self.wait_for(lambda: not profile.exists())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(launched["pid"], 0)
            finally:
                browser.close()

    @unittest.skipUnless(sys.platform == "linux", "The Chromium supervisor uses Linux process groups")
    def test_immediate_child_failure_is_reported(self):
        with patch("wiresift.linux_browser._bundled_executable", return_value=Path("/bin/false")):
            self.assertEqual(DesktopBrowser().open("127.0.0.1:42624"), "browser_launch_failed")
