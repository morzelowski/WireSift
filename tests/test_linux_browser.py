"""Exercise the Linux browser supervisor with a local synthetic process."""

from hashlib import sha256
import json
import os
from pathlib import Path
import ssl
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from tests.tls_fixture import local_tls_material, openssl_path
from wiresift.linux_browser import DesktopBrowser, _prepare_ca, _private_environment, _public_ca, browser_proxy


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

    @unittest.skipUnless(openssl_path(), "OpenSSL is needed for a synthetic CA")
    def test_public_ca_requires_native_der_fingerprint(self):
        with TemporaryDirectory() as folder:
            ca = local_tls_material(Path(folder)).ca_pem
            pem = ca.read_bytes()
            fingerprint = sha256(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))).hexdigest()
            self.assertEqual(_public_ca(ca, fingerprint), pem)
            self.assertIsNone(_public_ca(ca, "0" * 64))
            self.assertIsNone(_public_ca(ca, "invalid"))
            ca.write_bytes(pem + pem)
            self.assertIsNone(_public_ca(ca, fingerprint))

    @unittest.skipUnless(sys.platform == "linux" and Path("/usr/bin/certutil").is_file() and openssl_path(),
                         "Linux NSS tools and OpenSSL are needed")
    def test_private_nss_store_has_expected_ca_and_trust(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            ca = local_tls_material(root / "tls").ca_pem
            pem = ca.read_bytes()
            fingerprint = sha256(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))).hexdigest()
            environment, database = _private_environment(root)
            self.assertEqual(_prepare_ca(root, pem, fingerprint, Path("/usr/bin/certutil"),
                                         environment, database), None)
            self.assertEqual(environment["HOME"], str(root / "home"))
            self.assertTrue((database / "cert9.db").is_file())

    @unittest.skipUnless(openssl_path(), "OpenSSL is needed for a synthetic CA")
    def test_browser_refuses_to_launch_when_automatic_ca_setup_is_unavailable(self):
        with TemporaryDirectory() as folder:
            ca = local_tls_material(Path(folder)).ca_pem
            fingerprint = sha256(ssl.PEM_cert_to_DER_cert(ca.read_text(encoding="ascii"))).hexdigest()
            with patch("wiresift.linux_browser._bundled_executable", return_value=Path("/synthetic/chrome")), \
                    patch("wiresift.linux_browser._certutil_executable", return_value=None), \
                    patch("wiresift.linux_browser.subprocess.Popen") as launch:
                self.assertEqual(DesktopBrowser().open("127.0.0.1:42624", ca=(ca, fingerprint)),
                                 "browser_ca_unavailable")
                launch.assert_not_called()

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
                    self.assertNotIn("--ignore-certificate-errors", arguments)
                    self.assertIn("--incognito", arguments)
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
