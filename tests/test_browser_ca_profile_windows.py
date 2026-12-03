"""Exercise the Windows browser CA helper with a synthetic local authority."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest

from tests.tls_fixture import local_tls_material, openssl_path


@unittest.skipUnless(sys.platform == "win32", "Windows Chromium profile contract")
@unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic CA fixture")
class BrowserCaProfileWindowsTest(unittest.TestCase):
    def test_helper_creates_only_profile_local_trust_and_preserves_user_distrust(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            material = local_tls_material(root / "fixture")
            ca = material.ca_pem.read_bytes()
            der = ssl.PEM_cert_to_DER_cert(ca.decode("ascii"))
            fingerprint = sha256(der).hexdigest()
            profile = root / "WireSift" / "Chromium" / ("ca-" + fingerprint)
            profile.mkdir(parents=True)
            public_ca = profile / "WireSift-CA.pem"
            public_ca.write_bytes(ca)
            command = [sys.executable, "-m", "wiresift.desktop_project", "--desktop-browser-ca-trust",
                       str(profile), str(public_ca), fingerprint, "158.0.8127.88-1.1"]
            trusted = subprocess.run(command, capture_output=True, timeout=10)
            self.assertEqual((trusted.returncode, trusted.stdout, trusted.stderr),
                             (0, fingerprint.encode("ascii"), b""))
            database = profile / "Default" / "ServerCertificate"
            with closing(sqlite3.connect(database)) as connection, connection:
                self.assertEqual(connection.execute(
                    "SELECT sha256hash_hex, der_cert, trust_settings FROM certificates"
                ).fetchall(), [(fingerprint, der, b"\x0a\x02\x08\x03")])
                connection.execute("UPDATE certificates SET trust_settings=? WHERE sha256hash_hex=?",
                                   (b"\x0a\x02\x08\x02", fingerprint))
            rejected = subprocess.run(command, capture_output=True, timeout=10)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(rejected.stdout)
            with closing(sqlite3.connect(database)) as connection:
                self.assertEqual(connection.execute(
                    "SELECT trust_settings FROM certificates WHERE sha256hash_hex=?", (fingerprint,)
                ).fetchone(), (b"\x0a\x02\x08\x02",))
            self.assertFalse(any(path.name.endswith(".key") for path in profile.rglob("*")))


if __name__ == "__main__":
    unittest.main()
