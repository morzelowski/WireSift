"""Check isolated Chromium CA provisioning and its safe fallback."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.tls_fixture import local_tls_material, openssl_path
from wiresift.browser_ca_profile import provision_profile_ca


@unittest.skipUnless(sys.platform == "darwin", "Automatic Chromium profile CA trust is macOS-only")
@unittest.skipUnless(openssl_path(), "OpenSSL is required for the synthetic CA fixture")
class BrowserCaProfileTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        material = local_tls_material(root / "fixture")
        self.der = ssl.PEM_cert_to_DER_cert(material.ca_pem.read_text(encoding="ascii"))
        self.fingerprint = sha256(self.der).hexdigest()
        self.profile = root / "WireSift" / "Chromium" / ("ca-" + self.fingerprint)
        self.profile.mkdir(parents=True, mode=0o700)
        self.profile.parent.parent.chmod(0o700)
        self.profile.parent.chmod(0o700)
        self.ca_path = self.profile / "WireSift-CA.pem"
        shutil.copyfile(material.ca_pem, self.ca_path)
        self.database = self.profile / "Default" / "ServerCertificate"

    def test_new_and_existing_profile_have_only_the_public_trusted_ca(self) -> None:
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            self.assertEqual(connection.execute("SELECT sha256hash_hex, der_cert, trust_settings FROM certificates")
                             .fetchall(), [(self.fingerprint, self.der, b"\x0a\x02\x08\x03")])
            connection.execute("DELETE FROM certificates")
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM certificates").fetchone(), (1,))
        self.assertFalse(any(path.name.endswith(".key") for path in self.profile.rglob("*")))

    def test_unknown_version_or_user_distrust_preserves_profile(self) -> None:
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "159.0.0.0"))
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "158.0.8127.88-1.1"))
        self.assertFalse(self.database.exists())
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE certificates SET trust_settings=?", (b"\x0a\x02\x08\x02",))
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            self.assertEqual(connection.execute("SELECT trust_settings FROM certificates").fetchone(),
                             (b"\x0a\x02\x08\x02",))

    def test_unknown_database_schema_is_not_rewritten(self) -> None:
        self.database.parent.mkdir(mode=0o700)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("CREATE TABLE future_format(value TEXT)")
            connection.execute("INSERT INTO future_format VALUES ('keep')")
        before = self.database.read_bytes()
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        self.assertEqual(self.database.read_bytes(), before)

    def test_non_macos_host_uses_manual_import(self) -> None:
        with patch("wiresift.browser_ca_profile.sys.platform", "win32"):
            self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        self.assertFalse(self.database.exists())

    def test_frozen_helper_command_contract(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-browser-ca-trust",
             str(self.profile), str(self.ca_path), self.fingerprint, "157.0.8103.78"],
            capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.fingerprint.encode("ascii"))
        self.assertFalse(result.stderr)


if __name__ == "__main__":
    unittest.main()
