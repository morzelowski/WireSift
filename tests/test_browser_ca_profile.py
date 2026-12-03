"""Check isolated Chromium CA provisioning and refusal of unverifiable trust."""

from contextlib import closing
import errno
from hashlib import sha256
from pathlib import Path
import os
import shutil
import socket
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

    def test_existing_readable_application_support_directory_allows_automatic_trust(self) -> None:
        # The app's existing WireSift folder is commonly 0755; the browser directories remain 0700.
        self.profile.parent.parent.chmod(0o777)
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        self.profile.parent.parent.chmod(0o755)
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        self.assertEqual(self.profile.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.profile.stat().st_mode & 0o777, 0o700)

    def test_existing_closed_profile_with_empty_sqlite_journal_recovers_trust(self) -> None:
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DELETE FROM certificates")
        self.database.with_name(self.database.name + "-journal").write_bytes(b"")
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute(
                "SELECT der_cert, trust_settings FROM certificates WHERE sha256hash_hex=?", (self.fingerprint,)
            ).fetchone(), (self.der, b"\x0a\x02\x08\x03"))

    def test_locked_profile_still_refuses_update(self) -> None:
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database, timeout=0)) as owner:
            owner.execute("BEGIN IMMEDIATE")
            self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
            owner.rollback()

    def test_stale_local_singleton_allows_trust_without_removing_lock(self) -> None:
        lock = self.profile / "SingletonLock"
        lock.symlink_to(f"{socket.gethostname()}-12345")
        with patch("wiresift.browser_ca_profile.os.kill",
                   side_effect=ProcessLookupError(errno.ESRCH, "No such process")):
            self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        self.assertTrue(lock.is_symlink())
        self.assertEqual(os.readlink(lock), f"{socket.gethostname()}-12345")

    def test_long_local_hostname_singleton_is_supported(self) -> None:
        host = "h" * 255
        lock = self.profile / "SingletonLock"
        lock.symlink_to(f"{host}-12345")
        with patch("wiresift.browser_ca_profile.socket.gethostname", return_value=host), patch(
            "wiresift.browser_ca_profile.os.kill", side_effect=ProcessLookupError(errno.ESRCH, "No such process")
        ):
            self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))

    def test_live_or_unknown_singleton_refuses_trust(self) -> None:
        lock = self.profile / "SingletonLock"
        for target in (f"{socket.gethostname()}-{os.getpid()}", "other-host-12345", "invalid"):
            with self.subTest(target=target):
                lock.symlink_to(target)
                try:
                    self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint,
                                                          "157.0.8103.78"))
                    self.assertFalse(self.database.exists())
                finally:
                    lock.unlink()
        lock.write_text("unknown lock format", encoding="ascii")
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        lock.unlink()
        lock.symlink_to(f"{socket.gethostname()}-12345")
        with patch("wiresift.browser_ca_profile.os.kill",
                   side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
            self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))

    def test_singleton_appearing_before_database_update_refuses_trust(self) -> None:
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DELETE FROM certificates")
        with patch("wiresift.browser_ca_profile._singleton_unowned", side_effect=[True, False]):
            self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM certificates").fetchone(), (0,))

    def test_unsafe_sqlite_sidecars_are_rejected_before_open(self) -> None:
        self.assertTrue(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "157.0.8103.78"))
        other = self.profile / "other-file"
        other.write_bytes(b"not a journal")
        sidecar = self.database.with_name(self.database.name + "-journal")
        for kind in ("symlink", "hardlink", "directory", "fifo", "oversized"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    sidecar.symlink_to(other)
                elif kind == "hardlink":
                    os.link(other, sidecar)
                elif kind == "directory":
                    sidecar.mkdir()
                elif kind == "fifo":
                    os.mkfifo(sidecar)
                else:
                    with sidecar.open("wb") as stream:
                        stream.truncate(16 * 1024 * 1024 + 1)
                try:
                    self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint,
                                                          "157.0.8103.78"))
                finally:
                    if sidecar.is_dir():
                        sidecar.rmdir()
                    else:
                        sidecar.unlink()

    def test_unknown_version_or_user_distrust_preserves_profile(self) -> None:
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, self.fingerprint, "159.0.0.0"))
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

    def test_invalid_fingerprint_refuses_profile_database_provisioning(self) -> None:
        self.assertFalse(provision_profile_ca(self.profile, self.ca_path, "0" * 64, "157.0.8103.78"))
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
