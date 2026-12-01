"""Optional SQLCipher backend for authenticated project storage."""

import re
from contextlib import closing

try:
    import sqlcipher3 as _sqlcipher

    SQLCIPHER_ERRORS = (_sqlcipher.Error,)
except (AttributeError, ImportError, OSError):
    _sqlcipher = None
    SQLCIPHER_ERRORS = ()

ENCRYPTED_PROJECT_SUFFIX = ".wiresiftx"

_KEY_NAMESPACE = "WireSift project v1:"
_OPENSSL_LTS = re.compile(r"OpenSSL 3\.5\.(\d+)(?:\s.*)?")
_MINIMUM_OPENSSL_PATCH = 9
_CIPHER_SETTINGS = (
    ("cipher_status", "1"),
    ("cipher_use_hmac", "1"),
    ("cipher_hmac_algorithm", "HMAC_SHA512"),
    ("cipher_kdf_algorithm", "PBKDF2_HMAC_SHA512"),
    ("cipher_plaintext_header_size", "0"),
    ("cipher_page_size", "4096"),
    ("kdf_iter", "256000"),
    ("temp_store", 2),
)


class ProjectEncryptionUnavailable(ValueError):
    """The approved encrypted project runtime is missing or incompatible."""


class ProjectUnlockError(ValueError):
    """An encrypted project needs a valid passphrase and readable ciphertext."""


def key_phrase(password: str | None) -> str:
    if not isinstance(password, str) or not password or "\0" in password:
        raise ProjectUnlockError("A valid encrypted project passphrase is required")
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        raise ProjectUnlockError("The encrypted project passphrase cannot be encoded") from None
    # Prefix every passphrase so its exact text cannot be taken as SQLCipher's raw key syntax.
    return _KEY_NAMESPACE + password


def require_sqlcipher():
    if _sqlcipher is None:
        raise ProjectEncryptionUnavailable("The encrypted project runtime is unavailable")
    try:
        with closing(_sqlcipher.connect(":memory:")) as probe:
            if probe.execute("PRAGMA cipher_version").fetchone() != ("4.20.0 community",):
                raise ProjectEncryptionUnavailable("The installed SQLCipher version is unsupported")
            configure_encryption(probe, _KEY_NAMESPACE + "runtime compatibility probe")
            provider = probe.execute("PRAGMA cipher_provider").fetchone()
            version = probe.execute("PRAGMA cipher_provider_version").fetchone()
            openssl = _OPENSSL_LTS.fullmatch(version[0]) if version else None
            if provider != ("openssl",) or openssl is None or int(openssl[1]) < _MINIMUM_OPENSSL_PATCH:
                raise ProjectEncryptionUnavailable("The installed SQLCipher crypto provider is unsupported")
    except (AttributeError, *SQLCIPHER_ERRORS):
        raise ProjectEncryptionUnavailable("The encrypted project runtime failed its self-check") from None
    return _sqlcipher


def configure_encryption(connection, phrase: str) -> None:
    connection.execute("PRAGMA cipher_log_level = NONE")
    if hasattr(connection, "enable_load_extension"):
        connection.enable_load_extension(False)
    connection.set_key(phrase)
    connection.execute("PRAGMA cipher_compatibility = 4")
    connection.execute("PRAGMA temp_store = MEMORY")
    for setting, expected in _CIPHER_SETTINGS:
        if connection.execute(f"PRAGMA {setting}").fetchone() != (expected,):
            raise ProjectEncryptionUnavailable("The encrypted project runtime failed its configuration check")
