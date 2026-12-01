"""Build the pinned sqlcipher3 source with the adjacent static OpenSSL build."""

import os
from pathlib import Path

from setuptools import Extension, setup


openssl = Path(os.environ["WIRESIFT_STATIC_OPENSSL"])
crypto = openssl / "lib" / "libcrypto.lib"
if not crypto.is_file():
    raise SystemExit("The pinned static OpenSSL library was not built")

setup(
    packages=["sqlcipher3"],
    ext_modules=[Extension(
        name="sqlcipher3._sqlite3",
        sources=[*map(str, sorted(Path("src").glob("*.c"))), "vendor/sqlite3.c"],
        include_dirs=[str(openssl / "include")],
        define_macros=[
            ("MODULE_NAME", '"sqlcipher3.dbapi2"'),
            ("SQLITE_HAS_CODEC", "1"),
            ("SQLCIPHER_CRYPTO_OPENSSL", "1"),
            ("SQLITE_TEMP_STORE", "3"),
            ("SQLITE_THREADSAFE", "1"),
            ("SQLITE_EXTRA_INIT", "sqlcipher_extra_init"),
            ("SQLITE_EXTRA_SHUTDOWN", "sqlcipher_extra_shutdown"),
            ("SQLITE_OMIT_LOAD_EXTENSION", "1"),
            ("SQLITE_USE_URI", "1"),
            ("SQLITE_ENABLE_FTS5", "1"),
            ("HAVE_STDINT_H", "1"),
            ("inline", "__inline"),
        ],
        extra_objects=[str(crypto)],
        libraries=["WS2_32", "GDI32", "ADVAPI32", "CRYPT32", "USER32"],
    )],
)
