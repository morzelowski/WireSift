"""Collect upstream notices for the exact Python and Tk runtime on the runner."""

from pathlib import Path
import platform
import sqlite3
import ssl
import sys
import tkinter as tk
from urllib.request import urlopen


def copy_notice(destination, url):
    with urlopen(url, timeout=20) as response:
        content = response.read(500_001)
    if not content or len(content) > 500_000:
        raise ValueError(f"Unexpected notice size from {url}")
    destination.write_bytes(content)


def main(output):
    output.mkdir(parents=True, exist_ok=True)
    root = tk.Tk()
    root.withdraw()
    try:
        tcl = root.tk.call("info", "patchlevel")
        tk_version = root.tk.call("package", "present", "Tk")
    finally:
        root.destroy()

    github = "https://raw.githubusercontent.com"
    python_version = platform.python_version()
    sources = {
        "CPython.txt": f"{github}/python/cpython/refs/tags/v{python_version}/LICENSE",
        "Tcl.txt": f"{github}/tcltk/tcl/refs/tags/core-{tcl.replace('.', '-')}/license.terms",
        "Tk.txt": f"{github}/tcltk/tk/refs/tags/core-{tk_version.replace('.', '-')}/license.terms",
    }
    name, openssl_version, *_ = ssl.OPENSSL_VERSION.split()
    if name == "OpenSSL" and openssl_version.startswith("3."):
        sources["OpenSSL.txt"] = f"{github}/openssl/openssl/refs/tags/openssl-{openssl_version}/LICENSE.txt"
    for filename, url in sources.items():
        copy_notice(output / filename, url)
    (output / "SQLite.txt").write_text(
        f"SQLite {sqlite3.sqlite_version}. Public-domain dedication at https://sqlite.org/copyright.html\n",
        encoding="utf-8",
    )
    (output / "notice-sources.txt").write_text(
        "WireSift source copyright belongs to its respective authors.\n"
        + "\n".join(f"{filename} {url}" for filename, url in sources.items())
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
