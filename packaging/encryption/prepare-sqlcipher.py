"""Configure the hash-pinned sqlcipher3 sdist for an explicit crypto archive."""

import sys
from pathlib import Path


source, notices = map(Path, sys.argv[1:])
setup = source / "setup.py"
text = setup.read_text(encoding="utf-8")
start = text.index("    try:\n        import conan\n")
end = text.index("    extra_compile_args =", start)
text = text[:start] + "    include_dirs.append(os.environ['WIRESIFT_OPENSSL_INCLUDE'])\n\n" + text[end:]
changes = {
    "('SQLITE_ENABLE_LOAD_EXTENSION', '1')": "('SQLITE_OMIT_LOAD_EXTENSION', '1')",
    "('SQLITE_TEMP_STORE', '2')": "('SQLITE_TEMP_STORE', '3')",
    "extra_link_args.extend(['-lm', '-lcrypto'])": (
        "extra_link_args.extend(['-lm', '-Wl,--exclude-libs,ALL', '-Wl,--strip-debug'])\n"
        "        extra_link_args.extend(os.environ.get('WIRESIFT_OPENSSL_EXTRA_LINK', '').split())"
    ),
    "        extra_link_args=extra_link_args,": (
        "        extra_objects=[os.environ['WIRESIFT_OPENSSL_ARCHIVE']],\n"
        "        extra_link_args=extra_link_args,"
    ),
}
for original, replacement in changes.items():
    if text.count(original) != 1:
        raise SystemExit(f"Unexpected sqlcipher3 build configuration near {original!r}")
    text = text.replace(original, replacement)
setup.write_text(text, encoding="utf-8")

notices.mkdir(parents=True, exist_ok=True)
(notices / "sqlcipher3.txt").write_bytes((source / "LICENSE").read_bytes())
amalgamation = (source / "vendor" / "sqlite3.c").read_text(encoding="utf-8")
start = amalgamation.index("Begin file sqlcipher.c")
start = amalgamation.index("\n/*\n", start)
end = amalgamation.index("/* BEGIN SQLCIPHER */", start)
license_text = amalgamation[start:end].strip()
if "ZETETIC LLC" not in license_text or "Redistribution and use" not in license_text:
    raise SystemExit("The pinned SQLCipher amalgamation has an unexpected license block")
(notices / "SQLCipher-Community.txt").write_text(license_text + "\n", encoding="utf-8")
(notices / "SQLite.txt").write_text(
    "This product includes software developed by the SQLite Project.\n"
    "SQLite is in the public domain. https://sqlite.org/copyright.html\n",
    encoding="utf-8",
)
