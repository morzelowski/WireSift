#!/bin/bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: $0 WHEEL_OUTPUT_DIR NOTICE_DIR" >&2
    exit 2
fi
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "Build the Apple Silicon encryption runtime on an arm64 macOS runner." >&2
    exit 2
fi

CC=$(xcrun --sdk macosx --find clang)
SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
export CC SDKROOT
export MACOSX_DEPLOYMENT_TARGET=11.0
export ARCHFLAGS='-arch arm64'
if ! printf '#include <stdlib.h>\n#include <string.h>\n#include <sys/types.h>\n' | "$CC" -arch arm64 -fsyntax-only -x c -; then
    echo "Clang could not find the standard C headers in macOS SDK: $SDKROOT" >&2
    exit 1
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1" "$2"
output_dir=$(cd "$1" && pwd)
notice_dir=$(cd "$2" && pwd)
if compgen -G "$output_dir/sqlcipher3-*.whl" > /dev/null; then
    echo "Choose an output directory without an existing SQLCipher wheel." >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-sqlcipher.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
python3 -m venv "$work/venv"
python="$work/venv/bin/python"
"$python" -c 'import platform, sys; assert sys.version_info[:3] == (3, 13, 17) and platform.machine() == "arm64"'
"$python" -m pip install --no-cache-dir --require-hashes --only-binary=:all: \
    -r "$script_dir/sqlcipher-build-requirements.txt"

openssl_version=3.5.9
openssl_archive="openssl-$openssl_version.tar.gz"
openssl_url="https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/$openssl_archive"
openssl_sha=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
wrapper_archive=sqlcipher3-0.6.5.tar.gz
wrapper_url="https://files.pythonhosted.org/packages/8b/89/6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/$wrapper_archive"
wrapper_sha=368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634
cipher_notice_url=https://raw.githubusercontent.com/sqlcipher/sqlcipher/v4.20.0/LICENSE.md
cipher_notice_sha=2a2826f6acf46fa650730cf42cbb22a642be33a7ef119c9c4f4bf6daf3bef48e

download_source() (
    cd "$work"
    curl --fail --silent --show-error --location --retry 2 --max-time 180 --output "$2" "$1"
    printf '%s  %s\n' "$3" "$2" | shasum -a 256 -c -
    tar -xf "$2"
)
download_source "$openssl_url" "$openssl_archive" "$openssl_sha"
download_source "$wrapper_url" "$wrapper_archive" "$wrapper_sha"
(
    cd "$work"
    curl --fail --silent --show-error --location --retry 2 --max-time 20 \
        --output SQLCipher.txt "$cipher_notice_url"
    printf '%s  SQLCipher.txt\n' "$cipher_notice_sha" | shasum -a 256 -c -
)

private_crypto="$work/private-openssl"
(
    cd "$work/openssl-$openssl_version"
    /usr/bin/perl ./Configure darwin64-arm64-cc no-shared no-pinshared no-dso no-module no-tests \
        --prefix="$private_crypto" --openssldir="$private_crypto/ssl" --libdir=lib -fPIC
    make -s -j"$(sysctl -n hw.logicalcpu)" build_sw
    make -s install_dev
)
test "$(/usr/bin/lipo -archs "$private_crypto/lib/libcrypto.a")" = arm64

wrapper="$work/sqlcipher3-0.6.5"
"$python" - "$wrapper/setup.py" "$private_crypto" <<'PY'
from pathlib import Path
import sys

file, openssl = map(Path, sys.argv[1:])
source = file.read_text(encoding="utf-8")
original = "extra_link_args.extend(['-lm', '-lcrypto'])"
if source.count(original) != 1:
    raise SystemExit("The pinned SQLCipher wrapper's build arguments changed")
arguments = ["-lm", str(openssl / "lib" / "libcrypto.a"), "-Wl,-exported_symbol,_PyInit__sqlite3"]
replacement = f"extra_link_args.extend({arguments!r})\n        include_dirs.append({str(openssl / 'include')!r})"
file.write_text(source.replace(original, replacement), encoding="utf-8")
PY

"$python" -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir "$output_dir" "$wrapper"
wheels=("$output_dir"/sqlcipher3-*.whl)
test "${#wheels[@]}" = 1
test -f "${wheels[0]}"
"$python" -m pip install --no-index --no-deps "${wheels[0]}"
module=$("$python" -c 'from sqlcipher3 import _sqlite3; print(_sqlite3.__file__)')
test "$(/usr/bin/lipo -archs "$module")" = arm64
test "$(/usr/bin/nm -gUj "$module" | LC_ALL=C sort -u)" = _PyInit__sqlite3
/usr/bin/otool -L "$module" | tee "$output_dir/sqlcipher-library-links.txt"
if tail -n +2 "$output_dir/sqlcipher-library-links.txt" | grep -Eq 'libcrypto|libssl|libsqlite3'; then
    echo "Unexpected dynamic cryptography or SQLite dependency." >&2
    exit 1
fi

"$python" - <<'PY'
from contextlib import closing
import sqlite3

import sqlcipher3

with closing(sqlcipher3.connect(":memory:")) as connection:
    connection.execute("PRAGMA cipher_log_level = NONE")
    connection.set_key("WireSift disposable SQLCipher package probe")
    assert connection.execute("PRAGMA cipher_version").fetchone() == ("4.20.0 community",)
    assert connection.execute("PRAGMA cipher_provider").fetchone() == ("openssl",)
    (version,) = connection.execute("PRAGMA cipher_provider_version").fetchone()
    assert version.startswith("OpenSSL 3.5.9 "), version
with closing(sqlite3.connect(":memory:")) as ordinary:
    assert ordinary.execute("PRAGMA cipher_version").fetchone() is None
print("Verified isolated macOS SQLCipher 4.20.0 community with OpenSSL 3.5.9")
PY

cp "$wrapper/LICENSE" "$notice_dir/sqlcipher3.txt"
cp "$work/openssl-$openssl_version/LICENSE.txt" "$notice_dir/OpenSSL-SQLCipher.txt"
cp "$work/SQLCipher.txt" "$notice_dir/SQLCipher.txt"
cat > "$notice_dir/sqlcipher-source.txt" <<EOF
SQLCipher 4.20.0 community is included in the sqlcipher3 source distribution.
WireSift changes sqlcipher3 linkage to use a private static OpenSSL library and export the Python initializer only.
Source archives and SHA-256 digests
$wrapper_url
$wrapper_sha
$openssl_url
$openssl_sha
SQLCipher Community license and SHA-256 digest
$cipher_notice_url
$cipher_notice_sha
EOF
(cd "$output_dir" && shasum -a 256 "$(basename "${wheels[0]}")" > sqlcipher-wheel-SHA256SUMS)
