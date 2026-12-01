#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 || ( $# -eq 3 && $3 != --development-system-archive ) ]]; then
    echo "Usage: $0 VENV_PYTHON OUTPUT_DIRECTORY [--development-system-archive]" >&2
    exit 2
fi

# Preserve the venv symlink instead of resolving it to the base interpreter.
python_bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
"$python_bin" -c 'import sys; assert sys.platform == "linux" and sys.version_info[:2] in ((3, 12), (3, 13))'
script_dir=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"
output_dir=$(cd "$2" && pwd)
work_dir=$(mktemp -d "$output_dir/.build.XXXXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT

openssl_version=3.5.9
openssl_hash=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
binding_version=0.6.5
binding_hash=368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634
binding_asset="sqlcipher3-$binding_version.tar.gz"
binding_url="https://files.pythonhosted.org/packages/8b/89/6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/$binding_asset"
openssl_asset="openssl-$openssl_version.tar.gz"
openssl_url="https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/$openssl_asset"

verified_source() {
    local asset=$1 digest=$2 url=$3 candidate="$work_dir/$1"
    if [[ -n ${WIRESIFT_SOURCE_CACHE:-} && -f $WIRESIFT_SOURCE_CACHE/$asset ]]; then
        cp -- "$WIRESIFT_SOURCE_CACHE/$asset" "$candidate"
    else
        curl --fail --silent --show-error --location --proto '=https' --retry 2 \
            --connect-timeout 15 --max-time 240 --output "$candidate" "$url"
    fi
    if ! printf '%s  %s\n' "$digest" "$candidate" | sha256sum --check --status; then
        printf 'Source SHA-256 mismatch for %s\n' "$asset" >&2
        return 1
    fi
    tar -xzf "$candidate" -C "$work_dir"
}

verified_source "$binding_asset" "$binding_hash" "$binding_url"
binding_source="$work_dir/sqlcipher3-$binding_version"
notices="$work_dir/notices"
"$python_bin" "$script_dir/prepare-sqlcipher.py" "$binding_source" "$notices"

build_mode=release
if [[ $# -eq 3 ]]; then
    build_mode=development-system-archive
    [[ $(pkg-config --modversion libcrypto) == "$openssl_version" ]]
    openssl_include=$(pkg-config --variable=includedir libcrypto)
    openssl_archive="$(pkg-config --variable=libdir libcrypto)/libcrypto.a"
    openssl_extra_link=$(pkg-config --static --libs-only-l libcrypto | sed 's/-lcrypto //')
else
    verified_source "$openssl_asset" "$openssl_hash" "$openssl_url"
    openssl_source="$work_dir/openssl-$openssl_version"
    openssl_prefix="$work_dir/openssl-pic"
    case $(uname -m) in
        x86_64) openssl_target=linux-x86_64 ;;
        aarch64) openssl_target=linux-aarch64 ;;
        *) echo "Unsupported OpenSSL build architecture" >&2; exit 2 ;;
    esac
    (
        cd "$openssl_source"
        perl Configure "$openssl_target" no-shared no-module no-tests no-zlib no-zstd -fPIC \
            --prefix="$openssl_prefix" --libdir=lib
        make -j "${WIRESIFT_BUILD_JOBS:-2}" build_libs
        make install_dev
    )
    openssl_include="$openssl_prefix/include"
    openssl_archive="$openssl_prefix/lib/libcrypto.a"
    openssl_extra_link='-ldl -pthread'
    cp -- "$openssl_source/LICENSE.txt" "$notices/OpenSSL.txt"
    if [[ -f $openssl_source/NOTICE ]]; then
        cp -- "$openssl_source/NOTICE" "$notices/OpenSSL-NOTICE.txt"
    fi
fi
[[ -s $openssl_archive ]]

WIRESIFT_OPENSSL_INCLUDE="$openssl_include" \
WIRESIFT_OPENSSL_ARCHIVE="$openssl_archive" \
WIRESIFT_OPENSSL_EXTRA_LINK="$openssl_extra_link" \
    "$python_bin" -m pip --disable-pip-version-check wheel --no-build-isolation --no-deps --no-index \
        --wheel-dir "$work_dir/wheels" "$binding_source"
wheel_files=("$work_dir"/wheels/sqlcipher3-*.whl)
[[ ${#wheel_files[@]} -eq 1 && -s ${wheel_files[0]} ]]
"$python_bin" -m pip --disable-pip-version-check install --no-deps --no-index --no-compile \
    --target "$work_dir/verification" "${wheel_files[0]}"
extension_files=("$work_dir"/verification/sqlcipher3/_sqlite3*.so)
[[ ${#extension_files[@]} -eq 1 && -s ${extension_files[0]} ]]
readelf -d "${extension_files[0]}" > "$work_dir/native-linkage.txt"
if grep -Eq 'Shared library: \[lib(crypto|ssl)[.\-]' "$work_dir/native-linkage.txt"; then
    echo "The SQLCipher extension unexpectedly depends on shared OpenSSL" >&2
    exit 1
fi
PYTHONPATH="$work_dir/verification" "$python_bin" -S - <<'PY' > "$work_dir/runtime.txt"
from contextlib import closing
import sqlcipher3

with closing(sqlcipher3.connect(":memory:")) as db:
    db.set_key("WireSift public build verification")
    db.execute("PRAGMA temp_store = MEMORY")
    expected = {
        "cipher_version": "4.20.0 community",
        "cipher_provider": "openssl",
        "cipher_status": "1",
        "cipher_use_hmac": "1",
        "temp_store": 2,
    }
    for name, value in expected.items():
        actual = db.execute(f"PRAGMA {name}").fetchone()[0]
        assert actual == value, (name, actual)
        print(f"{name} = {actual}")
    provider = db.execute("PRAGMA cipher_provider_version").fetchone()[0]
    assert provider.split()[:2] == ["OpenSSL", "3.5.9"], provider
    print(provider)
    options = {row[0] for row in db.execute("PRAGMA compile_options")}
    assert {"TEMP_STORE=3", "OMIT_LOAD_EXTENSION"} <= options, options
    assert not hasattr(db, "enable_load_extension")
PY

package_dir="$output_dir/$build_mode"
mkdir -p "$package_dir/notices"
cp -- "${wheel_files[0]}" "$work_dir/runtime.txt" "$work_dir/native-linkage.txt" "$package_dir/"
cp -- "$notices"/*.txt "$package_dir/notices/"
{
    printf 'mode=%s\nsqlcipher3_sdist_sha256=%s\n' "$build_mode" "$binding_hash"
    if [[ $build_mode == release ]]; then
        printf 'openssl_source_sha256=%s\n' "$openssl_hash"
    else
        printf 'development_libcrypto_archive_sha256=%s\n' "$(sha256sum "$openssl_archive" | cut -d ' ' -f1)"
    fi
    printf 'extension_bytes=%s\npython=' "$(stat -c %s "${extension_files[0]}")"
    "$python_bin" -VV
} > "$package_dir/build-manifest.txt"
(
    cd "$package_dir"
    sha256sum -- "$(basename "${wheel_files[0]}")" > SHA256SUMS
)
cat "$package_dir/runtime.txt"
printf 'Built and verified %s\n' "$package_dir/$(basename "${wheel_files[0]}")"
