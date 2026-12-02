#!/usr/bin/env bash
set -euo pipefail
umask 022

if [[ $# -ne 5 ]]; then
    echo "Usage: $0 VENV_PYTHON VERIFIED_RELEASE_DIR VERSION MIN_WIRESIFT_VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi

python_bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
runtime_dir=$(cd "$2" && pwd)
version=$3
base_version=$4
maintainer=${WIRESIFT_DEB_MAINTAINER:?Set the Debian maintainer name and email}
if [[ $maintainer == *$'\n'* || $maintainer == *$'\r'* ]]; then
    echo "The maintainer must be a single line" >&2
    exit 2
fi
dpkg --validate-version "$version"
dpkg --validate-version "$base_version"
architecture=$(dpkg --print-architecture)
case "$architecture" in
    amd64|arm64) ;;
    *) echo "Unsupported encrypted package architecture" >&2; exit 2 ;;
esac

python_minor=$("$python_bin" -c 'import sys; print(sys.version_info.minor)')
system_minor=$(/usr/bin/python3 -c 'import sys; print(sys.version_info.minor)')
if [[ $python_minor != "$system_minor" || ( $python_minor != 12 && $python_minor != 13 ) ]]; then
    echo "Build the add-on with the launcher system Python ABI" >&2
    exit 2
fi
base_abi="3.$python_minor"
next_abi="3.$((python_minor + 1))"
if ! grep -Fxq 'mode=release' "$runtime_dir/build-manifest.txt" || [[ ! -s $runtime_dir/notices/OpenSSL.txt ]]; then
    echo "The encrypted package requires the source-pinned release runtime" >&2
    exit 1
fi
(cd "$runtime_dir" && sha256sum --check SHA256SUMS)
wheel_files=("$runtime_dir"/sqlcipher3-*-cp3"$python_minor"-cp3"$python_minor"-linux_*.whl)
[[ ${#wheel_files[@]} -eq 1 && -s ${wheel_files[0]} ]]

mkdir -p "$5"
output_dir=$(cd "$5" && pwd)
work_dir=$(mktemp -d "$output_dir/.packaging.XXXXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT
package_name=wiresift-encryption-runtime
stage="$work_dir/payload"
module_dir="$stage/usr/lib/wiresift"
notice_dir="$stage/usr/share/doc/$package_name"
mkdir -p "$stage/DEBIAN" "$module_dir" "$notice_dir/third-party" "$work_dir/debian"
"$python_bin" -m pip --disable-pip-version-check install --no-deps --no-index --no-compile \
    --target "$module_dir" "${wheel_files[0]}"
rm -f -- "$module_dir"/sqlcipher3-*.dist-info/direct_url.json "$module_dir"/sqlcipher3-*.dist-info/REQUESTED
extension_files=("$module_dir"/sqlcipher3/_sqlite3*.so)
[[ ${#extension_files[@]} -eq 1 && -s ${extension_files[0]} ]]
# Check the actual launcher interpreter can load the staged native module.
PYTHONPATH="$module_dir" /usr/bin/python3 -S -c 'import sqlcipher3; assert sqlcipher3.sqlite_version'

cat > "$work_dir/debian/control" <<EOF
Source: $package_name
Maintainer: $maintainer

Package: $package_name
Architecture: any
Description: native encrypted project runtime for WireSift
EOF
native_dependencies=$(cd "$work_dir" && dpkg-shlibdeps -O -e "${extension_files[0]}")
native_dependencies=${native_dependencies#shlibs:Depends=}
[[ -n $native_dependencies && $native_dependencies != *$'\n'* ]]
cat > "$stage/DEBIAN/control" <<EOF
Package: $package_name
Version: $version
Architecture: $architecture
Maintainer: $maintainer
Depends: wiresift (>= $base_version) | wiresift-html (>= $base_version), python3 (>= $base_abi), python3 (<< $next_abi), $native_dependencies
Section: net
Priority: optional
Description: native encrypted project runtime for WireSift
 Adds passphrase-protected project storage to an existing WireSift installation.
EOF
cp -- "$runtime_dir"/notices/*.txt "$notice_dir/third-party/"
cp -- "$runtime_dir/build-manifest.txt" "$runtime_dir/runtime.txt" "$runtime_dir/native-linkage.txt" "$notice_dir/"
cat > "$notice_dir/copyright" <<'EOF'
This add-on contains sqlcipher3 and its bundled SQLCipher Community,
SQLite and OpenSSL components. Individual notices and distribution
licenses are installed alongside this file in third-party/.
EOF
if [[ -n ${SOURCE_DATE_EPOCH:-} ]]; then
    find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
dpkg-deb --build --root-owner-group "$stage" "$output_dir/${package_name}_${version}_${architecture}.deb"
