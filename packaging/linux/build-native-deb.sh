#!/usr/bin/env bash
set -euo pipefail
umask 022

if [[ $# -ne 5 && ( $# -ne 6 || $6 != --html ) ]]; then
    echo "Usage: $0 EXTENSION RUST_NOTICES_DIR VERSION MIN_WIRESIFT_VERSION OUTPUT_DIRECTORY [--html]" >&2
    exit 2
fi

source_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
extension=$(realpath -- "$1")
notices=$(realpath -- "$2")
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

if [[ ${extension##*/} != _native_capture.abi3.so || ! -s $extension ]]; then
    echo "Build the Linux ABI3 native capture extension before packaging" >&2
    exit 2
fi
case "$architecture" in
    amd64) rust_target=x86_64-unknown-linux-gnu ;;
    arm64) rust_target=aarch64-unknown-linux-gnu ;;
    *) echo "Unsupported Rust capture package architecture: $architecture" >&2; exit 2 ;;
esac
/usr/bin/python3 "$source_root/engine/collect_notices.py" "$notices" --verify "$rust_target"

mkdir -p -- "$5"
output_dir=$(cd -- "$5" && pwd)
work_dir=$(mktemp -d "$output_dir/.packaging.XXXXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT
base_package=wiresift
if [[ ${6:-} == --html ]]; then base_package=wiresift-html; fi
package_name=$base_package-native-capture
stage="$work_dir/payload"
module_dir="$stage/usr/lib/$base_package/wiresift"
notice_dir="$stage/usr/share/doc/$package_name"
mkdir -p "$stage/DEBIAN" "$module_dir" "$notice_dir" "$work_dir/debian"
staged_extension="$module_dir/_native_capture.abi3.so"
install -m 0644 -- "$extension" "$staged_extension"

/usr/bin/python3 -I -S - "$module_dir" "$base_package" <<'PY'
import sys

if sys.version_info < (3, 12):
    raise SystemExit("The Debian launcher requires Python 3.12 or newer")
sys.path.insert(0, sys.argv[1])
from _native_capture import Listener

if sys.argv[2] == "wiresift-html" and (
    not callable(getattr(Listener, "from_desktop_proxy", None))
    or getattr(Listener, "SUPPORTS_NETWORK_SETTINGS", False) is not True
    or getattr(Listener, "SUPPORTS_TLS_INSPECTION", False) is not True
):
    raise SystemExit("The HTML workspace requires network settings and HTTPS inspection in the Rust runtime")
PY

cat > "$work_dir/debian/control" <<EOF
Source: $package_name
Maintainer: $maintainer

Package: $package_name
Architecture: any
Description: native HTTP capture engine for WireSift
EOF
native_dependencies=$(cd "$work_dir" && dpkg-shlibdeps -O -e "$staged_extension")
if [[ $native_dependencies != shlibs:Depends=?* || $native_dependencies == *$'\n'* ]]; then
    echo "Could not determine package dependencies for the native capture extension" >&2
    exit 1
fi
native_dependencies=${native_dependencies#shlibs:Depends=}
cat > "$stage/DEBIAN/control" <<EOF
Package: $package_name
Version: $version
Architecture: $architecture
Maintainer: $maintainer
Depends: $base_package (>= $base_version), python3 (>= 3.12), $native_dependencies
Section: net
Priority: optional
Description: native HTTP capture engine for WireSift
 Adds an optional Rust HTTP and verified HTTPS listener for local traffic.
EOF

install -m 0644 -- "$notices/dependencies.json" "$notices/THIRD-PARTY-NOTICES.txt" "$notice_dir/"
cp -R -- "$notices/licenses" "$notices/rust-toolchain" "$notice_dir/"
readelf -W -d "$staged_extension" > "$notice_dir/native-linkage.txt"
cat > "$notice_dir/copyright" <<'EOF'
Rust dependency and toolchain notices for this add-on are installed in
THIRD-PARTY-NOTICES.txt, licenses/, and rust-toolchain/ in this directory.
EOF
if [[ -n ${SOURCE_DATE_EPOCH:-} ]]; then
    find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
dpkg-deb --build --root-owner-group "$stage" "$output_dir/${package_name}_${version}_${architecture}.deb"
