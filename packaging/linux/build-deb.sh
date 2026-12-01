#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi

version=$1
output_dir=$2
maintainer=${WIRESIFT_DEB_MAINTAINER:?Set the Debian maintainer name and email}
if [ "$(printf '%s' "$maintainer" | wc -l)" -ne 0 ]; then
    echo "The maintainer must be a single line." >&2
    exit 2
fi
dpkg --validate-version "$version"

source_dir=$(git rev-parse --show-toplevel)
packaging_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$source_dir" log -1 --format=%ct)}
export LC_ALL=C
export TZ=UTC
umask 022
mkdir -p -- "$output_dir"
package_dir=$(mktemp -d)
trap 'rm -rf -- "$package_dir"' EXIT

mkdir -p "$package_dir/DEBIAN" "$package_dir/usr/bin"
cat > "$package_dir/DEBIAN/control" <<EOF_CONTROL
Package: wiresift
Version: $version
Architecture: all
Maintainer: $maintainer
Depends: python3 (>= 3.12), python3-tk
Section: net
Priority: optional
Homepage: https://github.com/morzelowski/WireSift
Description: desktop workspace for authorized local network traffic
 WireSift captures and inspects HTTP and TCP traffic from explicitly
 configured local test clients and saves it in a searchable project.
EOF_CONTROL

(
    cd -- "$source_dir"
    find wiresift -type f -name '*.py' -exec sh -ec '
        destination=$1
        shift
        for source do
            install -D -m 0644 -- "$source" "$destination/$source"
        done
    ' sh "$package_dir/usr/lib/wiresift" {} +
)
cat > "$package_dir/usr/bin/wiresift" <<'EOF_LAUNCHER'
#!/usr/bin/python3
import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib" / "wiresift"))
runpy.run_module("wiresift", run_name="__main__")
EOF_LAUNCHER
chmod 0755 "$package_dir/usr/bin/wiresift"
install -D -m 0644 -- "$packaging_dir/wiresift.desktop" "$package_dir/usr/share/applications/wiresift.desktop"
install -D -m 0644 -- "$packaging_dir/copyright" "$package_dir/usr/share/doc/wiresift/copyright"
install -D -m 0644 -- "$source_dir/LICENSE" "$package_dir/usr/share/doc/wiresift/LICENSE"
chmod 0755 "$package_dir"
find "$package_dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

dpkg-deb --build --root-owner-group "$package_dir" "$output_dir/wiresift_${version}_all.deb"
