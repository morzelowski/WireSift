#!/bin/sh
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || { [ "$#" -eq 3 ] && [ "$3" != "--html" ]; }; then
    echo "Usage: $0 VERSION OUTPUT_DIRECTORY [--html]" >&2
    exit 2
fi

version=$1
output_dir=$2
case "${3-}" in
    --html)
        package_name=wiresift-html
        dependencies='python3 (>= 3.12), python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1 (>= 2.40)'
        description='HTML desktop workspace for recorded local network traffic
 Inspect recorded HTTP exchanges and edit project annotations in a native
 desktop window.'
        copyright_file=copyright-html
        ;;
    *)
        package_name=wiresift
        dependencies='python3 (>= 3.12), python3-tk'
        description='desktop workspace for authorized local network traffic
 WireSift captures and inspects HTTP and TCP traffic from explicitly
 configured local test clients and saves it in a searchable project.'
        copyright_file=copyright
        ;;
esac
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
Package: $package_name
Version: $version
Architecture: all
Maintainer: $maintainer
Depends: $dependencies
Section: net
Priority: optional
Homepage: https://github.com/morzelowski/WireSift
Description: $description
EOF_CONTROL

if [ "$package_name" = "wiresift-html" ]; then
    for module in __init__ capture desktop_capture desktop_project l10n linux_capture linux_html linux_mcp \
        linux_project_dialogs mcp_history mcp_stdio message_preview model native_proxy packet_archive packet_metadata \
        pcap preview_geometry project project_cipher project_file proxy relay resource_map \
        catalogs/__init__ catalogs/de catalogs/fr catalogs/pt_br; do
        install -D -m 0644 -- "$source_dir/wiresift/$module.py" \
            "$package_dir/usr/lib/wiresift-html/wiresift/$module.py"
    done
    for asset in index.html styles.css app.js locales.js; do
        install -D -m 0644 -- "$source_dir/wiresift/desktop_html/$asset" \
            "$package_dir/usr/lib/wiresift-html/wiresift/desktop_html/$asset"
    done
    cat > "$package_dir/usr/bin/wiresift-html" <<'EOF_HTML_LAUNCHER'
#!/usr/bin/python3 -I
import sys
from pathlib import Path

lib = Path(__file__).resolve().parents[1] / "lib"
sys.path[:0] = [str(lib / "wiresift-html"), str(lib / "wiresift")]
from wiresift.linux_html import main

main()
EOF_HTML_LAUNCHER
else
    (
        cd -- "$source_dir"
        find wiresift -type f -name '*.py' ! -path 'wiresift/linux_html.py' ! -path 'wiresift/linux_capture.py' \
            ! -path 'wiresift/linux_mcp.py' ! -path 'wiresift/linux_project_dialogs.py' \
            ! -path 'wiresift/desktop_capture.py' -exec sh -ec '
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
fi
chmod 0755 "$package_dir/usr/bin/$package_name"
install -D -m 0644 -- "$packaging_dir/$package_name.desktop" "$package_dir/usr/share/applications/$package_name.desktop"
install -D -m 0644 -- "$packaging_dir/$copyright_file" "$package_dir/usr/share/doc/$package_name/copyright"
install -D -m 0644 -- "$source_dir/LICENSE" "$package_dir/usr/share/doc/$package_name/LICENSE"
chmod 0755 "$package_dir"
find "$package_dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

dpkg-deb --build --root-owner-group "$package_dir" "$output_dir/${package_name}_${version}_all.deb"
