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
        dependencies='python3 (>= 3.12), python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1 (>= 2.40), python3-yaml'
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

architecture=all
chromium_archive=${WIRESIFT_CHROMIUM_ARCHIVE:-}
chromium_digest=${WIRESIFT_CHROMIUM_SHA256:-}
chromium_license=${WIRESIFT_CHROMIUM_LICENSE:-}
chromium_credits=${WIRESIFT_CHROMIUM_CREDITS:-}
if [ -n "$chromium_archive$chromium_digest$chromium_license$chromium_credits" ]; then
    if [ "$package_name" != "wiresift-html" ] || [ -z "$chromium_archive" ] || [ -z "$chromium_digest" ] \
        || [ -z "$chromium_license" ] || [ -z "$chromium_credits" ]; then
        echo "Supply all WIRESIFT_CHROMIUM inputs for the HTML package." >&2
        exit 2
    fi
    architecture=$(python3 "$packaging_dir/embed-chromium.py" "$chromium_archive" "$chromium_digest" \
        "$chromium_license" "$chromium_credits" "$package_dir")
    dependencies="$dependencies, libasound2t64 | libasound2, libgbm1, libnspr4, libnss3, libnss3-tools, libx11-xcb1, libxss1, libvulkan1, fonts-liberation"
fi

mkdir -p "$package_dir/DEBIAN" "$package_dir/usr/bin"
cat > "$package_dir/DEBIAN/control" <<EOF_CONTROL
Package: $package_name
Version: $version
Architecture: $architecture
Maintainer: $maintainer
Depends: $dependencies
Section: net
Priority: optional
Homepage: https://github.com/morzelowski/WireSift
Description: $description
EOF_CONTROL

if [ "$package_name" = "wiresift-html" ]; then
    for module in __init__ browser_ca_profile ca_store capture desktop_capture desktop_project diagnostics har_import html_preferences http_evidence l10n linux_browser linux_capture linux_html linux_mcp \
        linux_project_dialogs listener_settings mcp_history mcp_stdio message_preview message_search model native_proxy openapi_inventory packet_archive packet_metadata \
        passive_review pcap preview_geometry project project_cipher project_copy project_file proxy relay report_file resource_map resource_report resource_summary \
        catalogs/__init__ catalogs/de catalogs/fr catalogs/pt_br; do
        install -D -m 0644 -- "$source_dir/wiresift/$module.py" \
            "$package_dir/usr/lib/wiresift-html/wiresift/$module.py"
    done
    for asset in index.html styles.css app.js locales.js comparison.js decoder.js traffic-statistics.js variations.js; do
        install -D -m 0644 -- "$source_dir/wiresift/desktop_html/$asset" \
            "$package_dir/usr/lib/wiresift-html/wiresift/desktop_html/$asset"
    done
    /usr/bin/python3 -I - "$package_dir/usr/lib/wiresift-html" <<'PY_HTML_IMPORTS'
import sys

sys.path.insert(0, sys.argv[1])
from wiresift import ca_store, desktop_capture, desktop_project
PY_HTML_IMPORTS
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
            ! -path 'wiresift/linux_browser.py' \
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

dpkg-deb --build --root-owner-group "$package_dir" "$output_dir/${package_name}_${version}_${architecture}.deb"
