#!/bin/bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 DISK_IMAGE" >&2
    exit 2
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-mac-smoke.XXXXXXXX")
mkdir -p "$work/mounted" "$work/install/Applications"
mounted=0
cleanup() {
    if [[ $mounted == 1 ]]; then
        hdiutil detach -quiet "$work/mounted" || return
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

hdiutil verify -quiet "$1"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$work/mounted" "$1"
mounted=1
mounted_app="$work/mounted/WireSift.app"
installed_app="$work/install/Applications/WireSift.app"
/usr/bin/codesign --verify --deep --strict "$mounted_app"
python3 "$script_dir/smoke-app.py" "$mounted_app"
ditto "$mounted_app" "$installed_app"
hdiutil detach -quiet "$work/mounted"
mounted=0
/usr/bin/codesign --verify --deep --strict "$installed_app"
python3 "$script_dir/smoke-app.py" "$installed_app"
rm -rf -- "$installed_app"
test ! -e "$installed_app"
echo "Launched the mounted and installed bundles, then removed the test installation."
