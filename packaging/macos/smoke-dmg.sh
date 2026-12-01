#!/bin/bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 DISK_IMAGE" >&2
    exit 2
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
project_license="$script_dir/../../LICENSE"
work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-mac-smoke.XXXXXXXX")
mkdir -p "$work/mounted" "$work/install/Applications"
mounted=0
detach_image() {
    local attempt
    for ((attempt = 0; attempt < 5; attempt++)); do
        if hdiutil detach -quiet "$work/mounted"; then
            mounted=0
            return
        fi
        sleep 1
    done
    hdiutil detach "$work/mounted" || return
    mounted=0
}
cleanup() {
    if [[ $mounted == 1 ]]; then
        detach_image || return
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

check_installed_runtimes() {
    local launcher="$1/Contents/MacOS/WireSift"
    shift
    if [[ ${WIRESIFT_VERIFY_SQLCIPHER:-0} == 1 ]]; then
        set -- "$@" --check-project-encryption
    fi
    if [[ ${WIRESIFT_VERIFY_NATIVE_CAPTURE:-0} == 1 ]]; then
        set -- "$@" --check-native-capture
    fi
    if [[ ${WIRESIFT_VERIFY_SQLCIPHER:-0} == 1 && ${WIRESIFT_VERIFY_NATIVE_CAPTURE:-0} == 1 ]]; then
        set -- "$@" --check-native-encrypted-capture
    fi
    if [[ $# == 0 ]]; then
        return
    fi
    python3 - "$launcher" "$@" <<'PY'
import os
import subprocess
import sys
from pathlib import Path

launcher = Path(sys.argv[1])
environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH"}}
for option in sys.argv[2:]:
    subprocess.run([launcher, option], cwd=launcher.parent, env=environment, check=True, timeout=25)
    print(f"The bundled WireSift launcher completed {option}.")
PY
}

hdiutil verify -quiet "$1"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$work/mounted" "$1"
mounted=1
mounted_app="$work/mounted/WireSift.app"
installed_app="$work/install/Applications/WireSift.app"
/usr/bin/codesign --verify --deep --strict "$mounted_app"
cmp "$project_license" "$mounted_app/Contents/Resources/LICENSE"
check_installed_runtimes "$mounted_app"
python3 "$script_dir/smoke-app.py" "$mounted_app"
ditto "$mounted_app" "$installed_app"
detach_image
/usr/bin/codesign --verify --deep --strict "$installed_app"
cmp "$project_license" "$installed_app/Contents/Resources/LICENSE"
check_installed_runtimes "$installed_app"
python3 "$script_dir/smoke-app.py" "$installed_app"
rm -rf -- "$installed_app"
test ! -e "$installed_app"
echo "Launched the mounted and installed bundles, then removed the test installation."
