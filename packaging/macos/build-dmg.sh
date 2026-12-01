#!/bin/bash
set -euo pipefail

if [[ $# != 4 ]]; then
    echo "Usage: $0 SOURCE_ROOT VERSION OUTPUT_DIR NOTICE_DIR" >&2
    exit 2
fi
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "Build the Apple Silicon prototype on an arm64 macOS runner." >&2
    exit 2
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
source_root=$(cd "$1" && pwd)
version=$2
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Use a three-part numeric bundle version." >&2
    exit 2
fi
mkdir -p "$3"
output_dir=$(cd "$3" && pwd)
notice_dir=$(cd "$4" && pwd)
test -s "$notice_dir/CPython.txt"
test -s "$notice_dir/Tcl.txt"
test -s "$notice_dir/Tk.txt"

artifact="$output_dir/WireSift-$version-prototype-macos-arm64.dmg"
if [[ -e $artifact ]]; then
    echo "Choose an output directory without this version's disk image." >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-mac-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
python3 -m venv "$work/venv"
python="$work/venv/bin/python"
"$python" -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r "$script_dir/build-requirements.txt"

sqlcipher_wheel=${WIRESIFT_SQLCIPHER_WHEEL:-}
include_native_capture=${WIRESIFT_INCLUDE_NATIVE_CAPTURE:-0}
set --
if [[ -n $sqlcipher_wheel ]]; then
    test -f "$sqlcipher_wheel"
    test -s "$notice_dir/sqlcipher3.txt"
    test -s "$notice_dir/SQLCipher.txt"
    test -s "$notice_dir/OpenSSL-SQLCipher.txt"
    "$python" -m pip install --no-index --no-deps "$sqlcipher_wheel"
    (cd "$source_root" && "$python" -c 'from wiresift.project_cipher import require_sqlcipher; require_sqlcipher()')
    set -- --hidden-import sqlcipher3._sqlite3
fi
if [[ $include_native_capture == 1 ]]; then
    native_notices="$notice_dir/RustCapture"
    "$python" "$source_root/engine/collect_notices.py" "$native_notices" --verify aarch64-apple-darwin
    "$python" "$source_root/engine/build_extension.py"
    native_source="$source_root/wiresift/_native_capture.abi3.so"
    test "$(/usr/bin/lipo -archs "$native_source")" = arm64
    set -- "$@" --hidden-import wiresift._native_capture
else
    set -- "$@" --exclude-module wiresift._native_capture
    if [[ -e $notice_dir/RustCapture ]]; then
        ditto "$notice_dir" "$work/notices"
        rm -rf -- "$work/notices/RustCapture"
        notice_dir="$work/notices"
    fi
fi

cat > "$work/WireSift.py" <<'PY'
from wiresift.__main__ import main

if __name__ == "__main__":
    main()
PY

PYTHONHASHSEED=0 PYINSTALLER_CONFIG_DIR="$work/pyinstaller" \
    "$python" -m PyInstaller --clean --noconfirm --onedir --windowed --noupx \
    --name WireSift --target-architecture arm64 --osx-bundle-identifier io.github.morzelowski.WireSift \
    --paths "$source_root" --add-data "$notice_dir:ThirdPartyNotices" \
    --specpath "$work" --workpath "$work/build" --distpath "$work/dist" "$@" "$work/WireSift.py"

app="$work/dist/WireSift.app"
"$python" - "$app/Contents/Info.plist" "$version" <<'PY'
import plistlib
from pathlib import Path
import sys

path = Path(sys.argv[1])
properties = plistlib.loads(path.read_bytes())
properties["CFBundleVersion"] = sys.argv[2]
properties["CFBundleShortVersionString"] = sys.argv[2]
path.write_bytes(plistlib.dumps(properties))
PY
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict --verbose=2 "$app"
test "$(/usr/bin/lipo -archs "$app/Contents/MacOS/WireSift")" = arm64
if [[ -n $sqlcipher_wheel ]]; then
    cipher_module=$(find "$app/Contents/Frameworks" -type f -path '*/sqlcipher3/_sqlite3*.so')
    test -f "$cipher_module"
    test "$(/usr/bin/lipo -archs "$cipher_module")" = arm64
    test "$(/usr/bin/nm -gUj "$cipher_module" | LC_ALL=C sort -u)" = _PyInit__sqlite3
    links=$(/usr/bin/otool -L "$cipher_module")
    if printf '%s\n' "$links" | tail -n +2 | grep -Eq 'libcrypto|libssl|libsqlite3'; then
        echo "The frozen SQLCipher extension has unexpected dynamic dependencies." >&2
        exit 1
    fi
fi
native_module=$(find "$app/Contents/Frameworks" -type f -name '_native_capture*.so')
if [[ $include_native_capture == 1 ]]; then
    test "$native_module" = "$app/Contents/Frameworks/wiresift/_native_capture.abi3.so"
    test "$(/usr/bin/lipo -archs "$native_module")" = arm64
    test "$(/usr/bin/nm -gUj "$native_module" | LC_ALL=C sort -u)" = _PyInit__native_capture
    links=$(/usr/bin/otool -L "$native_module")
    if printf '%s\n' "$links" | tail -n +2 | grep -Eq 'Python\.framework|libpython[0-9.]'; then
        echo "The frozen Rust extension links to a specific CPython runtime." >&2
        exit 1
    fi
    test -s "$app/Contents/Resources/ThirdPartyNotices/RustCapture/dependencies.json"
else
    test -z "$native_module"
fi

mkdir "$work/image"
ditto "$app" "$work/image/WireSift.app"
ln -s /Applications "$work/image/Applications"
"$python" -VV > "$output_dir/macos-build-runtime.txt"
"$python" -m pip freeze --all >> "$output_dir/macos-build-runtime.txt"
sw_vers >> "$output_dir/macos-build-runtime.txt"
git -C "$source_root" rev-parse HEAD >> "$output_dir/macos-build-runtime.txt"
(
    cd "$app/Contents"
    find Frameworks MacOS -type f -print | LC_ALL=C sort
) > "$output_dir/macos-bundle-contents.txt"
(
    cd "$app/Contents"
    find Frameworks MacOS -type f -print0 | while IFS= read -r -d '' path; do
        if /usr/bin/file -b "$path" | grep -q Mach-O; then
            /usr/bin/otool -L "$path"
        fi
    done
) > "$output_dir/macos-library-links.txt"
"$work/venv/bin/pyi-archive_viewer" -l -r "$app/Contents/MacOS/WireSift" > "$output_dir/macos-python-contents.txt"

hdiutil create -quiet -volname WireSift -srcfolder "$work/image" -format UDZO "$artifact"
(cd "$output_dir" && shasum -a 256 "$(basename "$artifact")" > macos-SHA256SUMS)
