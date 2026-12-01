#!/bin/bash
set -euo pipefail
unset PYTHONPATH

if [[ $# != 4 ]]; then
    echo "Usage: $0 SOURCE_ROOT VERSION OUTPUT_DIR NOTICE_DIR" >&2
    exit 2
fi
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "Build the Apple Silicon HTML preview on arm64 macOS." >&2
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
sqlcipher_wheel=${WIRESIFT_SQLCIPHER_WHEEL:-}
if [[ ! -f $sqlcipher_wheel ]]; then
    echo "Set WIRESIFT_SQLCIPHER_WHEEL to the wheel produced by build-sqlcipher-wheel.sh." >&2
    exit 2
fi
cipher_digest=$(shasum -a 256 "$sqlcipher_wheel")
if ! LC_ALL=C grep -Fxq "${cipher_digest%% *}  $(basename "$sqlcipher_wheel")" \
    "$(dirname "$sqlcipher_wheel")/sqlcipher-wheel-SHA256SUMS"; then
    echo "The SQLCipher wheel must match its build manifest." >&2
    exit 2
fi
notices=(CPython SQLite OpenSSL sqlcipher3 SQLCipher OpenSSL-SQLCipher sqlcipher-source)
for notice in "${notices[@]}"; do
    test -s "$notice_dir/$notice.txt"
done
app_name='WireSift HTML.app'
artifact="$output_dir/WireSift-HTML-$version-macos-arm64.dmg"
if [[ -e $output_dir/$app_name || -e $artifact ]]; then
    echo "Use an output directory without this HTML preview." >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-html-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
python3 -m venv "$work/venv"
python="$work/venv/bin/python"
"$python" -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r "$script_dir/build-requirements.txt"
"$python" -m pip install --no-index --no-deps "$sqlcipher_wheel"
(cd "$source_root" && "$python" -c 'from wiresift.project_cipher import require_sqlcipher; require_sqlcipher()')

cat > "$work/WireSift.py" <<'PY'
from wiresift.desktop_project import main

if __name__ == "__main__":
    main()
PY
PYTHONHASHSEED=0 PYINSTALLER_CONFIG_DIR="$work/pyinstaller" \
    "$python" -m PyInstaller --clean --noconfirm --onedir --windowed --noupx \
    --name WireSift --target-architecture arm64 --osx-bundle-identifier io.github.morzelowski.WireSift.HTMLRuntime \
    --exclude-module tkinter --hidden-import sqlcipher3._sqlite3 --paths "$source_root" \
    --specpath "$work" --workpath "$work/bundle-build" --distpath "$work/bundle-dist" "$work/WireSift.py"

app="$work/image/$app_name"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Helpers" "$contents/Resources/Desktop" "$contents/Resources/ThirdPartyNotices"
/usr/bin/ditto "$work/bundle-dist/WireSift.app" "$contents/Helpers/WireSiftRuntime.app"
for asset in index.html styles.css app.js locales.js; do
    cp "$source_root/wiresift/desktop_html/$asset" "$contents/Resources/Desktop/$asset"
done
cp "$source_root/LICENSE" "$contents/Resources/LICENSE"
for notice in "${notices[@]}"; do
    cp "$notice_dir/$notice.txt" "$contents/Resources/ThirdPartyNotices/$notice.txt"
done
"$python" - "$contents/Info.plist" "$version" <<'PY'
import plistlib
from pathlib import Path
import sys

path = Path(sys.argv[1])
version = sys.argv[2]
path.write_bytes(plistlib.dumps({
    "CFBundleName": "WireSift HTML",
    "CFBundleDisplayName": "WireSift HTML",
    "CFBundleExecutable": "WireSift",
    "CFBundleIdentifier": "io.github.morzelowski.WireSift.HTMLPreview",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": version,
    "CFBundleVersion": version,
    "LSMinimumSystemVersion": "13.0",
    "NSHighResolutionCapable": True,
}))
PY
/usr/bin/swiftc -O -target arm64-apple-macos13.0 -module-cache-path "$work/swift-cache" \
    "$script_dir/html-main.swift" -o "$contents/MacOS/WireSift"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
test "$(/usr/bin/lipo -archs "$contents/MacOS/WireSift")" = arm64
runtime="$contents/Helpers/WireSiftRuntime.app/Contents/MacOS/WireSift"
cipher_module=$(find "$contents/Helpers/WireSiftRuntime.app/Contents/Frameworks" -type f -path '*/sqlcipher3/_sqlite3*.so')
test -f "$cipher_module"
test "$(/usr/bin/lipo -archs "$cipher_module")" = arm64
test "$(/usr/bin/nm -gUj "$cipher_module" | LC_ALL=C sort -u)" = _PyInit__sqlite3
links=$(/usr/bin/otool -L "$cipher_module")
if printf '%s\n' "$links" | tail -n +2 | grep -Eq 'libcrypto|libssl|libsqlite3'; then
    echo "The frozen SQLCipher extension has unexpected dynamic dependencies." >&2
    exit 1
fi
"$work/venv/bin/pyi-archive_viewer" -lr "$runtime" > "$work/python-archive.txt"
tk_files=$(find "$contents/Helpers" \
    \( -iname '*_tkinter*' -o -iname 'Tcl.framework' -o -iname 'Tk.framework' \
       -o -iname 'libtcl*.dylib' -o -iname 'libtk*.dylib' -o -iname '_tcl_data' \
       -o -iname '_tk_data' \) -print -quit)
if [[ -n $tk_files ]] || grep -Eq "'(_tkinter|tkinter)([.']|$)" "$work/python-archive.txt"; then
    echo "The HTML preview unexpectedly depends on Tk." >&2
    exit 1
fi

ln -s /Applications "$work/image/Applications"
/usr/bin/hdiutil create -quiet -volname 'WireSift HTML' -srcfolder "$work/image" -format UDZO "$artifact"
/usr/bin/ditto "$app" "$output_dir/$app_name"
(cd "$output_dir" && shasum -a 256 "$(basename "$artifact")" > macos-html-SHA256SUMS)
{
    "$python" -VV
    /usr/bin/swiftc --version
    sw_vers
    printf 'SQLCipher wheel SHA-256 %s\n' "${cipher_digest%% *}"
    git -C "$source_root" rev-parse HEAD
} > "$output_dir/macos-html-build-runtime.txt"
