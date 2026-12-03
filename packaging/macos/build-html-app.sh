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
chromium_app=${WIRESIFT_CHROMIUM_APP:-}
chromium_license=${WIRESIFT_CHROMIUM_LICENSE:-}
chromium_credits=${WIRESIFT_CHROMIUM_CREDITS:-}
if [[ -n $chromium_app || -n $chromium_license || -n $chromium_credits ]]; then
    if [[ ! -d $chromium_app || ! -f $chromium_license || ! -s $chromium_license \
          || ! -f $chromium_credits || ! -s $chromium_credits ]]; then
        echo "Set WIRESIFT_CHROMIUM_APP, WIRESIFT_CHROMIUM_LICENSE, and WIRESIFT_CHROMIUM_CREDITS for the chosen Chromium build." >&2
        exit 2
    fi
fi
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
native_notices="$notice_dir/RustCapture"
app_name='WireSift HTML.app'
artifact="$output_dir/WireSift-HTML-$version-macos-arm64.dmg"
app_only=${WIRESIFT_APP_ONLY:-0}
if [[ $app_only != 0 && $app_only != 1 ]]; then
    echo "Set WIRESIFT_APP_ONLY to 0 or 1." >&2
    exit 2
fi
if [[ -e $output_dir/$app_name || ( $app_only == 0 && -e $artifact ) ]]; then
    echo "Use an output directory without this HTML preview." >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-html-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
app="$work/image/$app_name"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Helpers" "$contents/Resources/Desktop" "$contents/Resources/ThirdPartyNotices"
if [[ -n $chromium_app ]]; then
    bash "$script_dir/embed-chromium-app.sh" "$chromium_app" "$chromium_license" "$contents" "$chromium_credits"
fi
python3 -m venv "$work/venv"
python="$work/venv/bin/python"
"$python" -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r "$script_dir/build-requirements.txt"
"$python" -m pip install --no-index --no-deps "$sqlcipher_wheel"
(cd "$source_root" && "$python" -c 'from wiresift.project_cipher import require_sqlcipher; require_sqlcipher()')
"$python" "$source_root/engine/collect_notices.py" "$native_notices" --verify aarch64-apple-darwin
MACOSX_DEPLOYMENT_TARGET=13.0 "$python" "$source_root/engine/build_extension.py"
(cd "$source_root" && "$python" -c '
from wiresift._native_capture import Listener

if (not callable(getattr(Listener, "from_desktop_proxy", None))
        or getattr(Listener, "SUPPORTS_NETWORK_SETTINGS", False) is not True
        or getattr(Listener, "SUPPORTS_TLS_INSPECTION", False) is not True):
    raise SystemExit("The HTML workspace requires network settings and HTTPS inspection in the Rust runtime")
')

cat > "$work/WireSift.py" <<'PY'
import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["--desktop-capture"]:
        del sys.argv[1]
        from wiresift.desktop_capture import main
    elif sys.argv[1:2] == ["--mcp-stdio"]:
        del sys.argv[1]
        from wiresift.desktop_mcp import main
    else:
        from wiresift.desktop_project import main
    main()
PY
PYTHONHASHSEED=0 PYINSTALLER_CONFIG_DIR="$work/pyinstaller" \
    "$python" -m PyInstaller --clean --noconfirm --onedir --windowed --noupx \
    --name WireSift --target-architecture arm64 --osx-bundle-identifier io.github.morzelowski.WireSift.HTMLRuntime \
    --exclude-module tkinter --hidden-import sqlcipher3._sqlite3 --hidden-import wiresift._native_capture \
    --paths "$source_root" \
    --specpath "$work" --workpath "$work/bundle-build" --distpath "$work/bundle-dist" "$work/WireSift.py"

/usr/bin/ditto "$work/bundle-dist/WireSift.app" "$contents/Helpers/WireSiftRuntime.app"
for asset in index.html styles.css app.js locales.js comparison.js decoder.js traffic-statistics.js variations.js; do
    cp "$source_root/wiresift/desktop_html/$asset" "$contents/Resources/Desktop/$asset"
done
cp "$source_root/LICENSE" "$contents/Resources/LICENSE"
for notice in "${notices[@]}"; do
    cp "$notice_dir/$notice.txt" "$contents/Resources/ThirdPartyNotices/$notice.txt"
done
for notice in PyYAML-6.0.4 LibYAML-0.2.6; do
    cp "$source_root/packaging/licenses/$notice.txt" "$contents/Resources/ThirdPartyNotices/$notice.txt"
done
/usr/bin/ditto "$native_notices" "$contents/Resources/ThirdPartyNotices/RustCapture"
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
/usr/bin/swiftc -O -parse-as-library -target arm64-apple-macos13.0 -module-cache-path "$work/swift-cache" \
    "$script_dir/html-main.swift" "$script_dir/html-capture.swift" "$script_dir/html-capture-smoke.swift" "$script_dir/html-mcp.swift" \
    "$script_dir/html-browser.swift" \
    -o "$contents/MacOS/WireSift"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
test "$(/usr/bin/lipo -archs "$contents/MacOS/WireSift")" = arm64
runtime="$contents/Helpers/WireSiftRuntime.app/Contents/MacOS/WireSift"
frameworks="$contents/Helpers/WireSiftRuntime.app/Contents/Frameworks"
yaml_module=$(find "$frameworks" -type f -path '*/yaml/_yaml*.so')
test -f "$yaml_module"
test "$(/usr/bin/lipo -archs "$yaml_module")" = arm64
cipher_module=$(find "$frameworks" -type f -path '*/sqlcipher3/_sqlite3*.so')
test -f "$cipher_module"
test "$(/usr/bin/lipo -archs "$cipher_module")" = arm64
test "$(/usr/bin/nm -gUj "$cipher_module" | LC_ALL=C sort -u)" = _PyInit__sqlite3
links=$(/usr/bin/otool -L "$cipher_module")
if printf '%s\n' "$links" | tail -n +2 | grep -Eq 'libcrypto|libssl|libsqlite3'; then
    echo "The frozen SQLCipher extension has unexpected dynamic dependencies." >&2
    exit 1
fi
native_module=$(find "$frameworks" -type f -name '_native_capture*.so')
test "$native_module" = "$frameworks/wiresift/_native_capture.abi3.so"
test "$(/usr/bin/lipo -archs "$native_module")" = arm64
test "$(/usr/bin/nm -gUj "$native_module" | LC_ALL=C sort -u)" = _PyInit__native_capture
native_links=$(/usr/bin/otool -L "$native_module")
if printf '%s\n' "$native_links" | tail -n +2 | grep -Eq 'Python\.framework|libpython[0-9.]'; then
    echo "The frozen Rust extension links to a specific CPython runtime." >&2
    exit 1
fi
"$python" - "$runtime" <<'PY'
import subprocess
import sys

probe = subprocess.run([sys.argv[1], "--desktop-capture"], input=b"{}\n", capture_output=True, check=True, timeout=8)
if probe.stdout != b'{"ok":false,"error":"invalid_request"}\n':
    raise SystemExit("The bundled capture helper did not answer over its private pipe")
PY
test -s "$contents/Resources/ThirdPartyNotices/RustCapture/dependencies.json"
"$work/venv/bin/pyi-archive_viewer" -lr "$runtime" > "$work/python-archive.txt"
tk_files=$(find "$contents/Helpers" \
    \( -iname '*_tkinter*' -o -iname 'Tcl.framework' -o -iname 'Tk.framework' \
       -o -iname 'libtcl*.dylib' -o -iname 'libtk*.dylib' -o -iname '_tcl_data' \
       -o -iname '_tk_data' \) -print -quit)
if [[ -n $tk_files ]] || grep -Eq "'(_tkinter|tkinter)([.']|$)" "$work/python-archive.txt"; then
    echo "The HTML preview unexpectedly depends on Tk." >&2
    exit 1
fi

if [[ $app_only == 0 ]]; then
    ln -s /Applications "$work/image/Applications"
    /usr/bin/hdiutil create -quiet -volname 'WireSift HTML' -srcfolder "$work/image" -format UDZO "$artifact"
fi
/usr/bin/ditto "$app" "$output_dir/$app_name"
/usr/bin/codesign --verify --deep --strict "$output_dir/$app_name"
if [[ $app_only == 0 ]]; then
    (cd "$output_dir" && shasum -a 256 "$(basename "$artifact")" > macos-html-SHA256SUMS)
fi
{
    "$python" -VV
    /usr/bin/swiftc --version
    sw_vers
    printf 'SQLCipher wheel SHA-256 %s\n' "${cipher_digest%% *}"
    printf '\nRust capture module linkage\n%s\n' "$native_links"
    /usr/bin/vtool -show-build "$native_module"
    if [[ -n $chromium_app ]]; then
        printf '\nBundled Chromium\n'
        cat "$contents/Resources/ThirdPartyNotices/Chromium/Build.txt"
    fi
    git -C "$source_root" rev-parse HEAD
} > "$output_dir/macos-html-build-runtime.txt"
