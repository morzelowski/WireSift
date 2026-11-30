#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != "--installed" ]; }; then
    echo "Usage: $0 PACKAGE.deb [--installed]" >&2
    exit 2
fi
: "${DISPLAY:?Run under an isolated X11 display}"

package_dir=$(mktemp -d)
app_pid=
cleanup() {
    if [ -n "$app_pid" ]; then
        kill "$app_pid" 2>/dev/null || true
        wait "$app_pid" 2>/dev/null || true
    fi
    rm -rf -- "$package_dir"
}
trap cleanup EXIT

package_name=$(dpkg-deb --field "$1" Package)
if [ "$package_name" != wiresift ]; then
    echo "Expected a WireSift package." >&2
    exit 1
fi
dpkg-deb --extract "$1" "$package_dir/unpacked"
desktop-file-validate "$package_dir/unpacked/usr/share/applications/wiresift.desktop"

cd "$package_dir"
export XDG_CONFIG_HOME="$package_dir/config"
if [ "${2-}" = "--installed" ]; then
    launcher="/usr/bin/wiresift"
else
    launcher="$package_dir/unpacked/usr/bin/wiresift"
fi
"$launcher" --help >/dev/null
"$launcher" > "$package_dir/launch.log" 2>&1 &
app_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if xwininfo -name WireSift 2>/dev/null | grep -q 'Map State: IsViewable'; then
        echo "The WireSift launcher opened a visible Tk window."
        exit 0
    fi
    kill -0 "$app_pid" 2>/dev/null || break
    sleep 0.2
done
cat "$package_dir/launch.log" >&2
echo "The WireSift launcher did not open a visible window." >&2
exit 1
