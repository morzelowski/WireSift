#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 WIRESIFT_DEB NATIVE_CAPTURE_DEB" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
installed_license=/usr/share/doc/wiresift/LICENSE
base_package=$(realpath -- "$1")
native_package=$(realpath -- "$2")
native_name=wiresift-native-capture
extension=/usr/lib/wiresift/wiresift/_native_capture.abi3.so
notice_dir="/usr/share/doc/$native_name"
[[ $(dpkg-deb --field "$base_package" Package) == wiresift ]]
[[ $(dpkg-deb --field "$native_package" Package) == "$native_name" ]]
for package in wiresift "$native_name"; do
    installed_status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    if [[ -n $installed_status && $installed_status != not-installed ]]; then
        echo "Run the install smoke on a disposable host without existing WireSift package state" >&2
        exit 2
    fi
done
[[ ! -e /usr/bin/wiresift && ! -L /usr/bin/wiresift && ! -e $extension && ! -L $extension ]]

root_command=()
if [[ $(id -u) != 0 ]]; then
    root_command=(sudo --)
fi
cd /tmp
probe_dir=$("${root_command[@]}" runuser -u nobody -- mktemp -d /tmp/wiresift-native-smoke.XXXXXXXX)
cleanup() {
    local package
    for package in "$native_name" wiresift; do
        if dpkg-query -W "$package" >/dev/null 2>&1; then
            "${root_command[@]}" apt-get purge -y "$package" || true
        fi
    done
    "${root_command[@]}" runuser -u nobody -- rm -rf -- "$probe_dir"
}
run_installed_probe() {
    "${root_command[@]}" runuser -u nobody -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 \
        HOME="$probe_dir" TMPDIR="$probe_dir" XDG_CONFIG_HOME="$probe_dir/config" \
        PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
        /usr/bin/wiresift --check-native-capture
}
verify_native_absent() {
    local output status=0
    [[ ! -e $extension && ! -L $extension ]]
    output=$(run_installed_probe 2>&1) || status=$?
    if [[ $status != 1 || $output != 'The optional native capture engine is unavailable.' ]]; then
        echo "Expected the installed launcher to report that the optional native capture engine is unavailable" >&2
        printf '%s\n' "$output" >&2
        return 1
    fi
}

trap cleanup EXIT
# Include the project license even on container images that omit documentation.
"${root_command[@]}" apt-get -o "DPkg::Options::=--path-include=$installed_license" \
    install -y --no-install-recommends "$base_package"
[[ $(dpkg-query -W -f='${Version}' wiresift) == "$(dpkg-deb --field "$base_package" Version)" ]]
cmp "$script_dir/../../LICENSE" "$installed_license"
verify_native_absent
# Keep this package's notices even on container images that omit documentation.
"${root_command[@]}" apt-get -o 'DPkg::Options::=--path-include=/usr/share/doc/wiresift-native-capture/*' \
    install -y --no-install-recommends "$native_package"
[[ $(dpkg-query -W -f='${Version}' "$native_name") == "$(dpkg-deb --field "$native_package" Version)" ]]
[[ $(dpkg-query -S "$extension") == "$native_name: $extension" && -s $extension ]]
[[ -s $notice_dir/dependencies.json && -s $notice_dir/THIRD-PARTY-NOTICES.txt ]]
[[ -d $notice_dir/licenses && -d $notice_dir/rust-toolchain ]]
run_installed_probe

"${root_command[@]}" apt-get purge -y "$native_name"
[[ -x /usr/bin/wiresift && ! -e $notice_dir ]]
verify_native_absent
env -i HOME="${HOME:-/tmp}" PATH=/usr/bin:/bin LANG=C.UTF-8 PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
    xvfb-run -a bash "$script_dir/smoke-deb.sh" "$base_package" --installed
"${root_command[@]}" apt-get purge -y wiresift
[[ ! -e /usr/bin/wiresift && ! -L /usr/bin/wiresift && ! -e $installed_license && ! -L $installed_license ]]
"${root_command[@]}" runuser -u nobody -- rm -rf -- "$probe_dir"
trap - EXIT
