#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 WIRESIFT_DEB ENCRYPTION_RUNTIME_DEB" >&2
    exit 2
fi

base_package=$(realpath "$1")
runtime_package=$(realpath "$2")
[[ $(dpkg-deb --field "$base_package" Package) == wiresift ]]
[[ $(dpkg-deb --field "$runtime_package" Package) == wiresift-encryption-runtime ]]
for package in wiresift wiresift-encryption-runtime; do
    installed_status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    if [[ -n $installed_status && $installed_status != not-installed ]]; then
        echo "Run the install smoke on a disposable host without existing WireSift package state" >&2
        exit 2
    fi
done

root_command=()
if [[ $(id -u) != 0 ]]; then
    root_command=(sudo --)
fi
cleanup() {
    "${root_command[@]}" apt-get purge -y wiresift-encryption-runtime wiresift
}
trap cleanup EXIT
"${root_command[@]}" apt-get install -y --no-install-recommends "$base_package" "$runtime_package"
(
    cd /tmp
    "${root_command[@]}" runuser -u nobody -- env -u PYTHONPATH -u PYTHONHOME \
        /usr/bin/wiresift --check-project-encryption
)
"${root_command[@]}" apt-get purge -y wiresift-encryption-runtime
[[ -x /usr/bin/wiresift && ! -d /usr/lib/wiresift/sqlcipher3 ]]
"${root_command[@]}" apt-get purge -y wiresift
[[ ! -e /usr/bin/wiresift ]]
trap - EXIT
