#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 4 ]]; then
    echo "Usage: $0 WIRESIFT_DEB ENCRYPTION_RUNTIME_DEB [PREVIOUS_ENCRYPTION_RUNTIME_DEB [NATIVE_CAPTURE_DEB]]" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
installed_license=/usr/share/doc/wiresift/LICENSE
base_package=$(realpath -- "$1")
runtime_package=$(realpath -- "$2")
[[ $(dpkg-deb --field "$base_package" Package) == wiresift ]]
[[ $(dpkg-deb --field "$runtime_package" Package) == wiresift-encryption-runtime ]]
base_version=$(dpkg-deb --field "$base_package" Version)
runtime_version=$(dpkg-deb --field "$runtime_package" Version)
initial_package=$runtime_package
initial_version=$runtime_version
if [[ $# -ge 3 ]]; then
    initial_package=$(realpath -- "$3")
    [[ $(dpkg-deb --field "$initial_package" Package) == wiresift-encryption-runtime ]]
    initial_version=$(dpkg-deb --field "$initial_package" Version)
    if ! dpkg --compare-versions "$initial_version" lt "$runtime_version"; then
        echo "The previous encryption runtime must have a lower Debian package version" >&2
        exit 2
    fi
fi
packages=(wiresift-encryption-runtime wiresift)
native_package=
if [[ $# -eq 4 ]]; then
    native_name=wiresift-native-capture
    native_package=$(realpath -- "$4")
    native_extension=/usr/lib/wiresift/wiresift/_native_capture.abi3.so
    native_notices="/usr/share/doc/$native_name"
    [[ $(dpkg-deb --field "$native_package" Package) == "$native_name" ]]
    [[ ! -e $native_extension && ! -L $native_extension ]]
    native_version=$(dpkg-deb --field "$native_package" Version)
    packages=("$native_name" "${packages[@]}")
fi
for package in "${packages[@]}"; do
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
project_dir=
run_as_nobody() {
    "${root_command[@]}" runuser -u nobody -- "$@"
}
cleanup() {
    local status=0
    "${root_command[@]}" apt-get purge -y "${packages[@]}" || status=$?
    if [[ -n $project_dir ]]; then
        run_as_nobody rm -rf -- "$project_dir" || status=$?
    fi
    return "$status"
}
verify_installed_runtime() {
    [[ $(dpkg-query -W -f='${Version}' wiresift) == "$base_version" ]]
    [[ $(dpkg-query -W -f='${Version}' wiresift-encryption-runtime) == "$1" ]]
    run_as_nobody env -u PYTHONPATH -u PYTHONHOME /usr/bin/wiresift --check-project-encryption
}
probe_upgrade_project() {
    run_as_nobody /usr/bin/python3 -I -S - "$project_dir/upgrade.wiresiftx" "$1" <<'PY'
from contextlib import closing
from pathlib import Path
import sys

installed = Path("/usr/lib/wiresift").resolve()
sys.path.insert(0, str(installed))

from sqlcipher3 import _sqlite3
from wiresift.model import Exchange
from wiresift import project

assert Path(project.__file__).resolve().is_relative_to(installed / "wiresift")
assert Path(_sqlite3.__file__).resolve().is_relative_to(installed / "sqlcipher3")

path = Path(sys.argv[1])
create = sys.argv[2] == "create"
password = "WireSift disposable upgrade fixture \u017c"
marker = b"WireSift synthetic pre-upgrade exchange"
exchange = Exchange(0, 0, "GET", "http://127.0.0.1/upgrade-smoke", 200, (), (), b"", marker, 0, len(marker))
with closing(project.Project(path, create=create, password=password)) as opened:
    if create:
        opened.append(exchange)
    else:
        (row,) = opened.history()
        assert opened.get(row.id) == exchange, "The upgraded runtime could not recover the existing exchange"
PY
}

cd /tmp
trap cleanup EXIT
# Include the project license even on container images that omit documentation.
"${root_command[@]}" apt-get -o "DPkg::Options::=--path-include=$installed_license" \
    install -y --no-install-recommends "$base_package" "$initial_package"
cmp "$script_dir/../../LICENSE" "$installed_license"
verify_installed_runtime "$initial_version"
if [[ $# -ge 3 ]]; then
    project_dir=$(run_as_nobody mktemp -d /tmp/wiresift-encryption-upgrade.XXXXXXXX)
    probe_upgrade_project create
    "${root_command[@]}" apt-get install -y --only-upgrade --no-install-recommends "$runtime_package"
    verify_installed_runtime "$runtime_version"
    probe_upgrade_project reopen
    printf 'Reopened the synthetic encrypted project after upgrading the runtime from %s to %s\n' \
        "$initial_version" "$runtime_version"
fi
if [[ -n $native_package ]]; then
    "${root_command[@]}" apt-get -o "DPkg::Options::=--path-include=$native_notices/*" \
        install -y --no-install-recommends "$native_package"
    [[ $(dpkg-query -W -f='${Version}' "$native_name") == "$native_version" ]]
    [[ $(dpkg-query -S "$native_extension") == "$native_name: $native_extension" && -s $native_extension ]]
    [[ -s $native_notices/dependencies.json ]]
    verify_installed_runtime "$runtime_version"
    run_as_nobody env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TMPDIR="$project_dir" \
        PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
        timeout --kill-after=5s 30s /usr/bin/wiresift --check-native-encrypted-capture
    printf 'Verified installed Rust capture %s with SQLCipher runtime %s\n' "$native_version" "$runtime_version"
    "${root_command[@]}" apt-get purge -y "$native_name"
    [[ ! -e $native_extension && ! -L $native_extension && ! -e $native_notices && -x /usr/bin/wiresift ]]
fi
if [[ -n $project_dir ]]; then
    run_as_nobody rm -rf -- "$project_dir"
    project_dir=
fi
"${root_command[@]}" apt-get purge -y wiresift-encryption-runtime
[[ -x /usr/bin/wiresift && ! -d /usr/lib/wiresift/sqlcipher3 ]]
"${root_command[@]}" apt-get purge -y wiresift
[[ ! -e /usr/bin/wiresift && ! -e $installed_license && ! -L $installed_license ]]
trap - EXIT
