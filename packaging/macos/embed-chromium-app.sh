#!/bin/bash
set -euo pipefail
export LC_ALL=C

fail() {
    printf '%s\n' "$1" >&2
    exit 2
}

if [[ $# != 3 && $# != 4 ]]; then
    fail "Usage: $0 CHROMIUM_APP CHROMIUM_LICENSE WIRESIFT_APP_CONTENTS [CHROMIUM_CREDITS]"
fi
source_app=$1
license=$2
contents=$3
credits=${4:-}
framework_name='Chromium Framework.framework'
source_framework="$source_app/Contents/Frameworks/$framework_name"
plist="$source_app/Contents/Info.plist"
browser="$contents/Helpers/Chromium.app"
notices="$contents/Resources/ThirdPartyNotices/Chromium"

if [[ ! -d $source_app || ! -f $license || ! -s $license || ! -d $contents ]]; then
    fail "Provide an extracted Chromium app, its upstream license, and the WireSift Contents directory."
fi
if [[ -e $browser || -L $browser || -e $notices || -L $notices ]]; then
    fail "The WireSift bundle already contains a Chromium payload or its notices."
fi
if [[ $# == 4 ]]; then
    if [[ ! -f $credits || ! -s $credits ]] \
        || ! /usr/bin/grep -Eiq -- '<!doctype html|<html([[:space:]]|>)' "$credits" \
        || /usr/bin/grep -Fiq -- 'This is sample credits page' "$credits"; then
        fail "Provide the complete third-party credits HTML for the exact Chromium build."
    fi
fi

plist_value() {
    /usr/libexec/PlistBuddy -c "Print :$1" "$plist"
}

version=$(plist_value CFBundleShortVersionString)
revision=$(plist_value SCMRevision)
bundle_id=$(plist_value CFBundleIdentifier)
if [[ ( $bundle_id != org.chromium.Chromium && $bundle_id != io.ungoogled-software.ungoogled-chromium ) \
      || $(plist_value CFBundleExecutable) != Chromium \
      || ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ \
      || ! $revision =~ ^[0-9a-f]{40}-refs/[a-zA-Z0-9/._-]+@\{\#[0-9]+\}$ ]]; then
    fail "The Chromium app must identify its version and upstream source revision."
fi
if [[ ! -x $source_app/Contents/MacOS/Chromium || ! -x $source_framework/Chromium\ Framework \
      || ! -s $source_framework/Resources/resources.pak \
      || ! -d $source_framework/Helpers/Chromium\ Helper\ \(Renderer\).app ]]; then
    fail "The Chromium app must include its executable, framework, resources and renderer helper."
fi
/usr/bin/lipo -verify_arch arm64 "$source_app/Contents/MacOS/Chromium"
/usr/bin/lipo -verify_arch arm64 "$source_framework/Chromium Framework"
for helper in "$source_framework"/Helpers/*.app; do
    name=${helper##*/}
    /usr/bin/lipo -verify_arch arm64 "$helper/Contents/MacOS/${name%.app}"
done

work=$(mktemp -d "$contents/.chromium-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
copy="$work/Chromium.app"
/usr/bin/ditto "$source_app" "$copy"
# Finder metadata can invalidate an otherwise correctly signed downloaded app.
/usr/bin/xattr -dr com.apple.FinderInfo "$copy"

seal_linker_signed_bundle() {
    local bundle=$1 metadata verification
    if verification=$(/usr/bin/codesign --verify --deep --strict "$bundle" 2>&1); then
        return
    fi
    if ! metadata=$(/usr/bin/codesign -d --verbose=4 "$bundle" 2>&1) \
        || [[ $metadata != *'flags=0x20002(adhoc,linker-signed)'* || $metadata != *'Sealed Resources=none'* ]] \
        || ! /usr/bin/codesign --verify --strict --ignore-resources "$bundle"; then
        printf '%s\n' "$verification" >&2
        fail "Chromium bundle failed signature verification and is not an unsealed linker-signed snapshot: $bundle"
    fi
    /usr/bin/codesign --force --sign - --preserve-metadata=entitlements,flags "$bundle"
}

signature=preserved
if ! /usr/bin/codesign --verify --deep --strict "$copy" >/dev/null 2>&1; then
    signature=ad-hoc
    framework="$copy/Contents/Frameworks/$framework_name"
    # Seal child bundles before their containers. Keep valid nested code intact.
    for helper in "$framework"/Helpers/*.app; do
        seal_linker_signed_bundle "$helper"
    done
    seal_linker_signed_bundle "$framework"
    seal_linker_signed_bundle "$copy"
fi
/usr/bin/codesign --verify --deep --strict "$copy"

mkdir -- "$work/Chromium"
/usr/bin/install -m 0644 "$license" "$work/Chromium/LICENSE.txt"
credit_status='not supplied (local development only)'
if [[ -n $credits ]]; then
    /usr/bin/install -m 0644 "$credits" "$work/Chromium/Credits.html"
    credit_status=supplied
fi
printf 'Version: %s\nBundle identifier: %s\nSource revision: %s\nBundle seal: %s\nThird-party credits: %s\n' \
    "$version" "$bundle_id" "$revision" "$signature" "$credit_status" > "$work/Chromium/Build.txt"
mkdir -p -- "$contents/Helpers" "$contents/Resources/ThirdPartyNotices"
mv -- "$copy" "$browser"
mv -- "$work/Chromium" "$notices"
