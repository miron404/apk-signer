#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -ne 2 || ( "$1" != build && "$1" != verify ) ]]; then
    echo "Usage: $0 build|verify FIXTURE_DIRECTORY" >&2
    exit 2
fi

output="$(realpath -m "$2")"
cd "$(dirname "$0")/.."
fixture="$PWD/tools/shared-uid-test"
package=io.github.miron404.apksigner.rotationtest
admin="$package/.TestAdmin"
permission_package=io.github.miron404.apksigner.permissiontest

build_fixtures() {
    local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Set ANDROID_HOME or ANDROID_SDK_ROOT}}"
    local platform="$sdk/platforms/android-35/android.jar" build_tools="$sdk/build-tools/37.0.0"
    local classes="$output/classes/${package//./\/}"
    mkdir -p "$output/classes" "$output/dex"
    javac --release 8 -cp "$platform" -d "$output/classes" "$fixture/ProbeReceiver.java" "$fixture/TestAdmin.java"
    "$build_tools/d8" --min-api 33 --lib "$platform" --output "$output/dex" \
        "$classes/ProbeReceiver.class" "$classes/TestAdmin.class"
    "$build_tools/aapt2" compile --dir "$fixture/res" -o "$output/resources.zip"
    for version in 1 2 3 4; do
        "$build_tools/aapt2" link -I "$platform" --manifest "$fixture/AndroidManifest.xml" \
            --version-code "$version" -o "$output/payload-$version.apk" "$output/resources.zip"
        zip -qj "$output/payload-$version.apk" "$output/dex/classes.dex"
        "$build_tools/zipalign" -f 4 "$output/payload-$version.apk" "$output/unsigned-$version.apk"
    done
    "$build_tools/aapt2" link -I "$platform" --manifest "$fixture/PeerManifest.xml" \
        --version-code 1 -o "$output/unsigned-peer.apk"
    local version permission_name
    for version in 1 2; do
        permission_name="$permission_package.SERVICE"
        [[ "$version" == 1 ]] || permission_name="$permission_name.V2"
        cat > "$output/PermissionManifest.xml" <<EOF
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$permission_package">
    <uses-sdk android:minSdkVersion="33" android:targetSdkVersion="34" />
    <permission android:name="$permission_name" android:protectionLevel="signature" />
    <uses-permission android:name="$permission_name" />
    <application android:hasCode="false" />
</manifest>
EOF
        "$build_tools/aapt2" link -I "$platform" --manifest "$output/PermissionManifest.xml" \
            --version-code "$version" -o "$output/permission-unsigned-$version.apk"
    done
}

probe() {
    local user="$1"
    shift
    adb shell am broadcast --user "$user" --receiver-foreground -a "$package.PROBE" \
        -n "$package/.ProbeReceiver" "$@"
}

check_state() {
    local response="$1" version="$2" owner="$3" marker="$4" signer="$5"
    echo "$response" >&2
    [[ "$response" == *"version=$version profileOwner=$owner ownPermission=0 marker=$marker currentSha256=$signer"* ]] || return 1
    sed -n 's/.*uid=\([0-9][0-9]*\) version=.*/\1/p' <<< "$response"
}

verify_update() {
    [[ "$(adb shell getprop ro.kernel.qemu)" == 1 && "$(adb shell getprop ro.build.version.sdk)" == 37 ]]
    local work_user source terminal personal_uid work_uid result
    source="$(cat "$output/source.sha256")"
    terminal="$(cat "$output/terminal.sha256")"
    adb install --no-incremental --user 0 -t "$output/baseline.apk"
    work_user="$(adb shell pm create-user --profileOf 0 --managed 'Rotation Test' | sed -n 's/^Success: created user id //p')"
    [[ "$work_user" =~ ^[0-9]+$ ]]
    adb shell cmd package install-existing --user "$work_user" "$package"
    adb shell dpm set-profile-owner --user "$work_user" "$admin"
    adb shell am start-user -w "$work_user"
    personal_uid="$(check_state "$(probe 0 --es marker personal-data)" 1 false personal-data "$source")"
    work_uid="$(check_state "$(probe "$work_user" --es marker work-data)" 1 true work-data "$source")"
    [[ "$personal_uid" =~ ^[0-9]+$ && "$work_uid" =~ ^[0-9]+$ ]]
    [[ "$work_uid" == "$((work_user * 100000 + personal_uid))" ]]

    if result="$(adb install --no-incremental --user 0 -r -t "$output/without-permission.apk" 2>&1)"; then
        echo 'The emulator accepted the control APK without permission capability' >&2
        return 1
    fi
    echo "$result"
    [[ "$result" == *"attempting to redeclare permission group $package.PROFILE"* ]]
    check_state "$(probe "$work_user")" 1 true work-data "$source" >/dev/null

    adb install --no-incremental --user 0 -r -t "$output/with-permission.apk"
    [[ "$(check_state "$(probe 0)" 3 false personal-data "$terminal")" == "$personal_uid" ]]
    [[ "$(check_state "$(probe "$work_user" --es profile_name Rotation-Updated)" 3 true work-data "$terminal")" == "$work_uid" ]]
    adb shell pm list users | grep -q 'Rotation-Updated'
    adb install --no-incremental --user 0 -r -t "$output/hybrid-follow-up.apk"
    [[ "$(check_state "$(probe 0)" 4 false personal-data "$terminal")" == "$personal_uid" ]]
    [[ "$(check_state "$(probe "$work_user" --es profile_name Rotation-Follow-Up)" 4 true work-data "$terminal")" == "$work_uid" ]]
    adb shell pm list users | grep -q 'Rotation-Follow-Up'
    adb shell dpm list-owners | grep -q "$package"
    if result="$(adb install --no-incremental --user 0 -t "$output/old-key-peer.apk" 2>&1)"; then
        echo 'A package signed only by the original key unexpectedly joined the rotated UID' >&2
        return 1
    fi
    echo "$result"
    [[ "$result" == *"has no signatures that match those in shared user $package.shared"* ]]
    echo 'Hybrid update preserved the UID, app data and managed profile control.'
}

verify_permission_update() {
    local result before after
    adb install --no-incremental --user 0 "$output/permission-baseline.apk"
    before="$(adb shell cmd package list packages --user 0 -U "$permission_package")"
    [[ "$before" == "package:$permission_package uid:"* ]]
    adb install --no-incremental --user 0 -r "$output/permission-baseline.apk"
    if result="$(adb install --no-incremental --user 0 -r "$output/permission-conflict.apk" 2>&1)"; then
        echo 'Android accepted an existing permission declaration without permission capability' >&2
        return 1
    fi
    echo "$result"
    [[ "$result" == *"INSTALL_FAILED_DUPLICATE_PERMISSION"* &&
        "$result" == *"attempting to redeclare permission $permission_package.SERVICE "* ]]
    adb install --no-incremental --user 0 -r "$output/permission-renamed.apk"
    after="$(adb shell cmd package list packages --user 0 -U "$permission_package")"
    [[ "$after" == "$before" ]]
    [[ "$(adb shell dumpsys package "$permission_package")" == *"versionCode=2 "* ]]
    echo 'Hybrid update preserved the UID with a newly named signature permission.'
}

case "$1" in
    build) build_fixtures ;;
    verify) verify_update; verify_permission_update ;;
esac
