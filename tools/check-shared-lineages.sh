#!/usr/bin/env bash
set -euo pipefail
umask 077

# Uses only generated fixture keys and packages. Device mode requires a fresh test device.
sdk=${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}
signer="$sdk/build-tools/37.0.0/apksigner"
aapt="$sdk/build-tools/35.0.0/aapt2"
platform="$sdk/platforms/android-35/android.jar"
adb="$sdk/platform-tools/adb"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

prefix=io.github.miron404.apksigner.fixture.shared
permission=$prefix.TEST_SIGNATURE
mode=${1:---fixtures-only}
case "$mode" in
    --fixtures-only|--device) ;;
    *) echo "Use --fixtures-only or --device" >&2; exit 2 ;;
esac

generate() {
    local id=$1 algorithm=$2
    shift 2
    openssl genpkey -algorithm "$algorithm" "$@" -out "$id.pem" 2>/dev/null
    openssl req -new -x509 -key "$id.pem" -subj "/CN=APK Signer test $id" -days 5 -out "$id.crt"
    openssl pkcs8 -topk8 -nocrypt -in "$id.pem" -outform DER -out "$id.pk8"
}

generate first RSA -pkeyopt rsa_keygen_bits:2048
generate second RSA -pkeyopt rsa_keygen_bits:2048
generate third RSA -pkeyopt rsa_keygen_bits:4096
generate fourth EC -pkeyopt ec_paramgen_curve:P-256
generate classical RSA -pkeyopt rsa_keygen_bits:4096
generate pq ML-DSA-87

for id in first second third fourth; do
    # Only the source app's existing data and auth capability carry over.
    for successor in classical pq; do
        "$signer" rotate --out "$id-$successor.lineage" \
            --old-signer --key "$id.pk8" --cert "$id.crt" \
            --set-installed-data true --set-auth true --set-permission false --set-shared-uid false --set-rollback false \
            --new-signer --key "$successor.pk8" --cert "$successor.crt" \
            --set-installed-data true --set-auth true --set-permission false --set-shared-uid false --set-rollback false
    done
    declaration='<uses-permission android:name="'"$permission"'" />'
    if [[ $id == first ]]; then
        declaration='<permission android:name="'"$permission"'" android:protectionLevel="signature" />'
    fi
    for version in 1 2; do
        cat > AndroidManifest.xml <<MANIFEST
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="$prefix.$id" android:versionCode="$version" android:versionName="$version">
    <uses-sdk android:minSdkVersion="33" android:targetSdkVersion="35" />
    $declaration
    <application android:debuggable="true" android:hasCode="false" android:label="Signing fixture $id" />
</manifest>
MANIFEST
        "$aapt" link -I "$platform" --manifest AndroidManifest.xml -o "$id-$version-unsigned.apk"
    done
    "$signer" sign --v4-signing-enabled false --key "$id.pk8" --cert "$id.crt" \
        --out "$id-1.apk" "$id-1-unsigned.apk"
    "$signer" sign --v4-signing-enabled false --hybrid-min-sdk-version 37 \
        --key "$id.pk8" --cert "$id.crt" \
        --next-signer --hybrid-signer-role classical --signer-lineage "$id-classical.lineage" \
        --key classical.pk8 --cert classical.crt \
        --next-signer --hybrid-signer-role pqc --signer-lineage "$id-pq.lineage" \
        --key pq.pk8 --cert pq.crt --out "$id-2.apk" "$id-2-unsigned.apk"
    for version in 33 36 37; do
        "$signer" verify --min-sdk-version "$version" --max-sdk-version "$version" "$id-2.apk"
    done
done
echo "Official apksigner verified four independent lineages on API 33, 36 and 37."

if [[ $mode == --fixtures-only ]]; then exit 0; fi
device_sdk=$("$adb" shell getprop ro.build.version.sdk | tr -d '\r')
for id in first second third fourth; do
    if [[ -n $("$adb" shell pm path "$prefix.$id" 2>/dev/null) ]]; then
        echo "The test package $prefix.$id already exists. Use a fresh test device." >&2
        exit 1
    fi
    "$adb" install "$id-1.apk"
    "$adb" shell "run-as $prefix.$id sh -c 'echo fixture-$id > migration-marker'"
done

permission_granted() {
    "$adb" shell dumpsys package "$prefix.$1" | tr -d '\r' |
        awk -v pattern="$permission: granted=true" 'index($0, pattern) { found = 1 } END { exit !found }'
}
for id in second third fourth; do
    if permission_granted "$id"; then
        echo "Unexpected signature permission before migration for $id" >&2
        exit 1
    fi
done

# A valid APK with a different source proof must fail the installed-data check.
"$signer" sign --v4-signing-enabled false --hybrid-min-sdk-version 37 \
    --key second.pk8 --cert second.crt \
    --next-signer --hybrid-signer-role classical --signer-lineage second-classical.lineage \
    --key classical.pk8 --cert classical.crt \
    --next-signer --hybrid-signer-role pqc --signer-lineage second-pq.lineage \
    --key pq.pk8 --cert pq.crt --out wrong.apk first-2-unsigned.apk
if "$adb" install -r wrong.apk > wrong-status.txt 2>&1; then
    echo "PackageManager accepted the wrong lineage" >&2
    exit 1
fi
cat wrong-status.txt
grep -q 'INSTALL_FAILED_UPDATE_INCOMPATIBLE' wrong-status.txt

for id in first second third fourth; do
    "$adb" install -r "$id-2.apk"
    [[ $("$adb" shell "run-as $prefix.$id cat migration-marker" | tr -d '\r') == "fixture-$id" ]]
done
for id in second third fourth; do
    if (( device_sdk >= 37 )); then
        permission_granted "$id" || { echo "Expected signature permission after both apps use the shared pair" >&2; exit 1; }
    elif permission_granted "$id"; then
        echo "Classical fallback unexpectedly changed signature trust for $id" >&2
        exit 1
    fi
done
echo "PackageManager accepted four updates and preserved data on API $device_sdk. Signature-permission assertions passed."
