# Shared hybrid identities

Android 17 accepts a package update signed with a v3.2 pair when both proofs in that APK have
the same preceding certificates and capabilities and authorize its installed signer for
installed data. App A can carry proofs A → classical and A → ML-DSA while app B carries
B → classical and B → ML-DSA. Android represents the classical hybrid signer immediately
before the ML-DSA terminal signer and checks each update against its package's installed
signing details. Each package keeps its own ancestry. Reusing the complete pair on subsequent
hybrid updates is permitted. Reusing one of its keys alone is subject to v3.2 restrictions.
[AOSP v3.2](https://source.android.com/docs/security/features/apksigning/v3-2)
[PackageManager update checks](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-security-17.0.0_r4/services/core/java/com/android/server/pm/PackageManagerServiceUtils.java)
[Android 17 SigningDetails](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-security-17.0.0_r4/core/java/android/content/pm/SigningDetails.java)

The shared current pair can make apps eligible for each other's signature-level permissions
even when predecessors lack that capability. Review signature permissions, explicit signer
comparisons and interactions with other packages. Shared UID checks also compare histories
and can reject divergent lineages. APK Signer excludes shared UID and split installations
from bulk migration. Android 17 supports a separately reviewed [dedicated shared UID profile](POST_QUANTUM_MIGRATION.md#shared-uid-apps).
Use dedicated pairs where apps require separate trust boundaries.
On legacy Android, the classical fallback still determines applicable trust.
[Android 17 permission policy](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-security-17.0.0_r4/services/permission/java/com/android/server/permission/access/permission/AppIdPermissionPolicy.kt)
[AOSP v3](https://source.android.com/docs/security/features/apksigning/v3)
[AOSP v3.1](https://source.android.com/docs/security/features/apksigning/v3-1)

## Keys, certificates and profiles

- The hybrid owner record stores one classical PKCS#12 and one ML-DSA PKCS#12 with their
  exact X.509 certificates. Each additional profile stores the owner ID, two proofs of
  rotation, its own certificate and capability metadata, and known package names. The owner
  carries the first profile, so both are usable when the atomic record commits. Existing
  hybrid identities can act as owners directly.
- Each profile has identical predecessor certificates and capabilities in both proofs.
  Its root and fallback resolve independently of the shared pair. The signing service
  validates the exact terminal certificates and both proofs. Standard transitions
  grant installed data and auth and keep predecessor signature permissions, shared UID
  and rollback disabled.
- The AKR1 record version 2 authenticates new package associations and owner references
  inside the existing hardware-wrapped envelope. Old key records remain readable.
  Encrypted backup payload v3 preserves the shared pair once, along with every profile
  and package association. v1 and v2 archives remain readable. Restore commits classical
  dependencies and owners before references. Each record is atomic and can be retried
  after interruption. Deletion is blocked for a pair or classical key still needed by a
  profile.
- In **Settings**, choose **Export encrypted backup**. Keep its passphrase separately.
  Use **Settings → Import backup** in an isolated test installation and check that the source certificates,
  proofs and shared references are present and can sign a test APK. Export a fresh
  backup after creating profiles. An archive is sealed again with the destination
  hardware key. An in-place software update should retain the original master key.

## Certificate detection and profile selection

**Select installed application** uses PackageManager with GET_SIGNING_CERTIFICATES.
The current fingerprint is SHA-256 over the DER supplied by apkContentsSigners.
signingCertificateHistory supplies previous certificates for a single current signer.
The picker selects a unique current match and checks the signing history. APK Signer
rereads the installed certificate after authentication. A historical certificate alone
does not authorize rotation.

**Extract from APK → Choose APK** uses the system file picker. Official apksig verifies
the APK and identifies the signer applicable to the current Android version. APKs
with invalid signatures or multiple independent current signers cannot authorize a
rotation. For APKs that already carry v3.2, the full verified APK also identifies the
established hybrid pair when an earlier device uses the classical fallback.
**Enter manually** requires an independently obtained fingerprint. Manual entry
cannot verify the installed app.

**Sign an APK → Automatically select signing profile** matches a verified source
certificate and history, or the exact hybrid pair and both proofs. Choose explicitly
if several profiles match. An unsigned APK can get a suggestion from a saved package
association. Confirm its provenance before signing. A package name alone does not
prove origin and an invalid signature gets no automatic profile.

## Migrate several apps

1. In **Settings**, choose **Export encrypted backup** and restore a test copy. Import
   each current signing identity and attach any existing classical lineage. Review
   signature permissions and rehearsal results before grouping apps.
2. Choose **Bulk signing migration → Scan installed applications**. Select eligible
   apps. Select an existing hybrid identity or choose **Create new successor** and
   the algorithms. RSA 4096 with ML-DSA-87 is one available combination.
3. Choose **Choose APKs** and select one trusted standalone update per package. Use
   the installed source signing history, the same package name, and a higher version
   code. APK Signer does not rewrite these fields. Split APK sets require a separate
   workflow.
4. Choose **Review migration plan**. Review the source certificate, planned profile,
   APK version and compatibility. Confirm the verified backup and shared-key
   consequences. Choose **Authenticate and prepare updates** and complete Android's
   authentication prompt.
5. Read the result for each app. Choose **Save verified APK** for each ready output.
   A retry can use the saved pair and committed profiles. Reselect the input APKs
   after interruption. Apps with the same source history can use one profile.
6. Install each file as an update in the Android installer. Check application data
   and permissions. In APK Signer, refresh **Installed applications using this key**.
   **Migration completed** requires an installed certificate and history that match
   the package's profile. A created profile or verified APK does not establish
   installation. Older devices retain the applicable classical signer.

If APK preparation reports a permission that the installed app already owns, see
[Existing permission declarations](POST_QUANTUM_MIGRATION.md#existing-permission-declarations).

## APK Signer self-update

Use the [self-update procedure](POST_QUANTUM_MIGRATION.md#updating-apk-signer-with-selfupdate).
Prefer a dedicated pair. To opt into sharing, first establish the pair for the other
apps, then choose it in APK Signer's single-app rotation dialog. Confirm the separate
self-update prompt and verified backup, and authenticate again when signing the update.
Use a test installation first and confirm that the existing vault and protected master
key still work after updating. Compromise of the shared pair affects all applications
using it, including APK Signer. Compromise of a classical fallback can affect earlier
devices and jeopardize a transition that has yet to establish the hybrid pair.

## Compatibility and verification

| Target device | Applicable signer |
| --- | --- |
| API 37+ with v3.2 | Both signatures are verified. PackageManager reports the ML-DSA terminal signer. |
| API 33–36 | The original classical signer or the previously rotated v3.1 classical fallback. |
| API 28–32 | The original v3.0 classical signer under APK Signer's rotation policy. |
| API 24–27 | The original v2 classical signer when enabled. |
| API 23 and earlier | The original v1 classical signer when enabled and supported by the APK and key. |

APK Signer itself requires API 33. Devices below API 37 use classical protection.
Rehearse compatibility separately when a historical release activated rotation on API
28–32, because APK Signer uses an API 33 classical rotation floor. Rotation away from
an existing hybrid pair and reconstruction of missing source histories require a separate
workflow.

Run **tools/check-shared-lineages.sh --fixtures-only** with SDK Build Tools 35 and 37,
platform 35 and OpenSSL 3.5+. It generates four standalone test apps with independent
RSA and ECDSA predecessors and runs official apksigner on API 33, 36 and 37.
Run **tools/check-shared-lineages.sh --device** on fresh test devices with API 37+
and API 33–36 to test Android's actual update decisions, retention of app-private files
and signature permissions. The device test leaves its fixture apps installed. Rehearse
the separate self-update procedure on a physical device to test StrongBox continuity.
[AOSP hybrid CTS](https://android.googlesource.com/platform/cts/+/refs/heads/android17-release/hostsidetests/appsecurity/src/android/appsecurity/cts/HybridSignatureVerificationTest.java)
