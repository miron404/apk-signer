# Android APK signing migration

APK Signature Scheme v3.1 rotates a signing certificate on Android 13 (API 33) and later.
V3.2 adds a hybrid classical and ML-DSA signer on Android 17 (API 37) and later. A hybrid APK
still carries a classical signature for earlier Android versions. When Android accepts v3.2,
it checks both hybrid signatures and treats the ML-DSA certificate as the current signer.

## Before changing keys

1. Obtain a trusted copy of the installed APK. Record its package name, version code and the
   current signing certificate's SHA-256 fingerprint. For rotated APKs, check the signer
   applicable to the device's API level.
2. Export an encrypted vault backup in **Settings** and test restoring it in a separate test
   installation. Keep the backup and its passphrase separately.
3. Check whether the app shares a UID or relies on signature-level permissions with other
   packages. The standard rotation grants installed-data and auth capabilities. Predecessor
   shared-UID, signature-permission and rollback capabilities are disabled by default.
   Apps that depend on these relationships need a separately reviewed migration and platform testing.
4. Rehearse the update using a test package or profile, test signing keys and representative
   device versions. For more than one prior rotation, establish the currently installed
   signer for every supported device group. A `.lineage` file alone does not encode which
   platform versions a past release targeted.

## Existing app

1. If needed, import the current classical identity as PKCS#12, JKS or BKS. Compare the
   fingerprint with the trusted APK. For an existing classical lineage, import the original key
   too. Open the current identity, choose **Import classical lineage**, and confirm the
   original certificate fingerprint. The lineage must end at the selected identity.
2. Open **Key rotation / signing migration** and choose **Rotate signing key**. Confirm the
   installed match with **Select installed application**. If the package is not visible,
   choose **Extract from APK** and **Choose APK**, or **Enter manually** using an independently
   confirmed current fingerprint. Under **Create new successor**, choose a classical key
   and optionally enable **Hybrid Post-Quantum** with ML-DSA-65 or ML-DSA-87. Choose
   **Rotate to existing hybrid identity** to keep the exact keys and certificates of an
   existing pair and create a separate profile. Confirm the backup and any shared trust
   implications. The previous classical key remains available for compatibility.
3. Export a new encrypted backup with the original and successor identities. Export the
   `.lineage` files for independent inspection. Use the vault backup to transfer a complete
   hybrid identity.
4. Build a standalone APK with the same package name and a higher version code. On the
   **Sign an APK** screen, choose **Automatically select signing profile** or explicitly select
   the successor profile. Leave v1 enabled for API 23 and earlier
   and v2 enabled for API 24–27 if the app supports those versions. Verify the signed output.
   V4 `.idsig` files are offered for classical signing. Use regular installation for hybrid APKs.
5. Independently check the signer and proofs using the official SDK Build Tools 37
   `apksigner`. Match the fingerprints to the vault and to the expected signer on each OS
   version. Observe the reported scheme as well as the exit status.

   ```sh
   apksigner verify --verbose --print-certs --min-sdk-version 33 --max-sdk-version 33 signed.apk
   apksigner verify --verbose --print-certs --min-sdk-version 36 --max-sdk-version 36 signed.apk
   apksigner verify --verbose --print-certs --min-sdk-version 37 --max-sdk-version 37 signed.apk
   ```

6. Install the APK over the test installation and verify its data and interactions with
   related packages. Keep the original key for older devices. Publish only after
   verifying the update paths you intend to support.

### Existing permission declarations

On Android 17, an otherwise valid v3.2 update can fail with `INSTALL_FAILED_DUPLICATE_PERMISSION`
or `INSTALL_FAILED_DUPLICATE_PERMISSION_GROUP`. Android checks ownership if a rotation
redeclares a permission or a permission group that the installed app already defines.
The standard migration profile does not grant the predecessor `PERMISSION`.
**Sign an APK** and **Bulk signing migration** report known conflicts for a visible
installed package before signing. An APK signature check alone cannot establish
permission ownership or predict every PackageManager decision.

Keep the current installation. For an app you maintain, build a newer standalone update
that uses newly named signature permissions or stops declaring permissions it no longer
uses. Update the corresponding manifests, runtime references and any companion apps.
Keep the same package name and protection levels, and test the transition and existing
integrations before installing it with the original hybrid profile. Simply increasing
the version code leaves the permission conflict in place.
[Android 17 package installer](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-security-17.0.0_r4/services/core/java/com/android/server/pm/InstallPackageHelper.java)

## Updating APK Signer with `selfupdate`

1. First install a build of this migration-capable version **over** the existing application,
   signed by the existing RSA-4096 key. Keep the same application ID, increase the version
   code and verify vault access. Pass `-PapkSignerVersionCode=<code>` to Gradle when building
   each update. Use a separate test installation and test key to rehearse all
   steps before working on the production installation.
2. In the existing installation, export and independently verify the encrypted backup.
   Compare the installed certificate with the `selfupdate` identity's SHA-256 fingerprint.
3. Open `selfupdate`, choose **Rotate signing key**, and check the APK Signer installation
   under **Select installed application**. Use **Create new successor** and
   **Hybrid Post-Quantum** for a dedicated pair on API 37+. Classical rotation takes effect on
   API 33+. Check **I separately confirm APK Signer's signing migration** and **I have a
   verified encrypted backup**, choose **Create successor**, and authenticate.
   To opt into a pair used by other apps, choose **Rotate to existing hybrid identity**,
   acknowledge the shared signing consequences, and use **Create signing profile**.
   Both the other apps and APK Signer would be exposed to compromise of their common pair.
   APK Signer is excluded from **Bulk signing migration**.
4. Export a new backup. In **Sign an APK**, open a newer standalone APK Signer build,
   select the successor profile, and choose **Sign**. Choose **Backed up · sign update**
   and complete Android's authentication prompt. The app checks the package, version code and output signer
   against the installed version, including the lineage's installed-data capability.
5. On the test device, install as an in-place update. Check that the app opens the same vault,
   asks for the expected system authentication and can sign with a pre-existing identity.
   Repeat on a physical Pixel with StrongBox before using this procedure for the production key.
   Keep the previous key and both encrypted backups. If Android rejects the update, retain the
   installed app and diagnose the mismatch before continuing.

## Shared UID apps

Use the dedicated flow on Android 17 or later for a standalone app with one visible package
using its UID and a current original classical certificate. The app scan covers the current
Android profile. For a manager such as Island or Insular, review the UID in the personal and
work profiles wherever the package is installed. Deployments with additional UID members or an
existing rotation history require a coordinated migration.

1. Rehearse on a test work profile. Verify an encrypted vault backup and a backup of the app
   data before changing an active profile owner.
2. Open the original identity, choose **Rotate signing key → Select installed application**, and
   select the matching app. **Create new successor** uses a dedicated **Hybrid Post-Quantum** pair
   for that package. Review the shared UID and confirm **I reviewed the shared UID and its
   permission trust** and **I have a verified encrypted backup**. Choose **Create successor** and
   authenticate. Export a fresh encrypted backup containing both generations.
3. Open **Sign an APK**, select the dedicated profile or enable **Automatically select signing
   profile**. Choose a trusted standalone APK with the same package name and shared UID and a
   higher version code. Confirm the shared UID update and save the verified APK.
4. Install the APK as an update. Check that the data remains present, that the app can still
   manage the work profile, and that the signing profile shows **Migration completed** after
   refreshing installed apps.

Both proofs grant `PERMISSION` to the original certificate and the two hybrid signers so Android
can validate the app's existing permissions during rotation and subsequent updates. Apps signed
by the original certificate can retain signature-permission trust. The two active hybrid signers
retain `SHARED_USER_ID` so PackageManager can recognize the same pair on later updates. The
original certificate receives no shared UID grant, and rollback stays disabled. The dedicated keys are excluded
from shared-pair selection and Bulk signing migration. Android PackageManager makes the
installation decision.

## Multiple applications

Follow [Migrate several apps](SHARED_HYBRID_IDENTITY.md#migrate-several-apps) to reuse a
pair across independent source histories. Review the package-specific status after each
installation. Hybrid verification starts at API 37, and older platforms use the configured
classical fallback.

## Limits and references

Classic migration uses a fixed activation floor of API 33. Apps that previously activated
rotation on API 28–32 need a separately tested compatibility plan. Hybrid migration starts from
a classical history. This app does not yet rotate away from an existing hybrid pair, import a
foreign pair of hybrid lineages independently of the vault backup, or install updates itself.
Creating a new hybrid identity commits its fallback identity first. If generation is interrupted,
open the retained fallback identity and resume with **Rotate signing key**.

APK verification alone cannot prove that a device will retain access to an existing
hardware-backed key. That check requires an actual in-place update on the target device.

- [AOSP v3](https://source.android.com/docs/security/features/apksigning/v3)
- [AOSP v3.1](https://source.android.com/docs/security/features/apksigning/v3-1)
- [AOSP v3.2](https://source.android.com/docs/security/features/apksigning/v3-2)
- [Android apksigner](https://developer.android.com/tools/apksigner)
- [AOSP apksig android17-release](https://android.googlesource.com/platform/tools/apksig/+/refs/heads/android17-release/)
- [NIST FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [Bouncy Castle](https://www.bouncycastle.org/)
