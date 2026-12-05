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
   packages. Generated lineages grant installed-data and auth capabilities. They disable
   predecessor shared-UID, signature-permission and rollback capabilities. Apps that depend
   on these relationships need coordinated migration and platform testing.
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
   installed certificate's fingerprint and the backup. Select RSA 4096 or ECDSA for a
   classical rotation. For hybrid, select **Hybrid Post-Quantum** and ML-DSA-65 or ML-DSA-87.
   The app creates fresh keys for both hybrid roles and keeps the previous classical key for
   legacy verification. Each hybrid key has its own lineage with the same ancestry.
3. Export a new encrypted backup with the original and successor identities. Export the
   `.lineage` files for independent inspection. Use the vault backup to transfer a complete
   hybrid identity.
4. Build a standalone APK with the same package name and a higher version code. On the
   signing screen, select the successor identity. Leave v1 enabled for API 23 and earlier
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

## Updating APK Signer with `selfupdate`

1. First install a build of this migration-capable version **over** the existing application,
   signed by the existing RSA-4096 key. Keep the same application ID, increase the version
   code and verify vault access. Pass `-PapkSignerVersionCode=<code>` to Gradle when building
   each update. Use a separate test installation and test key to rehearse all
   steps before working on the production installation.
2. In the existing installation, export and independently verify the encrypted backup.
   Compare the installed certificate with the `selfupdate` identity's SHA-256 fingerprint.
3. Open `selfupdate`, choose **Rotate signing key**, and confirm the backup. The app compares
   the selected certificate with the installed package's current certificate. Classical
   rotation takes effect on API 33+. Choose hybrid on API 37+ when the goal is to rotate the
   current device to the ML-DSA identity.
4. Export a new backup. Open a newer standalone APK Signer build and sign it with the successor.
   Confirm the self-update prompt. The app checks the package, version code and output signer
   against the installed version, including the lineage's installed-data capability.
5. On the test device, install as an in-place update. Check that the app opens the same vault,
   asks for the expected system authentication and can sign with a pre-existing identity.
   Repeat on a physical Pixel with StrongBox before using this procedure for the production key.
   Keep the previous key and both encrypted backups. If Android rejects the update, retain the
   installed app and diagnose the mismatch before continuing.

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
