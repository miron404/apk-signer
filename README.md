# APK Signer

An offline APK signing app for Android, built for GrapheneOS on Pixel hardware.

It generates and stores signing identities in an Android Keystore–protected vault. Google's
`apksig` signs and verifies APKs on the device, including Android's classical key rotation and
hybrid post-quantum signature scheme.

## What it does

- **Multiple signing identities.** Modern Classical defaults to RSA 3072. Legacy / Compatibility
  defaults to RSA 2048, and RSA 4096, ECDSA P-256/P-384/P-521, and DSA 2048 are available. Hybrid Post-Quantum
  uses a classical baseline plus separate classical and ML-DSA-65 or ML-DSA-87 keys.
- **Signing migration.** The identity detail screen shows certificate fingerprints and history,
  creates a successor with Android proof of rotation, and imports and exports classical
  `.lineage` files. Select an installed app, extract a verified APK certificate, or enter its
  fingerprint manually. The original keys stay in the vault.
- **Shared hybrid identities and bulk signing migration.** Reuse both keys of an existing
  hybrid pair with independent source histories. Review a batch, select standalone APKs,
  and save verified outputs for manual installation. **Sign an APK** can resolve profiles
  from a verified input or suggest one from an unsigned APK's package name.
  See the [shared identity guide](SHARED_HYBRID_IDENTITY.md).
- **Dedicated shared UID migration.** On Android 17+, rotate an app such as Island to a
  dedicated hybrid pair after reviewing the UID and the original certificate's permission trust.
  See [Shared UID apps](POST_QUANTUM_MIGRATION.md#shared-uid-apps).
- **Random keystore passwords, sealed in hardware.** Each keystore gets a 256-bit password from the
  system CSPRNG. It is never shown and never stored in the clear: it lives inside an AES-256-GCM
  envelope whose key is a StrongBox (Titan M2) key that cannot leave the secure element.
- **System authentication with a hardware-enforced window.** Biometric or device credential, with a
  re-authentication interval you choose in Settings. The same interval also governs the optional
  app lock: the identity list re-locks once the app has been in the background for longer than the
  window.
- **Signing and verification.** v1 (JAR), v2, v3.0, v3.1, v3.2 and optional v4 `.idsig` output.
  The app verifies the output and reports signer fingerprints, applicable SDK ranges and errors
  before offering the APK for export. You can also verify an input APK.
- **Bring existing keys in.** Import a keystore you already sign with — PKCS#12, JKS or BKS —
  with its password. The key and certificate are unchanged, so apps already published with it keep
  updating; only the protection around them is upgraded.
- **Encrypted backup.** A single passphrase-protected archive (Argon2id + AES-256-GCM) moves every
  identity to another device, including both hybrid keys, independent profiles and app
  associations. A shared pair is backed up once. Standalone
  classical keys can also be exported as PKCS#12 for use with `apksigner` or Gradle.
- **Offline operation.** The app declares no `INTERNET` permission and uses no network services.
  `QUERY_ALL_PACKAGES` supports certificate discovery across visible launchable and headless
  packages in the current Android profile. Use **Extract from APK** or **Enter manually** when
  PackageManager cannot see a package.

## Authentication model

The app asks for one setting — how long an authentication stays valid — and derives everything
else from it. The choice is not a flag in the app; it is compiled into the master key:

```
KeyGenParameterSpec.Builder(alias, ENCRYPT | DECRYPT)
    .setIsStrongBoxBacked(true)                  // Titan M2
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(n, BIOMETRIC_STRONG | DEVICE_CREDENTIAL)
    .setUnlockedDeviceRequired(true)
```

Keymaster refuses to use the key once `n` seconds have elapsed. A patched or repackaged build of
this app gains nothing: the secure element, not the Kotlin code, holds the timer.

Setting the window to **0** turns it into per-operation authentication — every single unseal is
bound to its own `BiometricPrompt.CryptoObject`. That is the strictest mode, and it is the same
slider position rather than a separate feature.

Because the window is part of the key, changing it means minting a replacement key and re-sealing
the vault against it. Settings does that explicitly and can resume it after an interruption.

## Key hierarchy

```
Titan M2 / StrongBox
└── master AES-256-GCM key            user-auth bound, non-exportable, never sees bulk data
    └── per-identity data key (32 B)  wrapped by the master key, stored with the identity
        └── identity envelope         AES-256-GCM over { random keystore password, PKCS#12 }
```

Only 32 bytes ever pass through the secure element, which matters because StrongBox is slow for
bulk data. The envelope's associated data binds each blob to its identity, so sealed files cannot
be swapped between entries.

Public certificate metadata is readable without authentication. Migrated identities write their
metadata and encrypted contents in a single atomic record. Existing identities remain readable
in their original format. StrongBox wraps the data key. The APK signing keys are used in process
memory after authentication.

## Signing compatibility

| Android API | APK signature used for updates |
| --- | --- |
| Below 24 | v1, if enabled and supported by the APK and key |
| 24–27 | v2 or v1, signed with the original classical key |
| 28–32 | v3.0 with the original classical key |
| 33–36 | v3.1 with the rotated classical key, or v3.0 with the original key |
| 37+ | v3.2 with both hybrid signers when configured. Classical APKs use v3.1 or v3.0. |

The APK's own minimum SDK still determines where it can install. v4 is an optional companion for
incremental installation of classical APKs. The normal APK carries the signing certificates and proof of rotation.

For an installed app, check the original certificate, Android range, signature permissions and
shared UID before rollout. See the [migration guide](POST_QUANTUM_MIGRATION.md).

## Building

Start from the current GitHub `main` and follow [AGENTS.md](AGENTS.md) for branch, vault compatibility,
and release checks. GitHub Actions uploads the arm64-v8a release APK after the checks pass.
Debug builds supply test fixtures and remain available locally for all dependency ABIs.

Use JDK 17 or 21 and install these Android SDK packages. The build verifies the SHA-256 of
the official Build Tools 37 `apksigner.jar` and packages only the `com.android.apksig` classes.
The app compiles and targets API 35 with Android 13 as its runtime minimum.

```sh
sdkmanager "platforms;android-35" "build-tools;35.0.0" "build-tools;37.0.0" "platform-tools"
./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest :app:lintDebug
./gradlew :app:connectedDebugAndroidTest
```

The end-to-end signing test uses the debug APK as its fixture, so run `assembleDebug` first; it is
skipped otherwise. To run the official invalid-signature and stripping vectors as well, set
`APKSIG_CTS_FIXTURES` to a checkout's
[`hostsidetests/appsecurity/res/pkgsigverify`](https://android.googlesource.com/platform/cts/+/refs/heads/android17-release/hostsidetests/appsecurity/res/pkgsigverify/)
directory and rerun the unit tests.

### Release signing

Without secrets configured, CI mints a throwaway RSA key per run and signs the release with it, so
the artifact is a real release build you can install and then re-sign with this app. It is named
`...-cikey.apk`, and its SHA-256 fingerprint is printed in the build log. Treat it as a test
artifact. For an in-place update that preserves an existing vault, use a build with a higher
`versionCode` and sign it using the installed app's compatible signing profile. The
`-PapkSignerVersionCode=<integer>` Gradle property overrides the default.

Prefer the release build over the debug one: the debug APK ships an unshrunk BouncyCastle and is
noticeably slower the first time it touches PKCS#12.

To sign with a key you control instead, add these repository secrets:

| Secret | Meaning |
| --- | --- |
| `SIGNING_KEYSTORE_B64` | base64 of a JKS or PKCS#12 keystore |
| `SIGNING_KEYSTORE_PASSWORD` | keystore password |
| `SIGNING_KEY_ALIAS` | key alias |
| `SIGNING_KEY_PASSWORD` | key password |

You can create that keystore with this app and export it as PKCS#12.

## Requirements

- Android 13 (API 33) or newer
- A secure lock screen; a StrongBox-backed device (Pixel 3 and later) for hardware key protection

On a device without StrongBox the app still works, falling back to TEE-backed keys, and says so on
the identity list.

See [SECURITY.md](SECURITY.md) for the threat model and the limits of what this design protects
against.
