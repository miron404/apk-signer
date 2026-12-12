# Threat model

This document states what the design protects against, and — more usefully — what it does not.

## Assets

1. The private keys of every signing identity.
2. The random keystore password that protects each PKCS#12 blob.
3. The contents of an exported backup archive.

Certificate metadata (subject, serial, validity, fingerprint) is **not** an asset. It is published
in every APK the identity signs, so it is stored in cleartext and the identity list renders without
an authentication prompt.

## What the design defends against

**Offline attack on the device's storage.** Sealed identity files are AES-256-GCM ciphertext. The
data key is wrapped by a non-exportable Android Keystore key, preferably StrongBox, so a copy of
`/data/data/io.github.miron404.apksigner` is inert on any other machine, and inert on this one
without a successful user authentication.

**A root-level attacker outside the authentication window.** Unwrapping goes through Keymaster,
which enforces `setUserAuthenticationRequired` and the configured validity duration in the secure
element. Root can invoke the key but cannot make Keymaster authorise it, cannot extract it, and
cannot extend the window. `setUnlockedDeviceRequired(true)` additionally refuses use while the
device is locked.

**A repackaged or patched build of this app.** The authentication window is a property of the key,
established at creation time and immutable thereafter. Removing the prompt from the app's code
would only cause `UserNotAuthenticatedException`. This is the reason the window is implemented as
`setUserAuthenticationParameters` rather than as a timestamp the app compares against.

**Cross-entry confusion.** Each envelope authenticates the identity's UUID as associated data, so a
sealed blob cannot be moved from one identity's slot to another's, and a stale blob cannot be
replayed under a different entry.

**Hostile input from other apps.** The launcher accepts APKs from a file picker, `ACTION_VIEW`
or `ACTION_SEND`. External intents must identify a `content://` URI. The app copies the input into
its private cache, bounds its size and parses its manifest. Signing requires the user to choose an
identity and unlock its key.

**Offline operation.** The app has no `INTERNET` permission, and Android backup and device
transfer exclude its stored data. Documents providers handle files the user imports and exports.
The threat model assumes the Android OS and the app process are trusted while handling
authenticated private key material.

**Shoulder-surfing and screenshot capture.** The activity sets `FLAG_SECURE`, which also blanks the
recents thumbnail. The optional app lock covers the UI whenever the app has been in the background
for longer than the configured window, measured on a monotonic clock so changing the device time
cannot extend it. That lock is only a convenience: it guards the identity list, which holds nothing
secret. Key material is protected by the hardware key regardless of whether the lock is enabled.

**Downgrade of backup parameters.** The Argon2id cost parameters live in the archive's cleartext
header but are authenticated as GCM associated data, so an attacker cannot rewrite them to make a
brute-force cheaper without invalidating the tag.

## What it does not defend against

**A compromised device inside the authentication window.** Once the user authenticates, the key is
usable for the configured duration by anything with the app's UID. If that matters to you, set the
window to *every operation*: each unseal is then bound to its own `CryptoObject`, and one
authentication authorises exactly one cryptographic operation.

**An attacker who knows the device credential.** The default policy accepts the device PIN,
pattern or password as an alternative to a biometric, because a biometric-only key is destroyed by
routine fingerprint re-enrollment. Someone with the PIN can unlock the vault. Turning off *Allow
device PIN as fallback* in Settings makes the key biometric-only and restores
`setInvalidatedByBiometricEnrollment(true)`; the trade-off is that re-enrolling a fingerprint then
permanently destroys every identity, and the encrypted backup is the only way back.

**A weak backup passphrase.** The archive is deliberately independent of this device's secure
element — that is what makes it portable — so its only protection is the passphrase. Argon2id at
64 MiB / 4 passes raises the cost per guess but does not rescue a short passphrase. The dialog
requires at least 16 characters; use more.

**A weak PKCS#12 export passphrase.** Same reasoning. Exports use PBES2 with AES-256-CBC and
PBKDF2-HMAC-SHA256 at 600,000 iterations rather than the 3DES/RC2 defaults the PKCS#12 keystore SPI
still emits, but the passphrase remains the weakest link. Prefer the encrypted backup archive for
device-to-device transfer and reserve PKCS#12 for interoperability with `apksigner` or Gradle.

**Memory disclosure.** Key material is wiped from `ByteArray` and `CharArray` buffers as soon as it
is finished with, and `android:memtagMode="async"` is requested to catch heap corruption. But
passphrase entry goes through Compose text fields, which are `String`-backed and therefore
immutable — that one copy cannot be wiped and remains until garbage collection. Java's `PrivateKey`
objects likewise cannot be reliably scrubbed.

**A malicious or backdoored APK being signed.** The app signs what you give it. It reports whether
the input is marked debuggable, and verifies its own output, but it does not inspect the payload.

**Whatever protected a key before it was imported.** JKS guards keys with a SHA-1 keystream and
checks integrity with a SHA-1 digest; an old PKCS#12 may use 3DES or 40-bit RC2. Importing does not
inherit any of that — the key is rewritten under a fresh 256-bit random password and sealed in the
hardware-backed envelope — but it cannot undo exposure that already happened. If the original file
has been sitting in a backup or a repository, treat the key as potentially known and rotate it
rather than importing it. Nothing is ever written back in those formats.

**Physical extraction attacks on the secure element itself.** Out of scope; that is Titan M2's
problem, and it is the reason StrongBox is preferred over the TEE.

## Cryptographic choices

| Purpose | Algorithm |
| --- | --- |
| Master key | AES-256-GCM in StrongBox, user-auth bound, non-exportable |
| Identity envelope | AES-256-GCM, fresh 256-bit data key per identity, 96-bit random nonce |
| Backup key derivation | Argon2id, 64 MiB, 4 passes, 2 lanes, 128-bit salt |
| Backup encryption | AES-256-GCM, header authenticated as associated data |
| PKCS#12 export | PBES2 / AES-256-CBC, PBKDF2-HMAC-SHA256, 600,000 iterations, SHA-256 MAC |
| PKCS#12 inside the vault | same, at 10,000 iterations — see below |
| Signing keys | RSA 2048/3072/4096, ECDSA P-256/P-384/P-521, DSA 2048, ML-DSA-65/87 in v3.2 |
| Certificate signature | SHA-256/512 with RSA, SHA-256/384/512 with ECDSA, SHA-256 with DSA, ML-DSA for PQ certificates |

The keystore held inside the vault uses a much lower PBKDF2 cost than an export does. Its password
is 256 bits of CSPRNG output, so there is no guessing attack for a KDF to slow down, and the file is
already sealed in the hardware-backed envelope; charging 600,000 rounds there would add seconds to
every create, sign and export while buying nothing. Exports, whose passphrase a human chooses, keep
the full cost.

Randomness comes from a single system `SecureRandom`. Bouncy Castle 1.87 handles PKCS#12,
ASN.1, Argon2id and ML-DSA. Classical key generation uses the platform provider. The official
SDK Build Tools 37 library handles APK signing block construction, proof of rotation,
content digest verification and the v3.2 stripping attributes.

## Signing policy and backup compatibility

- v3.1 rotation takes effect from API 33. The historical signing key remains necessary for
  older devices. Generated lineages retain installed-data and auth capabilities. Shared UID,
  signature permissions and rollback are disabled for predecessor certificates by default.
  Classical lineage imports preserve capabilities and reject chains that grant rollback or
  lack installed-data capability.
- The dedicated Android 17 shared UID flow requires an installed, matching original signer
  and one visible package in the UID on the current profile. Both proofs preserve
  `PERMISSION` for the original certificate and both active hybrid signers. Existing clients
  signed with the original certificate can retain signature permission trust. Only the active
  pair receives `SHARED_USER_ID`, so Android can recognize the same hybrid UID on later updates.
  The original certificate receives no shared UID grant. Rollback stays disabled.
  The vault authenticates the package and UID scope in its existing envelope. Signing checks
  the APK and installed package against that scope. Backup export stops if an identity is unreadable.
- v3.2 uses disjoint classical and ML-DSA key pairs with identical preceding signing
  histories. The SDK verifies both signatures and enforces the signed SDK range in the
  classical fallback blocks. Below API 37, the selected signature is classical.
- A classical compromise can let an attacker sign software for installations that still
  trust that key or compete to establish a new lineage. Rotation is preventive and cannot
  undo past exposure. RSA and ECDSA provide classical protection.
- The `AKS1` envelope and Argon2id parameters remain compatible with existing backups.
  The `AKR1` record commits the migrated identity's public metadata and sealed material
  together. Version 1 backups stay readable. Version 2 adds lineage and hybrid material.
  Version 3 stores profile references and package associations, and backs up each shared
  pair once. The new fields are authenticated inside the vault envelope. Restore validates
  references and commits dependencies first. Older app versions cannot restore archives
  with newer payload versions.
- Imports check file sizes, declared ZIP expansion, certificate/key correspondence and
  encoded lengths before committing material. The app processes ZIP entries in place
  and never extracts them as filesystem paths. Backing up a large vault requires enough
  memory to hold the decrypted working copy.
- Authentication protects reading and sealing keys. A compromised process after
  authentication may access signing material in memory. StrongBox protects the AES
  master key. RSA, ECDSA and ML-DSA signing run in the app process.

## Package visibility and shared-key trust

The app declares QUERY_ALL_PACKAGES because package-name and intent queries cannot enumerate
arbitrary installed apps by certificate, including packages without a launcher activity.
PackageManager limits discovery to the calling Android profile and applicable visibility
rules, including GrapheneOS profile isolation. Processing is local. Only explicitly
associated package names are saved. SAF extraction and manual entry remain available for
packages the app cannot see.

Sharing a complete v3.2 pair can confer signature-level trust between packages. Predecessor
capabilities cannot suppress trust derived from a matching current pair. Review permissions
and signer-based APIs before grouping apps. Shared UID requires its own compatible lineage,
and automatic migration excludes it. Use dedicated keys for apps whose signing authority
must stay independent, especially APK Signer.

The app writes verified APKs through SAF. Its private cache contains only APK inputs or
outputs. Private keys stay inside authenticated vault operations. Test installed-data
retention, trust changes and hardware key continuity with actual package updates. See the
[shared identity guide](SHARED_HYBRID_IDENTITY.md).

## Reporting

This is a personal-use application with no support commitment. If you find a flaw, open an issue on
the repository.
