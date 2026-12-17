package io.github.miron404.apksigner.ui

import android.app.Application
import android.net.Uri
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.miron404.apksigner.container
import io.github.miron404.apksigner.core.ApkCertificateEvidence
import io.github.miron404.apksigner.core.ApplicationCertificates
import io.github.miron404.apksigner.core.InstalledApplication
import io.github.miron404.apksigner.core.RotationEvidence
import io.github.miron404.apksigner.core.SigningProfiles
import io.github.miron404.apksigner.core.AuthCancelledException
import io.github.miron404.apksigner.core.AuthPolicy
import io.github.miron404.apksigner.core.BackupArchive
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.KeyMaterial
import io.github.miron404.apksigner.core.SelfUpdate
import io.github.miron404.apksigner.core.SharedUidMigration
import io.github.miron404.apksigner.core.SigningMigration
import io.github.miron404.apksigner.core.MasterKeyState
import io.github.miron404.apksigner.core.NewIdentityRequest
import io.github.miron404.apksigner.core.PortableIdentity
import io.github.miron404.apksigner.core.SystemAuthenticator
import io.github.miron404.apksigner.core.wipe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class VaultUiState(
    val identities: List<IdentityMeta> = emptyList(),
    val masterKey: MasterKeyState = MasterKeyState(false, false, AuthPolicy.DEFAULT),
    val lockOnLaunch: Boolean = true,
    val allowScreenshots: Boolean = false,
    val unlocked: Boolean = false,
    /** Set when the lock screen should raise the system prompt without waiting for a tap. */
    val promptPending: Boolean = false,
    /** An APK handed to the app from outside, waiting to be picked up by the signing screen. */
    val incomingApk: Uri? = null,
    val installedFingerprint: String? = null,
    val installedApps: List<InstalledApplication>? = null,
    val scanning: Boolean = false,
    val scanError: String? = null,
    val busy: String? = null,
    val message: String? = null,
    val error: String? = null,
)

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val container = application.container
    private val vault = container.vault
    private val settings = container.settings
    private val selfUpdate = SelfUpdate(application)
    private val certificates = ApplicationCertificates(application)

    private val _state = MutableStateFlow(VaultUiState())
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    /**
     * Monotonic timestamp of the moment the app was last backgrounded, or null if it has not been
     * in the foreground yet. Wall-clock time would let a clock change extend the window.
     */
    private var backgroundedAt: Long? = null

    private var warmedUp = false

    init {
        refresh()
    }

    fun refresh() {
        _state.update {
            it.copy(
                identities = vault.list(),
                masterKey = vault.state(),
                lockOnLaunch = settings.lockOnLaunch,
                allowScreenshots = settings.allowScreenshots,
                installedFingerprint = runCatching { selfUpdate.installed().fingerprint }.getOrNull(),
            )
        }
    }

    fun consumeMessage() = _state.update { it.copy(message = null, error = null) }

    /**
     * Records an APK that another app opened or shared with us. The read permission granted with
     * the intent lasts only as long as this task, so the signing screen copies it out promptly.
     */
    fun onApkReceived(uri: Uri) = _state.update { it.copy(incomingApk = uri) }

    fun consumeIncomingApk() = _state.update { it.copy(incomingApk = null) }

    // --- app lock -----------------------------------------------------------------------------

    fun onBackgrounded() {
        backgroundedAt = SystemClock.elapsedRealtime()
    }

    /**
     * Re-locks the UI when the app has been away for longer than the authentication window it
     * advertises. A cold start always locks. Under a per-operation policy the window is zero, so
     * any trip to the background re-locks — which is the point of that setting.
     */
    fun onForegrounded() {
        refresh()
        if (!settings.lockOnLaunch) {
            _state.update { it.copy(unlocked = true) }
            return
        }
        // A prompt already on screen owns this restart: the user is in the system credential
        // activity, not returning from elsewhere.
        if (container.authenticator.isPrompting) return

        val since = backgroundedAt
        val window = vault.state().policy.timeoutSeconds * 1000L
        val stillFresh = since != null && SystemClock.elapsedRealtime() - since <= window
        _state.update { it.copy(unlocked = stillFresh, promptPending = !stillFresh) }
    }

    fun unlockApp() = run("Unlocking") {
        _state.update { it.copy(promptPending = false) }
        val policy = vault.state().policy
        container.authenticator.authenticate(
            crypto = null,
            title = "Unlock APK Signer",
            subtitle = "Protects the list of signing identities",
            allowDeviceCredential = policy.allowDeviceCredential,
        )
        _state.update { it.copy(unlocked = true) }
    }

    fun setLockOnLaunch(enabled: Boolean) {
        settings.lockOnLaunch = enabled
        _state.update {
            it.copy(lockOnLaunch = enabled, unlocked = it.unlocked || !enabled, promptPending = false)
        }
    }

    fun setAllowScreenshots(enabled: Boolean) {
        settings.allowScreenshots = enabled
        _state.update { it.copy(allowScreenshots = enabled) }
    }

    // --- identities ---------------------------------------------------------------------------

    /**
     * Pays BouncyCastle's one-off class-loading cost while the user is still filling in the form,
     * instead of adding it to the wait after they press Generate.
     */
    fun prepareForKeyGeneration() {
        if (warmedUp) return
        warmedUp = true
        viewModelScope.launch(Dispatchers.Default) { runCatching { KeyMaterial.warmUp() } }
    }

    fun createIdentity(request: NewIdentityRequest, hybrid: KeyAlgorithm?, onCreated: () -> Unit) =
        run("Generating ${request.algorithm.label} key") {
            val started = SystemClock.elapsedRealtime()
            val strongBox = prepareMasterKey()
            val meta = try {
                if (hybrid == null) vault.create(request) else vault.createHybrid(request, hybrid)
            } finally {
                refresh()
            }
            val seconds = (SystemClock.elapsedRealtime() - started) / 1000.0
            onCreated()
            _state.update {
                it.copy(
                    message = "Created ${meta.label} in %.1fs; ".format(seconds) + if (strongBox) {
                        "sealed by the secure element"
                    } else {
                        "sealed by a TEE-backed master key"
                    }
                )
            }
        }

    /**
     * Renaming only the display label is free; changing the keystore alias rewrites the sealed
     * keystore and will ask for authentication.
     */
    fun renameIdentity(meta: IdentityMeta, label: String, alias: String) = run("Renaming") {
        val updated = vault.rename(meta, label, alias)
        refresh()
        _state.update { it.copy(message = "Renamed to ${updated.label}") }
    }

    fun deleteIdentity(meta: IdentityMeta) = run("Deleting") {
        confirmSensitiveOperation("Delete signing identity", meta.fingerprintSha256)
        vault.open(meta).close()
        vault.delete(meta.id)
        refresh()
        _state.update { it.copy(message = "Deleted ${meta.label}") }
    }

    fun scanInstalled() = viewModelScope.launch {
        if (_state.value.scanning) return@launch
        _state.update { it.copy(scanning = true, scanError = null) }
        try {
            val apps = withContext(Dispatchers.IO) { certificates.scan() }
            _state.update { it.copy(installedApps = apps) }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            _state.update { it.copy(installedApps = null, scanError = error.message ?: "Application not visible") }
        } finally {
            _state.update { it.copy(scanning = false) }
        }
    }

    suspend fun readApkCertificate(uri: Uri): ApkCertificateEvidence =
        withContext(Dispatchers.IO) { certificates.fromUri(uri) }

    fun rotateIdentity(
        meta: IdentityMeta,
        algorithm: KeyAlgorithm,
        hybrid: KeyAlgorithm?,
        owner: IdentityMeta?,
        evidence: RotationEvidence,
        selfUpdateConfirmed: Boolean,
        sharingConfirmed: Boolean,
        onCreated: (String) -> Unit,
    ) = run("Creating signing lineage") {
        val myPackage = getApplication<Application>().packageName
        val ownCertificate = runCatching { selfUpdate.installed().fingerprint }.getOrNull()
        val ownIdentity = SigningProfiles.isSelfUpdateIdentity(meta, vault.list(), myPackage, ownCertificate)
        val ownTarget = owner?.let { candidate ->
            vault.list().any { it.hybridOwnerId == candidate.id &&
                SigningProfiles.isSelfUpdateIdentity(it, vault.list(), myPackage, ownCertificate) }
        } == true
        require(owner == null || sharingConfirmed) { "Confirm the risks of sharing both hybrid keys" }
        require(!ownTarget || ownIdentity) { "Choose a hybrid identity separate from APK Signer's update keys" }
        val sharedUidScope = (evidence as? RotationEvidence.Installed)?.takeIf { it.sharedUidConfirmed }
            ?.application?.sharedUserId

        suspend fun verifyEvidence(): Set<String> = withContext(Dispatchers.IO) {
            val packageName = when (evidence) {
                is RotationEvidence.Installed -> {
                    val app = requireNotNull(certificates.installed(evidence.application.packageName)) { "Application not visible" }
                    require(app.sharedUserId == sharedUidScope && !app.requiresSplits) {
                        "Shared UID or split installation requires separate review"
                    }
                    if (sharedUidScope != null) {
                        require(!ownIdentity && owner == null && hybrid != null &&
                            app.versionCode == evidence.application.versionCode &&
                            SharedUidMigration.canRotate(app, meta, android.os.Build.VERSION.SDK_INT)) {
                            "Review the installed package and create a dedicated hybrid pair for its shared UID"
                        }
                    }
                    require(app.certificates?.matchesSource(meta) == true) { "The installed certificate or signing history changed" }
                    app.packageName
                }
                is RotationEvidence.Archive -> {
                    val apk = certificates.fromUri(evidence.uri)
                    SigningProfiles.assertStandalone(apk.info)
                    require(apk.info.sharedUserId == null && SigningProfiles.matchesSource(apk, meta) &&
                        apk.info == evidence.apk.info && apk.certificates == evidence.apk.certificates) {
                        "The APK no longer verifies with the selected identity and signing history"
                    }
                    val visible = apk.info.packageName?.let(certificates::installed)
                    require(visible == null || (visible.certificates?.matchesSource(meta) == true &&
                        visible.sharedUserId == null && !visible.requiresSplits)) {
                        "The installed app does not match this APK's signing history"
                    }
                    apk.info.packageName
                }
                is RotationEvidence.Manual -> {
                    require(SigningMigration.matchesFingerprint(evidence.fingerprint, meta.fingerprintSha256)) {
                        "Certificate mismatch"
                    }
                    null
                }
            }
            if (ownIdentity || packageName == myPackage) {
                require(selfUpdateConfirmed && evidence is RotationEvidence.Installed && packageName == myPackage &&
                    selfUpdate.installed().fingerprint == meta.fingerprintSha256) {
                    "Self-update requires the current installed APK Signer certificate and separate backup confirmation"
                }
                val floor = if (hybrid == null && owner == null) SigningMigration.CLASSICAL_SDK else SigningMigration.HYBRID_SDK
                require(android.os.Build.VERSION.SDK_INT >= floor) { "This device requires API $floor to switch keys" }
            }
            setOfNotNull(packageName)
        }

        verifyEvidence()
        confirmSensitiveOperation("Rotate signing key", meta.fingerprintSha256)
        val packages = verifyEvidence()
        val successor = if (owner == null) vault.rotate(meta, algorithm, hybrid, packages, sharedUidScope)
            else vault.rotateToExisting(meta, owner, packages)
        refresh()
        scanInstalled()
        onCreated(successor.id)
    }

    fun importLineage(meta: IdentityMeta, source: Uri, expectedRoot: String) = run("Importing signing lineage") {
        require(expectedRoot.isNotBlank())
        confirmSensitiveOperation("Attach signing lineage", meta.fingerprintSha256)
        val updated = vault.importLineage(meta, expectedRoot,
            readFromUri(source, SigningMigration.MAX_LINEAGE_BYTES))
        refresh()
        _state.update { it.copy(message = "Imported lineage for ${updated.label}") }
    }

    fun exportLineage(meta: IdentityMeta, target: Uri, postQuantum: Boolean) = run("Exporting signing lineage") {
        vault.open(meta).use { portable ->
            val migration = requireNotNull(portable.migration)
            writeToUri(target, if (postQuantum) requireNotNull(migration.pqLineage) else migration.lineage)
        }
        _state.update { it.copy(message = "Exported signing lineage") }
    }

    private suspend fun confirmSensitiveOperation(title: String, fingerprint: String) {
        container.authenticator.authenticate(
            crypto = null,
            title = title,
            subtitle = fingerprint.take(29),
            allowDeviceCredential = vault.state().policy.allowDeviceCredential,
        )
    }

    /** Writes a PKCS#12 protected by a passphrase the user chooses, for use with other tooling. */
    fun exportKeystore(meta: IdentityMeta, target: Uri, passphrase: CharArray) =
        run("Exporting keystore", onFinish = passphrase::wipe) {
            try {
                confirmSensitiveOperation("Export signing key", meta.fingerprintSha256)
                vault.open(meta).use { portable ->
                    val material = KeyMaterial.readPkcs12(
                        portable.pkcs12,
                        portable.keystorePassword,
                        portable.meta.alias,
                    )
                    val encoded = withContext(Dispatchers.Default) {
                        KeyMaterial.writePkcs12(
                            alias = meta.alias,
                            privateKey = material.privateKey,
                            certificate = material.chain.first(),
                            password = passphrase,
                            iterations = KeyMaterial.EXPORT_KDF_ITERATIONS,
                        )
                    }
                    try {
                        writeToUri(target, encoded)
                    } finally {
                        encoded.wipe()
                    }
                }
                _state.update { it.copy(message = "Exported ${meta.alias}.p12") }
            } finally {
                passphrase.wipe()
            }
        }

    // --- backup -------------------------------------------------------------------------------

    fun exportBackup(target: Uri, passphrase: CharArray) = run("Encrypting backup", onFinish = passphrase::wipe) {
        val metas = vault.list(strict = true)
        if (metas.isEmpty()) error("There is nothing to back up")
        val portables = mutableListOf<PortableIdentity>()
        try {
            confirmSensitiveOperation("Export encrypted vault backup", "Includes private signing keys")
            metas.forEach { portables += vault.open(it) }
            val archive = withContext(Dispatchers.Default) {
                BackupArchive.create(portables, passphrase)
            }
            writeToUri(target, archive)
            _state.update { it.copy(message = "Backed up ${portables.size} identities") }
        } finally {
            portables.forEach { it.close() }
            passphrase.wipe()
        }
    }

    fun importBackup(source: Uri, passphrase: CharArray, overwrite: Boolean) =
        run("Decrypting backup", onFinish = passphrase::wipe) {
            val bytes = readFromUri(source)
            val portables = try {
                withContext(Dispatchers.Default) { BackupArchive.open(bytes, passphrase) }
            } finally {
                bytes.wipe()
            }
            try {
                if (overwrite) confirmSensitiveOperation("Overwrite matching vault identities", "Restore backup")
                prepareMasterKey()
                var added = 0
                var skipped = 0
                portables.forEach { portable ->
                    if (vault.restore(portable, overwrite)) added++ else skipped++
                }
                _state.update { it.copy(message = "Imported $added identities, skipped $skipped") }
            } finally {
                portables.forEach { it.close() }
                refresh()
            }
        }

    /** Imports every signing key from a keystore the user made elsewhere. */
    fun importKeystore(source: Uri, storePassword: CharArray, keyPassword: CharArray) =
        run("Reading keystore", onFinish = {
            storePassword.wipe()
            keyPassword.wipe()
        }) {
            try {
                val bytes = readFromUri(source, KeyMaterial.MAX_IMPORT_BYTES)
                val entries = try {
                    withContext(Dispatchers.Default) {
                        KeyMaterial.readKeystoreEntries(bytes, storePassword, keyPassword)
                    }
                } finally {
                    bytes.wipe()
                }
                if (entries.isEmpty()) error("That keystore holds no signing keys")

                prepareMasterKey()
                var added = 0
                var skipped = 0
                entries.forEach { entry ->
                    if (vault.importKeystore(entry) != null) added++ else skipped++
                }
                refresh()
                _state.update {
                    it.copy(
                        message = "Imported $added " + (if (added == 1) "key" else "keys") +
                            if (skipped > 0) ", skipped $skipped already present" else ""
                    )
                }
            } finally {
                refresh()
            }
        }

    /**
     * Creates the master key if it is missing, refusing early when the device cannot satisfy the
     * configured authenticators. Without this, Keymaster rejects the key spec and the user sees a
     * raw platform exception instead of being told to set up a screen lock.
     */
    private suspend fun prepareMasterKey(): Boolean {
        if (!SystemAuthenticator.canAuthenticate(
                getApplication(),
                settings.desiredPolicy.allowDeviceCredential,
            )
        ) {
            error("Set up a screen lock or biometric before storing keys")
        }
        return withContext(Dispatchers.IO) { vault.ensureMasterKey() }
    }

    // --- policy -------------------------------------------------------------------------------

    /**
     * Applies a new authentication policy. The window is baked into the hardware key, so this mints
     * a replacement and re-seals the vault against it.
     */
    fun applyPolicy(policy: AuthPolicy) = run("Re-keying vault") {
        if (vault.state().exists) {
            vault.rekey(policy)
        } else {
            settings.desiredPolicy = policy
            prepareMasterKey()
        }
        refresh()
        _state.update { it.copy(message = "Authentication now required " + describe(policy)) }
    }

    private fun describe(policy: AuthPolicy): String {
        val window = if (policy.perOperation) {
            "for every operation"
        } else {
            "once per ${io.github.miron404.apksigner.core.formatDuration(policy.timeoutSeconds)}"
        }
        return window + if (policy.allowDeviceCredential) " (biometric or PIN)" else " (biometric only)"
    }

    // --- plumbing -----------------------------------------------------------------------------

    private fun run(busy: String, onFinish: () -> Unit = {}, block: suspend () -> Unit) = viewModelScope.launch {
        if (_state.value.busy != null) {
            onFinish()
            return@launch
        }
        _state.update { it.copy(busy = busy, error = null, message = null) }
        try {
            block()
        } catch (_: AuthCancelledException) {
            _state.update { it.copy(error = "Authentication cancelled") }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (throwable: Exception) {
            _state.update { it.copy(error = throwable.message ?: throwable.javaClass.simpleName) }
        } finally {
            onFinish()
            _state.update { it.copy(busy = null) }
        }
    }

    private suspend fun writeToUri(uri: Uri, bytes: ByteArray) = withContext(Dispatchers.IO) {
        getApplication<Application>().contentResolver.openOutputStream(uri, "wt")
            ?.use { it.write(bytes) }
            ?: error("Could not open the destination for writing")
    }

    private suspend fun readFromUri(uri: Uri, limit: Int = BackupArchive.MAX_ARCHIVE_BYTES): ByteArray = withContext(Dispatchers.IO) {
        getApplication<Application>().contentResolver.openInputStream(uri)
            ?.use { stream ->
                // Read one byte past the limit rather than slurping the whole stream and checking
                // afterwards, so an oversized file cannot exhaust memory first.
                val bytes = stream.readNBytes(limit + 1)
                if (bytes.size > limit) {
                    bytes.wipe()
                    error("File is too large")
                }
                bytes
            }
            ?: error("Could not open the file")
    }
}
