package io.github.miron404.apksigner.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.miron404.apksigner.container
import io.github.miron404.apksigner.core.ApkCertificateEvidence
import io.github.miron404.apksigner.core.ApplicationCertificates
import io.github.miron404.apksigner.core.MigrationStatus
import io.github.miron404.apksigner.core.SigningProfiles
import io.github.miron404.apksigner.core.ApkInfo
import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.AuthCancelledException
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.SelfUpdate
import io.github.miron404.apksigner.core.SharedUidMigration
import io.github.miron404.apksigner.core.SignOptions
import io.github.miron404.apksigner.core.SigningMigration
import io.github.miron404.apksigner.core.SignatureSchemes
import io.github.miron404.apksigner.core.VerificationReport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

data class SignUiState(
    val sourceName: String? = null,
    val apkInfo: ApkInfo? = null,
    val selfUpdate: Boolean = false,
    val automatic: Boolean = false,
    val evidence: ApkCertificateEvidence? = null,
    val candidateIds: List<String> = emptyList(),
    val selectedIdentityId: String? = null,
    val schemes: SignatureSchemes = SignatureSchemes(),
    val realign: Boolean = true,
    val report: VerificationReport? = null,
    val signedReady: Boolean = false,
    val idsigReady: Boolean = false,
    val suggestedName: String = "signed.apk",
    val busy: String? = null,
    val message: String? = null,
    val error: String? = null,
)

/**
 * Signing works on private copies in the cache directory: apksig needs seekable files, and SAF
 * only hands out streams. The copies are deleted as soon as the result has been written back out.
 */
class SignViewModel(application: Application) : AndroidViewModel(application) {

    private val container = application.container
    private val workDir = java.nio.file.Files.createTempDirectory(application.cacheDir.toPath(), "signing-").toFile()
    private val selfUpdate = SelfUpdate(application)
    private val certificates = ApplicationCertificates(application)
    private val inputFile = File(workDir, "input.apk")
    private val outputFile = File(workDir, "output.apk")
    private val idsigFile = File(workDir, "output.apk.idsig")

    private val _state = MutableStateFlow(SignUiState(schemes = container.settings.defaultSchemes))
    val state: StateFlow<SignUiState> = _state.asStateFlow()

    fun consumeMessage() = _state.update { it.copy(message = null, error = null) }

    fun selectIdentity(id: String?) {
        if (_state.value.busy != null) return
        _state.update { it.copy(selectedIdentityId = id) }
        invalidateResult()
    }

    fun setAutomatic(value: Boolean) {
        if (_state.value.busy != null) return
        _state.update { it.copy(automatic = value, selectedIdentityId = null) }
        if (value) updateCandidates()
        invalidateResult()
    }

    private fun updateCandidates() {
        val evidence = _state.value.evidence
        val candidates = evidence?.let { SigningProfiles.candidates(it, container.vault.list()) }
            .orEmpty().map { it.id }
        _state.update {
            it.copy(candidateIds = candidates,
                selectedIdentityId = if (it.automatic) candidates.singleOrNull() else it.selectedIdentityId)
        }
    }

    fun setSchemes(schemes: SignatureSchemes) {
        if (_state.value.busy != null) return
        container.settings.defaultSchemes = schemes
        _state.update { it.copy(schemes = schemes) }
        invalidateResult()
    }

    fun setRealign(value: Boolean) {
        if (_state.value.busy != null) return
        _state.update { it.copy(realign = value) }
        invalidateResult()
    }

    /** A signed output belongs to the settings that produced it; changing them discards it. */
    private fun invalidateResult() {
        if (_state.value.report == null) return
        discardOutputs()
        _state.update { it.copy(report = null, signedReady = false, idsigReady = false) }
    }

    fun loadApk(source: Uri) = run("Reading APK") {
        discardOutputs()
        inputFile.delete()
        _state.update {
            it.copy(sourceName = null, apkInfo = null, selfUpdate = false, report = null,
                signedReady = false, idsigReady = false, evidence = null, candidateIds = emptyList(),
                selectedIdentityId = it.selectedIdentityId.takeUnless { _ -> it.automatic })
        }
        val name = withContext(Dispatchers.IO) { displayName(source) } ?: "input.apk"
        val info = try {
            copyIntoWorkspace(source)
            withContext(Dispatchers.IO) { ApkSigningService.inspect(inputFile) }
        } catch (error: Exception) {
            inputFile.delete()
            throw error
        }
        val evidence = withContext(Dispatchers.IO) {
            if (info.minSdkVersion <= Build.VERSION.SDK_INT) ApplicationCertificates.inspect(inputFile) else null
        }
        _state.update {
            it.copy(
                evidence = evidence,
                sourceName = name,
                apkInfo = info,
                selfUpdate = info.packageName == getApplication<Application>().packageName,
                report = null,
                signedReady = false,
                idsigReady = false,
                suggestedName = name.removeSuffix(".apk") + "-signed.apk",
            )
        }
        updateCandidates()
    }

    fun verifyInput() = run("Verifying APK") {
        require(inputFile.isFile) { "Choose an APK first" }
        discardOutputs()
        val report = withContext(Dispatchers.Default) { ApkSigningService.verify(inputFile, null) }
        _state.update { it.copy(report = report, signedReady = false, idsigReady = false) }
    }

    fun sign(
        identity: IdentityMeta,
        selfUpdateConfirmed: Boolean = false,
        migrationConfirmed: Boolean = false,
    ) = run("Signing") {
        val info = requireNotNull(_state.value.apkInfo) { "Choose an APK first" }
        require(inputFile.isFile)
        SigningProfiles.assertStandalone(info)
        val current = _state.value
        discardOutputs()
        _state.update { it.copy(report = null, signedReady = false, idsigReady = false) }
        val profile = identity.migration
        val profileApp = info.packageName?.takeIf { profile != null }?.let { packageName ->
            withContext(Dispatchers.IO) { certificates.installed(packageName) }
        }
        val sharedUidUpdate = profile != null &&
            (identity.sharedUidScope != null || info.sharedUserId != null || profileApp?.sharedUserId != null)
        val sharedUidApp = if (sharedUidUpdate) {
            require(migrationConfirmed && !current.selfUpdate) { "Confirm the dedicated shared UID update" }
            val app = requireNotNull(profileApp) { "Install and verify the source app in this Android profile first" }
            val apk = requireNotNull(current.evidence) { "Cannot read the APK signature" }
            SharedUidMigration.validateUpdate(apk, app, identity, container.vault.list(), Build.VERSION.SDK_INT)
            app
        } else null
        if (profile != null && !sharedUidUpdate) {
            require(migrationConfirmed || selfUpdateConfirmed) { "Confirm the signing profile" }
            val evidence = current.evidence
            val choices = evidence?.let { SigningProfiles.candidates(it, container.vault.list()) }.orEmpty()
            if (current.automatic) require(choices.any { it.id == identity.id }) {
                "Select an explicit identity if a trustworthy profile cannot be resolved"
            }
            if (evidence != null && !evidence.report.unsigned && profile.postQuantum != null && !current.selfUpdate) {
                require(choices.any { it.id == identity.id }) {
                    "The signed APK does not match this hybrid profile's source or terminal signing history"
                }
            }
            if (profileApp != null) {
                val status = SigningProfiles.status(profileApp, identity, Build.VERSION.SDK_INT)
                require(status in setOf(MigrationStatus.Completed, MigrationStatus.Hybrid, MigrationStatus.Classical,
                    MigrationStatus.ProfileCreated, MigrationStatus.UpdateRequired) &&
                    !profileApp.requiresSplits) {
                    "The selected signing history does not match this installed application"
                }
            }
        }
        if (profileApp != null) withContext(Dispatchers.IO) {
            certificates.checkUpdatePermissions(info, profileApp, identity)
        }
        val options = SignOptions(
            schemes = if (profile == null) current.schemes else current.schemes.copy(
                v3 = true, v4 = current.schemes.v4 && profile.postQuantum == null,
            ),
            realign = current.realign,
        )
        require(options.schemes.any) { "Select at least one signature scheme" }
        val installed = if (current.selfUpdate) {
            require(selfUpdateConfirmed) { "Confirm self-update and back up the vault first" }
            val self = selfUpdate.installed()
            selfUpdate.checkCandidate(inputFile, info, self)
            container.authenticator.authenticate(null, "Sign APK Signer's update", info.packageName.orEmpty(),
                container.vault.state().policy.allowDeviceCredential)
            selfUpdate.installed().also { selfUpdate.checkCandidate(inputFile, info, it) }
        } else null
        val expected = SigningProfiles.expectedSigner(identity, Build.VERSION.SDK_INT)

        if (installed != null && installed.fingerprint != expected) {
            require(profile != null && profile.history.dropLast(1).any {
                it.fingerprint == installed.fingerprint && it.installedData
            }) { "The selected identity cannot update the installed signing certificate" }
        }
        try {
            val idsig = idsigFile.takeIf { options.schemes.v4 }
            SigningProfiles.sign(container.vault, identity, inputFile, outputFile, idsig, options)
            val report = withContext(Dispatchers.Default) {
                SigningProfiles.verifyOutput(outputFile, idsig, identity, Build.VERSION.SDK_INT, sharedUidApp).also {
                    if (it.verified && installed != null) {
                        require(selfUpdate.installed() == installed) { "Installed APK Signer changed during signing" }
                        selfUpdate.verifyCandidate(outputFile, installed, expected)
                    }
                }
            }
            if (sharedUidApp != null) {
                val rechecked = withContext(Dispatchers.IO) { certificates.installed(sharedUidApp.packageName) }
                require(rechecked != null && rechecked.versionCode == sharedUidApp.versionCode &&
                    rechecked.certificates == sharedUidApp.certificates &&
                    rechecked.sharedUserId == sharedUidApp.sharedUserId && SharedUidMigration.singleVisiblePackage(rechecked)) {
                    "The installed app or shared UID changed during signing"
                }
            }
            _state.update {
                it.copy(report = report, signedReady = report.verified, idsigReady = report.verified && idsigFile.isFile,
                    error = if (report.verified) null else "Signed APK did not verify")
            }
        } finally {
            if (!_state.value.signedReady) discardOutputs()
        }
    }

    fun saveSignedApk(target: Uri) = run("Saving") {
        if (!_state.value.signedReady || !outputFile.isFile) error("Nothing to save")
        copyToUri(outputFile, target)
        _state.update {
            it.copy(
                message = if (it.idsigReady) {
                    "Saved. Save the .idsig file too for v4 verification."
                } else {
                    "Saved"
                }
            )
        }
    }

    fun saveIdsig(target: Uri) = run("Saving v4 signature") {
        if (!_state.value.idsigReady || !idsigFile.isFile) error("No verified v4 signature is available")
        copyToUri(idsigFile, target)
        _state.update { it.copy(message = "Saved v4 signature") }
    }

    override fun onCleared() {
        workDir.deleteRecursively()
        super.onCleared()
    }

    private suspend fun copyIntoWorkspace(source: Uri) = withContext(Dispatchers.IO) {
        getApplication<Application>().contentResolver.openInputStream(source)?.use { stream ->
            inputFile.outputStream().use { out ->
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                var total = 0L
                while (true) {
                    val count = stream.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= ApkSigningService.MAX_APK_BYTES) { "APK exceeds the supported file size" }
                    out.write(buffer, 0, count)
                }
            }
        } ?: error("Could not read the selected file")
    }

    private fun discardOutputs() {
        outputFile.delete()
        idsigFile.delete()
    }

    private suspend fun copyToUri(file: File, target: Uri) = withContext(Dispatchers.IO) {
        getApplication<Application>().contentResolver.openOutputStream(target, "wt")?.use { out ->
            file.inputStream().use { it.copyTo(out) }
        } ?: error("Could not open the destination for writing")
    }

    private fun displayName(uri: Uri): String? =
        getApplication<Application>().contentResolver
            .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }

    private fun run(busy: String, block: suspend () -> Unit) = viewModelScope.launch {
        if (_state.value.busy != null) return@launch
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
            _state.update { it.copy(busy = null) }
        }
    }
}
