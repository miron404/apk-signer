package io.github.miron404.apksigner.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.miron404.apksigner.container
import io.github.miron404.apksigner.core.ApkInfo
import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.AuthCancelledException
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.SelfUpdate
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
                signedReady = false, idsigReady = false)
        }
        val name = withContext(Dispatchers.IO) { displayName(source) } ?: "input.apk"
        val info = try {
            copyIntoWorkspace(source)
            withContext(Dispatchers.IO) { ApkSigningService.inspect(inputFile) }
        } catch (error: Exception) {
            inputFile.delete()
            throw error
        }
        _state.update {
            it.copy(
                sourceName = name,
                apkInfo = info,
                selfUpdate = info.packageName == getApplication<Application>().packageName,
                report = null,
                signedReady = false,
                idsigReady = false,
                suggestedName = name.removeSuffix(".apk") + "-signed.apk",
            )
        }
    }

    fun verifyInput() = run("Verifying APK") {
        require(inputFile.isFile) { "Choose an APK first" }
        discardOutputs()
        val report = withContext(Dispatchers.Default) { ApkSigningService.verify(inputFile, null) }
        _state.update { it.copy(report = report, signedReady = false, idsigReady = false) }
    }

    fun sign(identity: IdentityMeta, selfUpdateConfirmed: Boolean = false) = run("Signing") {
        val info = requireNotNull(_state.value.apkInfo) { "Choose an APK first" }
        require(inputFile.isFile)
        val current = _state.value
        val profile = identity.migration
        val options = SignOptions(
            schemes = if (profile == null) current.schemes else current.schemes.copy(
                v3 = true, v4 = current.schemes.v4 && profile.postQuantum == null,
            ),
            realign = current.realign,
        )
        require(options.schemes.any) { "Select at least one signature scheme" }
        val installed = if (current.selfUpdate) {
            require(selfUpdateConfirmed) { "Confirm self-update and back up the vault first" }
            selfUpdate.installed().also { selfUpdate.checkCandidate(inputFile, info, it) }
        } else null
        val expected = when {
            profile == null -> identity.fingerprintSha256
            profile.postQuantum != null && Build.VERSION.SDK_INT >= SigningMigration.HYBRID_SDK ->
                profile.postQuantum.fingerprint
            profile.postQuantum != null -> profile.fallbackFingerprint
            else -> identity.fingerprintSha256
        }

        if (installed != null && installed.fingerprint != expected) {
            require(profile != null && profile.history.dropLast(1).any { it.fingerprint == installed.fingerprint && it.installedData }) {
                "The selected identity cannot update the installed signing certificate"
            }
        }
        discardOutputs()
        _state.update { it.copy(report = null, signedReady = false, idsigReady = false) }
        val identities = container.vault.list()
        fun find(fingerprint: String) = identities.firstOrNull { it.fingerprintSha256 == fingerprint }
            ?: error("Required classical key is missing from the vault")

        try {
            container.vault.unlock(identity).use { unlocked ->
                val root = profile?.let { container.vault.unlock(find(it.rootFingerprint)) }
                root.use {
                    val fallback = profile?.takeIf { it.postQuantum != null && it.rootFingerprint != it.fallbackFingerprint }
                        ?.let { container.vault.unlock(find(it.fallbackFingerprint)) }
                    fallback.use {
                        withContext(Dispatchers.Default) {
                            ApkSigningService.sign(
                                identity = unlocked, input = inputFile, output = outputFile,
                                v4Output = idsigFile.takeIf { options.schemes.v4 }, options = options,
                                root = root, fallback = fallback,
                            )
                        }
                    }
                }
            }
            val report = withContext(Dispatchers.Default) {
                val verified = ApkSigningService.verify(outputFile, idsigFile.takeIf { options.schemes.v4 })
                if (verified.verified) {
                    if (profile?.postQuantum != null) {
                        require(verified.v32 &&
                            verified.signers.singleOrNull()?.fingerprintSha256 == profile.postQuantum.fingerprint) {
                            "The output is missing the requested v3.2 hybrid signature"
                        }
                    } else if (profile != null) {
                        require(verified.v31 && verified.signers.singleOrNull()?.fingerprintSha256 == identity.fingerprintSha256) {
                            "The output is missing the requested v3.1 rotated signature"
                        }
                    }
                    if (installed != null) selfUpdate.verifyCandidate(outputFile, installed, expected)
                }
                verified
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
