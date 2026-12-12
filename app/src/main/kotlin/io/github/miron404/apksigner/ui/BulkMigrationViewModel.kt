package io.github.miron404.apksigner.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.miron404.apksigner.container
import io.github.miron404.apksigner.core.ApkCertificateEvidence
import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.ApplicationCertificates
import io.github.miron404.apksigner.core.AuthCancelledException
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.InstalledApplication
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.SignOptions
import io.github.miron404.apksigner.core.SignatureSchemes
import io.github.miron404.apksigner.core.SigningProfiles
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.file.Files

data class BulkInput(
    val uri: Uri,
    val name: String,
    val evidence: ApkCertificateEvidence? = null,
    val error: String? = null,
)

data class BulkItem(val app: InstalledApplication, val source: IdentityMeta)
data class BulkResult(val packageName: String, val message: String, val output: File? = null)

data class BulkUiState(
    val inputs: List<BulkInput> = emptyList(),
    val results: List<BulkResult> = emptyList(),
    val busy: String? = null,
    val error: String? = null,
)

class BulkMigrationViewModel(application: Application) : AndroidViewModel(application) {
    private val container = application.container
    private val vault = container.vault
    private val certificates = ApplicationCertificates(application)
    private var workspace: File? = null
    private val _state = MutableStateFlow(BulkUiState())
    val state = _state.asStateFlow()

    fun readInputs(uris: List<Uri>) = run("Verifying APKs") {
        _state.update { it.copy(inputs = emptyList()) }
        for (uri in uris.distinct()) {
            val name = withContext(Dispatchers.IO) {
                val resolver = getApplication<Application>().contentResolver
                runCatching {
                    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                        ?.use { if (it.moveToFirst()) it.getString(0) else null }
                }.getOrNull() ?: "Selected APK"
            }
            var inspected: ApkCertificateEvidence? = null
            val entry = try {
                val evidence = withContext(Dispatchers.IO) { certificates.fromUri(uri) }
                inspected = evidence
                SigningProfiles.assertStandalone(evidence.info)
                require(evidence.certificates?.singleCurrent != null) { "APK requires one verified current signer" }
                BulkInput(uri, name, evidence)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                BulkInput(uri, name, inspected, error.message ?: "Unable to verify APK")
            }
            _state.update { it.copy(inputs = it.inputs + entry) }
        }
    }

    fun execute(
        items: List<BulkItem>,
        ownerId: String?,
        classical: KeyAlgorithm,
        pq: KeyAlgorithm,
        backupConfirmed: Boolean,
        sharingConfirmed: Boolean,
        onChanged: () -> Unit,
    ) = run("Preparing migration profiles and APKs") {
        require(items.isNotEmpty() && backupConfirmed && sharingConfirmed)
        val inputs = _state.value.inputs
        val ownPackage = getApplication<Application>().packageName
        val identities = vault.list()
        val ownCert = withContext(Dispatchers.IO) { certificates.installed(ownPackage)?.certificates?.singleCurrent }
        fun isSelfUpdate(meta: IdentityMeta) = SigningProfiles.isSelfUpdateIdentity(meta, identities, ownPackage, ownCert)
        fun checkTarget(owner: IdentityMeta) {
            require(owner.hybridOwnerId == owner.id && owner.sharedUidScope == null &&
                identities.none { it.hybridOwnerId == owner.id && isSelfUpdate(it) }) {
                "Dedicated update identities are excluded from bulk migration"
            }
        }

        suspend fun recheck(item: BulkItem): InstalledApplication = withContext(Dispatchers.IO) {
            val app = requireNotNull(certificates.installed(item.app.packageName)) { "Application not visible" }
            val current = vault.list().firstOrNull { it.id == item.source.id }
            require(app.packageName != ownPackage && !isSelfUpdate(item.source) && current == item.source &&
                !app.requiresSplits && app.sharedUserId == null &&
                app.certificates?.matchesSource(item.source) == true) {
                "${app.packageName}: installed certificate, signing history or package eligibility changed"
            }
            app
        }

        var owner = ownerId?.let { id -> requireNotNull(identities.firstOrNull { it.id == id }).also(::checkTarget) }
        val ordered = items.sortedBy { it.app.packageName }
        container.authenticator.authenticate(
            null, "Confirm bulk signing migration", "${ordered.size} installed applications",
            vault.state().policy.allowDeviceCredential,
        )
        _state.value.results.forEach { it.output?.delete() }
        _state.update { it.copy(results = emptyList()) }

        try {
            // Each profile is an atomic vault record. A retry uses the saved pair and repopulates
            // package bindings without extending the lineage a second time.
            for ((source, group) in ordered.groupBy { it.source }) {
                val eligible = group.mapNotNull { item ->
                    reportFailure(listOf(item)) { recheck(item); item }
                }
                if (eligible.isEmpty()) continue
                val packages = eligible.map { it.app.packageName }.toSet()
                val target = owner
                val profile = reportFailure(eligible) {
                    if (target == null) {
                        val retry = vault.list().filter { candidate ->
                            candidate.hybridOwnerId == candidate.id && candidate.sharedUidScope == null &&
                                candidate.migration?.extends(source) == true &&
                                candidate.packages.any { it in packages }
                        }
                        require(retry.size <= 1) { "Select the existing hybrid identity explicitly to resume this migration" }
                        val existing = retry.singleOrNull()
                        if (existing != null) {
                            checkTarget(existing)
                            vault.rotateToExisting(source, existing, packages)
                        } else vault.rotate(source, classical, pq, packages)
                    } else vault.rotateToExisting(source, target, packages)
                } ?: continue
                if (owner == null) owner = profile

                for (item in eligible) {
                    val packageName = item.app.packageName
                    val files = inputs.filter { it.evidence?.info?.packageName == packageName }
                    val result = when (files.size) {
                        0 -> BulkResult(packageName, "Migration profile created · select a standalone APK to prepare an update")
                        1 -> {
                            val file = files.single()
                            if (file.error != null) BulkResult(packageName, "Migration profile created · ${file.error}")
                            else prepareOutput(item, profile, file, ::recheck)
                        }
                        else -> BulkResult(packageName, "Migration profile created · choose one APK version for this package")
                    }
                    _state.update { it.copy(results = it.results + result) }
                }
            }
        } finally {
            onChanged()
        }
    }

    private suspend fun <T> reportFailure(items: List<BulkItem>, block: suspend () -> T): T? = try {
        block()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (cancelled: AuthCancelledException) {
        throw cancelled
    } catch (error: Exception) {
        val failures = items.map { BulkResult(it.app.packageName, error.message ?: "Could not prepare migration") }
        _state.update { it.copy(results = it.results + failures) }
        null
    }

    private suspend fun prepareOutput(
        item: BulkItem,
        profile: IdentityMeta,
        entry: BulkInput,
        recheck: suspend (BulkItem) -> InstalledApplication,
    ): BulkResult {
        val packageName = item.app.packageName
        val dir = workspace ?: Files.createTempDirectory(getApplication<Application>().cacheDir.toPath(), "bulk-")
            .toFile().also { workspace = it }
        val input = File.createTempFile("input-", ".apk", dir)
        val output = File.createTempFile("output-", ".apk", dir)
        var keep = false
        try {
            val evidence = withContext(Dispatchers.IO) {
                certificates.copy(entry.uri, input)
                ApplicationCertificates.inspect(input)
            }
            val installed = recheck(item)
            require(entry.evidence?.info == evidence.info && entry.evidence.certificates == evidence.certificates) {
                "Selected APK changed after inspection"
            }
            SigningProfiles.validateUpdateInput(evidence, installed, item.source)
            withContext(Dispatchers.IO) { certificates.checkUpdatePermissions(evidence.info, installed, profile) }
            SigningProfiles.sign(vault, profile, input, output, null,
                SignOptions(SignatureSchemes(v1 = true, v2 = true, v3 = true, v4 = false)))
            val current = recheck(item)
            withContext(Dispatchers.IO) {
                require(current.versionCode < evidence.info.versionCode) { "Installed version changed during signing" }
                certificates.checkUpdatePermissions(evidence.info, current, profile)
                require(ApkSigningService.inspect(output) == evidence.info) { "APK manifest changed during signing" }
                val verified = SigningProfiles.verifyOutput(output, null, profile, Build.VERSION.SDK_INT, current)
                require(verified.verified) { verified.errors.joinToString().ifBlank { "Signed APK failed verification" } }
            }
            keep = true
            return BulkResult(packageName, "Signed and verified · ready to save", output)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (cancelled: AuthCancelledException) {
            throw cancelled
        } catch (error: Exception) {
            return BulkResult(packageName, "Migration profile created · ${error.message ?: "APK preparation failed"}")
        } finally {
            input.delete()
            if (!keep) output.delete()
        }
    }

    fun save(result: BulkResult, target: Uri) = run("Saving verified APK") {
        val file = requireNotNull(result.output).takeIf(File::isFile) ?: error("Prepare the APK again")
        withContext(Dispatchers.IO) {
            getApplication<Application>().contentResolver.openOutputStream(target, "wt")?.use { output ->
                file.inputStream().use { it.copyTo(output) }
            } ?: error("Could not open the destination")
        }
        _state.update { state ->
            state.copy(results = state.results.map {
                if (it == result) it.copy(message = "Saved verified APK · install as an update and refresh applications") else it
            })
        }
    }

    override fun onCleared() {
        workspace?.deleteRecursively()
        super.onCleared()
    }

    private fun run(message: String, block: suspend () -> Unit) = viewModelScope.launch {
        if (_state.value.busy != null) return@launch
        _state.update { it.copy(busy = message, error = null) }
        try {
            block()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            _state.update { it.copy(error = error.message ?: error.javaClass.simpleName) }
        } finally {
            _state.update { it.copy(busy = null) }
        }
    }
}
