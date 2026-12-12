package io.github.miron404.apksigner.core

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

data class CertificateSnapshot(
    val current: List<String>,
    val history: List<String>,
    val algorithms: Map<String, String> = emptyMap(),
) {
    val singleCurrent: String? get() = current.singleOrNull()

    fun matchesSource(identity: IdentityMeta): Boolean =
        singleCurrent == identity.fingerprintSha256 &&
            history.ifEmpty { current } ==
            (identity.migration?.history?.map { it.fingerprint } ?: listOf(identity.fingerprintSha256))
}

data class InstalledApplication(
    val packageName: String,
    val label: String,
    val icon: Drawable?,
    val versionName: String?,
    val versionCode: Long,
    val certificates: CertificateSnapshot?,
    val requiresSplits: Boolean,
    val sharedUserId: String?,
    val visibleUidPackages: Set<String>? = null,
)

data class ApkCertificateEvidence(
    val info: ApkInfo,
    val certificates: CertificateSnapshot?,
    val hybridClassical: String?,
    val report: VerificationReport,
    val hybridReport: VerificationReport? = null,
)

sealed interface RotationEvidence {
    data class Installed(val application: InstalledApplication, val sharedUidConfirmed: Boolean = false) : RotationEvidence
    data class Archive(val uri: Uri, val apk: ApkCertificateEvidence) : RotationEvidence
    data class Manual(val fingerprint: String) : RotationEvidence
}

class ApplicationCertificates(private val context: Context) {
    private val manager get() = context.packageManager
    private val signingFlags = PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())

    fun scan(): List<InstalledApplication> = manager.getInstalledPackages(signingFlags)
        .map(::describe)
        .sortedWith(compareBy({ it.label.lowercase() }, { it.packageName }))

    fun installed(packageName: String): InstalledApplication? = try {
        describe(manager.getPackageInfo(packageName, signingFlags))
    } catch (_: PackageManager.NameNotFoundException) {
        null
    } catch (_: SecurityException) {
        null
    }

    fun checkUpdatePermissions(info: ApkInfo, installed: InstalledApplication, identity: IdentityMeta) {
        val usesLineageCheck by lazy {
            // An installed upgrade-key-set can take precedence over lineage capabilities.
            runCatching {
                val source = manager.getApplicationInfo(installed.packageName, 0).sourceDir
                !ApkSigningService.inspect(File(source)).hasUpgradeKeySet
            }.getOrDefault(false)
        }
        SigningProfiles.checkPermissionCompatibility(info, installed, identity, Build.VERSION.SDK_INT) { declaration ->
            val owner = try {
                if (declaration.isGroup) manager.getPermissionGroupInfo(declaration.name, 0).packageName
                else manager.getPermissionInfo(declaration.name, 0).packageName
            } catch (_: PackageManager.NameNotFoundException) {
                null
            } catch (_: SecurityException) {
                null
            }
            owner == installed.packageName && usesLineageCheck
        }
    }

    suspend fun fromUri(uri: Uri): ApkCertificateEvidence {
        val file = File.createTempFile("certificate-", ".apk", context.cacheDir)
        try {
            copy(uri, file)
            return inspect(file)
        } finally {
            file.delete()
        }
    }

    suspend fun copy(uri: Uri, file: File) {
        require(uri.scheme == "content") { "Choose an APK through the system file picker" }
        val coroutine = currentCoroutineContext()
        context.contentResolver.openInputStream(uri)?.use { stream ->
            file.outputStream().use { output ->
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                var total = 0L
                while (true) {
                    coroutine.ensureActive()
                    val count = stream.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= ApkSigningService.MAX_APK_BYTES) { "APK exceeds the supported file size" }
                    output.write(buffer, 0, count)
                }
            }
        } ?: error("Could not read the selected file")
    }

    private fun describe(info: PackageInfo): InstalledApplication {
        val application = info.applicationInfo
        return InstalledApplication(
            packageName = info.packageName,
            label = application?.let { runCatching { it.loadLabel(manager).toString() }.getOrNull() } ?: info.packageName,
            icon = application?.let { runCatching { it.loadIcon(manager) }.getOrNull() },
            versionName = info.versionName,
            versionCode = info.longVersionCode,
            certificates = readSigningInfo(info),
            requiresSplits = !application?.splitSourceDirs.isNullOrEmpty(),
            sharedUserId = info.sharedUserId,
            visibleUidPackages = application?.takeIf { info.sharedUserId != null }?.let {
                manager.getPackagesForUid(it.uid)?.toSet()
            },
        )
    }

    companion object {
        fun readSigningInfo(info: PackageInfo): CertificateSnapshot? {
            val signing = info.signingInfo ?: return null
            val currentDer = signing.apkContentsSigners.orEmpty().map { it.toByteArray() }
            if (currentDer.isEmpty()) return null
            val current = currentDer.map(KeyMaterial::fingerprintSha256)
            val history = if (signing.hasMultipleSigners()) emptyList() else
                signing.signingCertificateHistory.orEmpty().map { KeyMaterial.fingerprintSha256(it.toByteArray()) }
            val algorithms = current.zip(currentDer).mapNotNull { (fp, bytes) ->
                runCatching {
                    val cert = CertificateFactory.getInstance("X.509")
                        .generateCertificate(bytes.inputStream()) as X509Certificate
                    val (algorithm, keySize) = KeyMaterial.describeKey(cert.publicKey)
                    fp to if (keySize == 0) algorithm else "$algorithm $keySize"
                }.getOrNull()
            }.toMap()
            return CertificateSnapshot(current, history, algorithms)
        }

        fun inspect(file: File, sdk: Int = Build.VERSION.SDK_INT): ApkCertificateEvidence {
            val info = ApkSigningService.inspect(file)
            require(info.minSdkVersion <= sdk) { "APK requires Android API ${info.minSdkVersion}" }
            val all = ApkSigningService.verify(file, null)
            val report = if (all.verified) ApkSigningService.verify(file, null, sdk, sdk) else all
            val current = report.signers.map { it.fingerprintSha256 }
            val classical = report.schemeSigners.singleOrNull { it.scheme == "v3.2 classical" }
                ?.signer?.fingerprintSha256?.takeIf { report.v32 }
            val history = report.lineage?.certificatesInLineage?.map(KeyMaterial::fingerprintSha256).orEmpty()
            val platformHistory = if (classical == null || history.isEmpty()) history
                else history.dropLast(1) + classical + history.last()
            return ApkCertificateEvidence(
                info,
                CertificateSnapshot(current, platformHistory).takeIf { report.verified && current.isNotEmpty() },
                classical,
                report,
                all.takeIf { it.verified && it.v32 },
            )
        }
    }
}
