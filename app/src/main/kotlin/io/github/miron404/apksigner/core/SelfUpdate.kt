package io.github.miron404.apksigner.core

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

/** Checks the installed package independently of the APK supplied for signing. */
class SelfUpdate(private val context: Context) {
    data class Installed(val fingerprint: String, val versionCode: Long, val minSdk: Int, val debuggable: Boolean)

    fun installed(): Installed {
        val info = context.packageManager.getPackageInfo(
            context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
        )
        val signing = requireNotNull(info.signingInfo) { "Cannot read the installed signing certificate" }
        require(!signing.hasMultipleSigners() && info.sharedUserId == null) {
            "Self-update rotation requires one current signer and no shared UID"
        }
        val signer = requireNotNull(ApplicationCertificates.readSigningInfo(info)?.singleCurrent)

        val application = requireNotNull(info.applicationInfo)
        require(application.splitSourceDirs.isNullOrEmpty()) { "Self-update requires a standalone installation" }
        return Installed(
            signer,
            info.longVersionCode,
            application.minSdkVersion,
            application.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
        )
    }

    fun checkCandidate(apk: File, info: ApkInfo, installed: Installed) {
        require(!info.requiresSplits) { "Self-update requires a standalone APK" }
        require(info.versionCode > installed.versionCode) { "Self-update must increase the installed version code" }
        require(info.minSdkVersion <= Build.VERSION.SDK_INT) { "Self-update requires a newer Android version" }
        require(!info.debuggable || installed.debuggable) { "The installed release requires a non-debuggable update" }
        val archive = context.packageManager.getPackageArchiveInfo(apk.path, 0)
        require(archive?.packageName == context.packageName && archive.sharedUserId == null) {
            "Self-update APK must match the installed package and have no shared UID"
        }
    }

    fun verifyCandidate(apk: File, installed: Installed, expected: String) {
        val sdk = Build.VERSION.SDK_INT
        val report = ApkSigningService.verify(apk, null, minSdkOverride = sdk, maxSdk = sdk)
        require(report.verified && report.signers.singleOrNull()?.fingerprintSha256 == expected) {
            "Self-update APK does not verify with the expected signer on this Android version"
        }
        if (installed.fingerprint != expected) {
            val lineage = requireNotNull(report.lineage) { "Self-update needs proof of rotation" }
            val current = lineage.certificatesInLineage.firstOrNull {
                KeyMaterial.fingerprintSha256(it) == installed.fingerprint
            }
            require(current != null && lineage.getSignerCapabilities(current).hasInstalledData()) {
                "Self-update lineage does not preserve access to the installed app's data"
            }
        }
    }
}
