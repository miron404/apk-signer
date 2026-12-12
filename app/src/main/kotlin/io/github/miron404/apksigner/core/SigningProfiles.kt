package io.github.miron404.apksigner.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

enum class MigrationStatus(val label: String) {
    Classical("Classical"),
    Hybrid("Hybrid Post-Quantum"),
    Historical("Historical signer"),
    Available("Rotation available"),
    ProfileCreated("Migration profile created"),
    UpdateRequired("Update required"),
    Completed("Migration completed"),
    Unsupported("Unsupported migration"),
    Mismatch("Certificate mismatch"),
    Unverified("Unable to verify"),
}

object SigningProfiles {
    fun sources(certs: CertificateSnapshot?, identities: List<IdentityMeta>): List<IdentityMeta> =
        identities.filter { it.migration?.postQuantum == null && certs?.matchesSource(it) == true }

    fun matchesSource(evidence: ApkCertificateEvidence, source: IdentityMeta): Boolean {
        if (evidence.hybridReport != null || evidence.certificates?.matchesSource(source) != true) return false
        val lineage = evidence.report.lineage?.takeIf { it.size() > 1 }
        return if (lineage == null) source.migration == null
            else runCatching { SigningMigration.describe(lineage) == source.migration }.getOrDefault(false)
    }

    fun candidates(evidence: ApkCertificateEvidence, identities: List<IdentityMeta>): List<IdentityMeta> {
        val packageName = evidence.info.packageName
        if (evidence.info.requiresSplits) return emptyList()
        val scope = evidence.info.sharedUserId
        val eligible = identities.filter {
            if (scope == null) it.sharedUidScope == null
            else SharedUidMigration.matchesPackage(it, packageName, scope)
        }
        val certs = evidence.certificates
        if (certs == null) {
            return if (evidence.report.unsigned) eligible.filter { packageName in it.packages } else emptyList()
        }
        if (certs.singleCurrent == null) return emptyList()
        val sources = sources(certs, identities).filter { matchesSource(evidence, it) }
        return eligible.filter { identity ->
            val profile = identity.migration ?: return@filter false
            if (!identities.hasFallbackFor(profile)) return@filter false
            sources.any(profile::extends) || matchesProfile(evidence, identity)
        }
    }

    fun matchesProfile(evidence: ApkCertificateEvidence, identity: IdentityMeta): Boolean {
        val profile = identity.migration ?: return false
        val certs = evidence.certificates ?: return false
        val pq = profile.postQuantum
        val hybrid = evidence.hybridReport
        if (hybrid != null) {
            val classical = hybrid.hybridClassicalLineage ?: return false
            val pqLineage = hybrid.lineage ?: return false
            val classicalSigner = hybrid.schemeSigners.singleOrNull { it.scheme == "v3.2 classical" }?.signer
            return pq != null && classicalSigner?.fingerprintSha256 == identity.fingerprintSha256 &&
                hybrid.signers.singleOrNull()?.fingerprintSha256 == pq.fingerprint &&
                runCatching { SigningMigration.describe(classical, pqLineage) == profile }.getOrDefault(false)
        }
        return pq == null && certs.matchesSource(identity) &&
            runCatching { evidence.report.lineage?.let { SigningMigration.describe(it) } == profile }.getOrDefault(false)
    }

    fun status(app: InstalledApplication, identity: IdentityMeta, sdk: Int): MigrationStatus? {
        val profile = identity.migration
        val known = app.packageName in identity.packages
        if (identity.sharedUidScope != null &&
            !SharedUidMigration.matchesPackage(identity, app.packageName, app.sharedUserId)) {
            return MigrationStatus.Mismatch.takeIf { known }
        }
        val certificates = app.certificates ?: return MigrationStatus.Unverified.takeIf { known }
        val history = certificates.history.ifEmpty { certificates.current }
        val current = certificates.singleCurrent
        if (current == null) {
            return MigrationStatus.Unsupported.takeIf { known || identity.fingerprintSha256 in certificates.current }
        }
        val expected = if (profile?.postQuantum != null) profile.history.map { it.fingerprint } +
            profile.postQuantum.fingerprint else profile?.history?.map { it.fingerprint }
        if (expected != null && current == expected.last() && history == expected) {
            return if (known) MigrationStatus.Completed
                else if (profile?.postQuantum != null) MigrationStatus.Hybrid else MigrationStatus.Classical
        }
        val sourceHistory = profile?.history?.dropLast(1)?.map { it.fingerprint }
        if (sourceHistory != null && current == sourceHistory.last() && history == sourceHistory) {
            return when {
                app.requiresSplits || (app.sharedUserId != null &&
                    (identity.sharedUidScope == null || !SharedUidMigration.singleVisiblePackage(app))) ->
                    MigrationStatus.Unsupported
                sdk < requireNotNull(profile).minimumSdk -> MigrationStatus.ProfileCreated
                else -> MigrationStatus.UpdateRequired
            }
        }
        if (profile == null && certificates.matchesSource(identity)) {
            return if (app.requiresSplits || (app.sharedUserId != null && !SharedUidMigration.canRotate(app, identity, sdk)))
                MigrationStatus.Unsupported
                else MigrationStatus.Available
        }
        if (current != identity.fingerprintSha256 && identity.fingerprintSha256 in history) {
            return MigrationStatus.Historical
        }
        return MigrationStatus.Mismatch.takeIf {
            known || current == identity.fingerprintSha256 || current == profile?.postQuantum?.fingerprint
        }
    }

    fun assertStandalone(info: ApkInfo) {
        require(!info.requiresSplits) { "Split APKs and APKs that require splits are unsupported. Select a standalone APK." }
    }

    fun validateUpdateInput(evidence: ApkCertificateEvidence, installed: InstalledApplication, source: IdentityMeta) {
        assertStandalone(evidence.info)
        require(!installed.requiresSplits) { "The installed app uses split APKs" }
        require(installed.sharedUserId == null && evidence.info.sharedUserId == null) { "Shared UID requires separate review" }
        require(evidence.info.packageName == installed.packageName) { "APK package does not match the installed app" }
        require(evidence.info.versionCode > installed.versionCode) { "APK version code must exceed the installed version" }
        require(matchesSource(evidence, source) && installed.certificates?.matchesSource(source) == true) {
            "The APK and installed app must have the source's current signer and signing history"
        }
    }

    internal fun checkPermissionCompatibility(
        info: ApkInfo,
        installed: InstalledApplication,
        identity: IdentityMeta,
        sdk: Int,
        isOwnedByInstalledPackage: (ApkPermissionDeclaration) -> Boolean,
    ) {
        val profile = identity.migration ?: return
        if (profile.postQuantum == null || sdk < SigningMigration.HYBRID_SDK ||
            info.packageName != installed.packageName
        ) return
        val current = installed.certificates?.singleCurrent ?: return
        if (current == expectedSigner(identity, sdk)) return
        val predecessor = profile.history.dropLast(1).firstOrNull { it.fingerprint == current } ?: return
        if (predecessor.permission) return
        val conflicts = info.permissionDeclarations.filter(isOwnedByInstalledPackage)
        require(conflicts.isEmpty()) {
            val names = conflicts.joinToString { it.name }
            "Android rejects this hybrid update because the installed app already owns these " +
                "permission declarations and the signing history does not grant PERMISSION: $names. " +
                "Keep the app installed and use a build with compatible permission declarations."
        }
    }

    suspend fun sign(
        vault: Vault,
        identity: IdentityMeta,
        input: File,
        output: File,
        idsig: File?,
        options: SignOptions,
    ) {
        val profile = identity.migration
        if (identity.sharedUidScope != null) {
            val info = ApkSigningService.inspect(input)
            assertStandalone(info)
            require(SharedUidMigration.matchesPackage(identity, info.packageName, info.sharedUserId)) {
                "This signing profile is reserved for its approved package and shared UID"
            }
        }
        val identities = vault.list()
        val rootMeta = profile?.let { migration ->
            identities.firstOrNull { it.fingerprintSha256 == migration.rootFingerprint && it.migration == null }
                ?: error("The original signing identity is missing")
        }
        val fallbackMeta = profile?.takeIf { it.postQuantum != null && it.rootFingerprint != it.fallbackFingerprint }
            ?.let { migration ->
                identities.firstOrNull { it.fingerprintSha256 == migration.fallbackFingerprint &&
                    it.migration?.postQuantum == null &&
                    it.migration?.history == migration.history.dropLast(1) }
                    ?: error("The classical fallback and its signing history are missing")
            }
        vault.unlock(identity).use { unlocked ->
            rootMeta?.let { vault.unlock(it) }.use { root ->
                fallbackMeta?.let { vault.unlock(it) }.use { fallback ->
                    withContext(Dispatchers.Default) {
                        ApkSigningService.sign(unlocked, input, output, idsig, options, root, fallback)
                    }
                }
            }
        }
    }

    fun verifyOutput(
        output: File,
        idsig: File?,
        identity: IdentityMeta,
        sdk: Int,
        installed: InstalledApplication? = null,
    ): VerificationReport {
        val report = ApkSigningService.verify(output, idsig)
        if (!report.verified) return report
        val profile = identity.migration ?: return report
        val pq = profile.postQuantum
        if (pq != null) {
            require(report.v32 && report.schemeSigners.singleOrNull { it.scheme == "v3.2 classical" }
                ?.signer?.fingerprintSha256 == identity.fingerprintSha256 &&
                report.signers.singleOrNull()?.fingerprintSha256 == pq.fingerprint &&
                report.hybridClassicalLineage?.let { SigningMigration.describe(it, requireNotNull(report.lineage)) } == profile) {
                "The output does not verify with both hybrid signers and the selected lineage"
            }
        } else {
            require(report.v31 && report.signers.singleOrNull()?.fingerprintSha256 == identity.fingerprintSha256) {
                "The output is missing the selected v3.1 signer"
            }
        }
        if (installed != null) {
            val current = ApkSigningService.verify(output, null, sdk, sdk)
            val existing = installed.certificates?.singleCurrent
            val expected = expectedSigner(identity, sdk)
            require(current.verified && current.signers.singleOrNull()?.fingerprintSha256 == expected) {
                "The output does not verify with the selected signer on this Android version"
            }
            if (existing != expected) {
                require(current.lineage?.let { lineage ->
                    lineage.certificatesInLineage.any {
                        KeyMaterial.fingerprintSha256(it) == existing &&
                            lineage.getSignerCapabilities(it).hasInstalledData()
                    }
                } == true) { "The selected profile does not grant installed-data capability to the installed signer" }
            }
        }
        return report
    }

    fun expectedSigner(identity: IdentityMeta, sdk: Int): String {
        val profile = identity.migration ?: return identity.fingerprintSha256
        return when {
            profile.postQuantum != null && sdk >= SigningMigration.HYBRID_SDK -> profile.postQuantum.fingerprint
            profile.postQuantum != null && sdk >= SigningMigration.CLASSICAL_SDK -> profile.fallbackFingerprint
            sdk < SigningMigration.CLASSICAL_SDK -> profile.rootFingerprint
            else -> identity.fingerprintSha256
        }
    }

    fun isSelfUpdateIdentity(identity: IdentityMeta, identities: List<IdentityMeta>, packageName: String, current: String?): Boolean {
        val own = identities.filter { it.label.equals("selfupdate", ignoreCase = true) ||
            it.alias.equals("selfupdate", ignoreCase = true) }
            .map { it.fingerprintSha256 }.toSet() + listOfNotNull(current)
        return packageName in identity.packages || identity.fingerprintSha256 in own ||
            identity.migration?.postQuantum?.fingerprint in own ||
            identity.migration?.history?.any { it.fingerprint in own } == true
    }
}
