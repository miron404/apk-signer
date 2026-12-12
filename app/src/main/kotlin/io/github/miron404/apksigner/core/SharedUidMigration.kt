package io.github.miron404.apksigner.core

/** Separate from bulk rotation. Package visibility provides evidence for this Android profile. */
internal object SharedUidMigration {
    fun singleVisiblePackage(app: InstalledApplication): Boolean =
        !app.sharedUserId.isNullOrBlank() && !app.requiresSplits &&
            app.visibleUidPackages == setOf(app.packageName)

    fun canRotate(app: InstalledApplication, source: IdentityMeta, sdk: Int): Boolean =
        sdk >= SigningMigration.HYBRID_SDK && singleVisiblePackage(app) &&
            source.migration == null && app.certificates?.matchesSource(source) == true

    fun matchesPackage(identity: IdentityMeta, packageName: String?, sharedUserId: String?): Boolean =
        identity.sharedUidScope != null && identity.sharedUidScope == sharedUserId &&
            identity.packages.singleOrNull() == packageName && packageName != null

    fun validateProfile(identity: IdentityMeta) {
        val scope = identity.sharedUidScope ?: return
        val profile = requireNotNull(identity.migration) { "Shared UID requires a signing lineage" }
        val pq = requireNotNull(profile.postQuantum) { "Shared UID requires a hybrid signer" }
        require(scope.isNotBlank() && scope.length <= 255 && identity.packages.size == 1 &&
            identity.keyOwnerId == null && profile.history.size == 2) {
            "Invalid package scope for a shared UID signing profile"
        }
        val original = profile.history.first()
        val active = listOf(profile.history.last(), pq)
        require(original.installedData && original.permission && !original.sharedUid && !original.rollback &&
            active.all { it.installedData && it.permission && it.sharedUid && !it.rollback }) {
            "Invalid package scope or capabilities for a shared UID signing profile"
        }
    }

    fun validateUpdate(
        apk: ApkCertificateEvidence,
        installed: InstalledApplication,
        identity: IdentityMeta,
        identities: List<IdentityMeta>,
        sdk: Int,
    ) {
        validateProfile(identity)
        SigningProfiles.assertStandalone(apk.info)
        require(sdk >= SigningMigration.HYBRID_SDK) { "Shared UID rotation requires Android 17 or later" }
        require(singleVisiblePackage(installed)) { "Verify one visible package in this shared UID in the current Android profile" }
        require(matchesPackage(identity, installed.packageName, installed.sharedUserId) &&
            matchesPackage(identity, apk.info.packageName, apk.info.sharedUserId)) {
            "Select the dedicated signing profile for this package and shared UID"
        }
        require(apk.info.versionCode > installed.versionCode) { "APK version code must exceed the installed version" }
        val status = SigningProfiles.status(installed, identity, sdk)
        require(status == MigrationStatus.UpdateRequired || status == MigrationStatus.Completed) {
            "The installed signing certificate and history do not match this profile"
        }
        require(SigningProfiles.candidates(apk, identities).any { it.id == identity.id }) {
            "The APK signature does not match the source signer or the dedicated hybrid profile"
        }
    }
}
