package io.github.miron404.apksigner.core

import com.android.apksig.ApkSigner
import com.android.apksig.ApkVerifier
import com.android.apksig.KeyConfig
import com.android.apksig.SigningCertificateLineage
import com.android.apksig.apk.ApkUtils
import com.android.apksig.internal.apk.AndroidBinXmlParser
import java.nio.ByteBuffer
import com.android.apksig.util.DataSources
import java.io.File
import java.io.RandomAccessFile
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

/** What the APK says about itself, read straight from its binary manifest. */
data class ApkInfo(
    val packageName: String?,
    val minSdkVersion: Int,
    val versionCode: Long,
    val debuggable: Boolean,
    val requiresSplits: Boolean = false,
    val sharedUserId: String? = null,
    val permissionDeclarations: Set<ApkPermissionDeclaration> = emptySet(),
    val hasUpgradeKeySet: Boolean = false,
)

data class ApkPermissionDeclaration(val name: String, val isGroup: Boolean)

data class SignOptions(
    val schemes: SignatureSchemes,
    /** Re-align uncompressed entries instead of preserving the input's layout. */
    val realign: Boolean = true,
    val minSdkOverride: Int? = null,
)

data class SignerSummary(
    val subject: String,
    val fingerprintSha256: String,
)

data class SchemeSignerReport(
    val scheme: String,
    val signer: SignerSummary?,
    val minSdk: Int? = null,
    val maxSdk: Int? = null,
    val targetsDevelopmentRelease: Boolean = false,
    val errors: List<String>,
    val warnings: List<String>,
)

data class VerificationReport(
    val verified: Boolean,
    val v1: Boolean,
    val v2: Boolean,
    val v3: Boolean,
    val v4: Boolean,
    val signers: List<SignerSummary>,
    val errors: List<String>,
    val warnings: List<String>,
    val v31: Boolean = false,
    val v32: Boolean = false,
    val schemeSigners: List<SchemeSignerReport> = emptyList(),
    val lineage: SigningCertificateLineage? = null,
    val hybridClassicalLineage: SigningCertificateLineage? = null,
    val unsigned: Boolean = false,
)

object ApkSigningService {

    const val MAX_APK_BYTES = 1024L * 1024 * 1024
    private const val MAX_CENTRAL_DIRECTORY_BYTES = 16L * 1024 * 1024
    private const val MAX_MANIFEST_BYTES = 8L * 1024 * 1024
    private const val MAX_EXPANDED_BYTES = 4L * MAX_APK_BYTES

    /** Alignment for uncompressed native libraries; 16 KB is required by recent Android releases. */
    private const val LIBRARY_PAGE_ALIGNMENT = 16384

    fun inspect(apk: File): ApkInfo = RandomAccessFile(apk, "r").use { file ->
        require(file.length() in 1..MAX_APK_BYTES) { "APK exceeds the supported file size" }
        val source = DataSources.asDataSource(file)
        val sections = ApkUtils.findZipSections(source)
        require(sections.zipCentralDirectorySizeBytes <= MAX_CENTRAL_DIRECTORY_BYTES) {
            "APK central directory is too large"
        }
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            val names = HashSet<String>()
            var expanded = 0L
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                require(names.add(entry.name)) { "APK contains a duplicate ZIP entry" }
                require(entry.size in 0..MAX_APK_BYTES && entry.size <= MAX_EXPANDED_BYTES - expanded) {
                    "APK expanded content exceeds the size limit"
                }
                expanded += entry.size
                if (entry.name == "AndroidManifest.xml") {
                    require(entry.size in 1..MAX_MANIFEST_BYTES) { "Manifest exceeds the size limit" }
                }
            }
        }
        val manifest = ApkUtils.getAndroidManifest(source)
        fun buffer() = manifest.duplicate()
        val (requiresSplits, sharedUserId, declarations, hasUpgradeKeySet) = inspectManifest(buffer())
        val targetSdk by lazy { ApkUtils.getTargetSdkVersionFromBinaryAndroidManifest(buffer()) }
        val checkedDeclarations = declarations.filterTo(mutableSetOf()) {
            !it.isGroup || targetSdk >= 31
        }
        ApkInfo(
            packageName = requireNotNull(ApkUtils.getPackageNameFromBinaryAndroidManifest(buffer())) {
                "APK manifest has no package name"
            },
            minSdkVersion = ApkUtils.getMinSdkVersionFromBinaryAndroidManifest(buffer()).coerceAtLeast(1),
            versionCode = ApkUtils.getLongVersionCodeFromBinaryAndroidManifest(buffer()),
            debuggable = ApkUtils.getDebuggableFromBinaryAndroidManifest(buffer()),
            requiresSplits = requiresSplits,
            sharedUserId = sharedUserId,
            permissionDeclarations = checkedDeclarations,
            hasUpgradeKeySet = hasUpgradeKeySet,
        )
    }

    private data class ManifestDetails(
        val requiresSplits: Boolean,
        val sharedUserId: String?,
        val declarations: Set<ApkPermissionDeclaration>,
        val hasUpgradeKeySet: Boolean,
    )

    private fun inspectManifest(manifest: ByteBuffer): ManifestDetails {
        val parser = AndroidBinXmlParser(manifest)
        val android = "http://schemas.android.com/apk/res/android"
        var requiresSplits = false
        var sharedUserId: String? = null
        var hasUpgradeKeySet = false
        val declarations = mutableSetOf<ApkPermissionDeclaration>()
        while (parser.next() != AndroidBinXmlParser.EVENT_END_DOCUMENT) {
            if (parser.eventType != AndroidBinXmlParser.EVENT_START_ELEMENT) continue
            if (parser.name == "uses-split" && parser.depth == 2) requiresSplits = true
            if (parser.name == "upgrade-key-set" && parser.depth == 3) hasUpgradeKeySet = true
            for (index in 0 until parser.attributeCount) {
                val name = parser.getAttributeName(index)
                val namespace = parser.getAttributeNamespace(index)
                if (name !in setOf("split", "sharedUserId", "isSplitRequired", "requiredSplitTypes", "name")) continue
                val value = parser.getAttributeStringValue(index)
                if (parser.depth == 1 && parser.name == "manifest") {
                    if (namespace.isEmpty() && name == "split" && value.isNotEmpty()) requiresSplits = true
                    if (namespace == android && name == "sharedUserId") sharedUserId = value
                }
                if (parser.name == "manifest" || parser.name == "application") {
                    if (namespace == android && (name == "isSplitRequired" || name == "requiredSplitTypes") &&
                        value !in listOf("", "false", "0")
                    ) requiresSplits = true
                }
                if (parser.depth == 3 && parser.name == "meta-data" && namespace == android &&
                    name == "name" && value == "com.android.vending.splits.required"
                ) requiresSplits = true
                if (parser.depth == 2 && namespace == android && name == "name" && value.isNotBlank() &&
                    (parser.name == "permission" || parser.name == "permission-group")
                ) declarations.add(ApkPermissionDeclaration(value, parser.name == "permission-group"))
            }
        }
        return ManifestDetails(requiresSplits, sharedUserId, declarations, hasUpgradeKeySet)
    }

    /**
     * Signs [input] into [output]. The private key is only materialised for the duration of the
     * call and the caller is expected to close the [UnlockedIdentity] afterwards.
     */
    fun sign(
        identity: UnlockedIdentity,
        input: File,
        output: File,
        v4Output: File?,
        options: SignOptions,
        root: UnlockedIdentity? = null,
        fallback: UnlockedIdentity? = null,
    ) {
        ApksigCertificates.install()
        require(options.schemes.v1 || options.schemes.v2 || options.schemes.v3) {
            "Select at least one APK signature scheme"
        }

        val minSdk = options.minSdkOverride ?: inspect(input).minSdkVersion
        require(minSdk > 0)
        require(!options.schemes.v4 || v4Output != null) { "Select a destination for the v4 signature" }
        val profile = identity.meta.migration
        val migration = identity.migration
        require((profile == null) == (migration == null)) { "Missing signing migration data" }
        require(profile?.postQuantum == null || !options.schemes.v4) {
            "v4 incremental signing is disabled for hybrid APKs"
        }
        val active = identity.signer()
        val signerConfigs = if (profile == null) {
            listOf(active.build())
        } else {
            require(options.schemes.v3) { "Signing migration requires v3 and v3.1" }
            requireNotNull(root) { "The original signing identity is needed for compatibility" }
            require(root.meta.migration == null) { "The original signing key must be a classical baseline" }
            val rootConfig = root.signer(profile.rootFingerprint).build()
            when {
                profile.postQuantum == null -> listOf(rootConfig, active.build())
                profile.rootFingerprint == profile.fallbackFingerprint -> listOf(rootConfig)
                else -> listOf(rootConfig, requireNotNull(fallback) {
                    "The latest classical signing identity is missing"
                }.signer(profile.fallbackFingerprint).build())
            }
        }

        val builder = ApkSigner.Builder(signerConfigs)
            .setInputApk(input)
            .setOutputApk(output)
            .setMinSdkVersion(minSdk)
            .setV1SigningEnabled(options.schemes.v1)
            .setV2SigningEnabled(options.schemes.v2)
            .setV3SigningEnabled(options.schemes.v3)
            .setV4SigningEnabled(options.schemes.v4)
            .setAlignmentPreserved(!options.realign)
            .setLibraryPageAlignmentBytes(LIBRARY_PAGE_ALIGNMENT)
            .setCreatedBy("APK Signer")

        if (options.schemes.v4 && v4Output != null) builder.setV4SignatureOutputFile(v4Output)
        if (profile != null && migration != null) {
            val classical = SigningMigration.read(migration.lineage)
            val pq = migration.pqLineage?.let(SigningMigration::read)
            require(SigningMigration.describe(classical, pq) == profile)
            SigningMigration.assertCertificate(classical.certificatesInLineage.last(), identity.meta.fingerprintSha256)
            builder.setMinSdkVersionForRotation(SigningMigration.CLASSICAL_SDK)
            if (pq == null) {
                builder.setSigningCertificateLineage(classical)
            } else {
                if (profile.rootFingerprint != profile.fallbackFingerprint) {
                    val fallbackLineage = classical.getSubLineage(classical.certificatesInLineage[classical.size() - 2])
                    requireNotNull(fallback?.migration)
                    require(SigningMigration.describe(fallbackLineage) == fallback.meta.migration) {
                        "Classical fallback does not match the hybrid ancestry"
                    }
                    builder.setSigningCertificateLineage(fallbackLineage)
                }
                val pqConfig = identity.signer(
                    fingerprint = requireNotNull(profile.postQuantum).fingerprint,
                    encoded = requireNotNull(migration.pqPkcs12),
                    postQuantum = true,
                )
                val hybrid = ApkSigner.HybridSignerConfig.Builder()
                    .setClassicalSignerConfig(active.setLineageForMinSdkVersion(classical, SigningMigration.HYBRID_SDK).build())
                    .setPqcSignerConfig(pqConfig.setLineageForMinSdkVersion(pq, SigningMigration.HYBRID_SDK).build())
                    .setMinSdkVersion(SigningMigration.HYBRID_SDK)
                    .build()
                builder.setHybridSignerConfig(hybrid)
            }
        }

        builder.build().sign()
    }

    fun verify(
        apk: File,
        v4Signature: File?,
        minSdkOverride: Int? = null,
        maxSdk: Int? = null,
    ): VerificationReport {
        val info = inspect(apk)
        ApksigCertificates.install()
        val builder = ApkVerifier.Builder(apk)
            .setMinCheckedPlatformVersion(minSdkOverride ?: info.minSdkVersion)
        maxSdk?.let(builder::setMaxCheckedPlatformVersion)
        if (v4Signature != null) {
            require(v4Signature.isFile) { "The v4 signature file is missing" }
            builder.setV4SignatureFile(v4Signature)
        }

        val result = builder.build().verify()
        val hybridSigner = result.v32SchemeSigner?.pqcSignerInfo?.takeIf {
            result.isVerified && result.isVerifiedUsingV32Scheme
        }
        // The SDK's aggregate signers list still describes the classical fallback.
        val effectiveSigners = if (hybridSigner != null) listOf(hybridSigner.certificate) else result.signerCertificates
        val signerReports = buildList {
            result.v1SchemeSigners.forEach {
                add(signerReport("v1", it.certificate, it.errors, it.warnings))
            }
            result.v2SchemeSigners.forEach {
                add(signerReport("v2", it.certificate, it.errors, it.warnings))
            }
            result.v3SchemeSigners.forEach { add(it.report("v3.0")) }
            result.v31SchemeSigners.forEach { add(it.report("v3.1")) }
            result.v32SchemeSigner?.let { hybrid ->
                hybrid.classicalSignerInfo?.let { add(it.report("v3.2 classical")) }
                hybrid.pqcSignerInfo?.let { add(it.report("v3.2 ML-DSA")) }
            }
            result.v4SchemeSigners.forEach {
                add(signerReport("v4", it.certificate, it.errors, it.warnings))
            }
        }
        return VerificationReport(
            verified = result.isVerified,
            v1 = result.isVerifiedUsingV1Scheme,
            v2 = result.isVerifiedUsingV2Scheme,
            v3 = result.isVerifiedUsingV3Scheme,
            v4 = result.isVerifiedUsingV4Scheme,
            signers = effectiveSigners.map { it.summarise() },
            errors = result.allErrors.map { it.toString() },
            warnings = result.warnings.map { it.toString() },
            v31 = result.isVerifiedUsingV31Scheme,
            v32 = result.isVerifiedUsingV32Scheme,
            schemeSigners = signerReports,
            lineage = hybridSigner?.signingCertificateLineage ?: result.signingCertificateLineage,
            hybridClassicalLineage = result.v32SchemeSigner?.classicalSignerInfo?.signingCertificateLineage,
            unsigned = !result.isVerified && v4Signature == null && result.allErrors.isNotEmpty() &&
                result.allErrors.all {
                    it.issue == ApkVerifier.Issue.JAR_SIG_NO_SIGNATURES ||
                        it.issue == ApkVerifier.Issue.JAR_SIG_NO_MANIFEST
                } && !hasSignatureContainer(apk),
        )
    }

    private fun hasSignatureContainer(apk: File): Boolean {
        RandomAccessFile(apk, "r").use { file ->
            val source = DataSources.asDataSource(file)
            val sections = ApkUtils.findZipSections(source)
            try {
                ApkUtils.findApkSigningBlock(source, sections)
                return true
            } catch (_: com.android.apksig.apk.ApkSigningBlockNotFoundException) {
                // v1 signatures are ZIP entries and have no APK Signing Block.
            }
        }
        return ZipFile(apk).use { zip ->
            zip.entries().asSequence().any {
                val name = it.name.uppercase(java.util.Locale.ROOT)
                name == "STAMP-CERT-SHA256" || name.startsWith("META-INF/") && name.substringAfter("META-INF/").let { entry ->
                    '/' !in entry && (entry.startsWith("SIG-") ||
                        listOf(".SF", ".RSA", ".DSA", ".EC").any(entry::endsWith))
                }
            }
        }
    }

    private fun UnlockedIdentity.signer(
        fingerprint: String = meta.fingerprintSha256,
        encoded: ByteArray = pkcs12,
        postQuantum: Boolean = false,
    ): ApkSigner.SignerConfig.Builder {
        val material = KeyMaterial.readPkcs12(encoded, keystorePassword, meta.alias)
        SigningMigration.assertCertificate(material.chain.first(), fingerprint)
        val privateKey = KeyMaterial.apkSigningPrivateKey(material.privateKey)
        KeyMaterial.requireMatchingKey(privateKey, material.chain.first(), postQuantum)
        val chain = if (postQuantum) material.chain.map(ApksigCertificates::normalise) else material.chain
        return ApkSigner.SignerConfig.Builder(meta.alias, KeyConfig.Jca(privateKey), chain)
    }

    private fun ApkVerifier.Result.V3SchemeSignerInfo.report(scheme: String) =
        signerReport(scheme, certificate, errors, warnings, minSdkVersion, maxSdkVersion, signerTargetsDevRelease)

    private fun signerReport(
        scheme: String,
        certificate: X509Certificate?,
        errors: List<ApkVerifier.IssueWithParams>,
        warnings: List<ApkVerifier.IssueWithParams>,
        minSdk: Int? = null,
        maxSdk: Int? = null,
        targetsDevelopmentRelease: Boolean = false,
    ) = SchemeSignerReport(
        scheme = scheme,
        signer = certificate?.summarise(),
        minSdk = minSdk,
        maxSdk = maxSdk,
        targetsDevelopmentRelease = targetsDevelopmentRelease,
        errors = errors.map { it.toString() },
        warnings = warnings.map { it.toString() },
    )

    private fun X509Certificate.summarise() = SignerSummary(
        subject = subjectX500Principal.name,
        fingerprintSha256 = KeyMaterial.fingerprintSha256(this),
    )
}
