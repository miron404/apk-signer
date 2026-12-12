package io.github.miron404.apksigner.core

import com.android.apksig.KeyConfig
import com.android.apksig.SigningCertificateLineage
import kotlinx.serialization.Serializable
import java.security.cert.X509Certificate

@Serializable
data class HistoryCertificate(
    val fingerprint: String,
    val algorithm: String,
    val keySize: Int,
    val notAfter: Long,
    val installedData: Boolean,
    val sharedUid: Boolean,
    val permission: Boolean,
    val rollback: Boolean,
    val auth: Boolean,
)

@Serializable
data class MigrationProfile(
    val history: List<HistoryCertificate>,
    val postQuantum: HistoryCertificate? = null,
) {
    val minimumSdk: Int get() = if (postQuantum == null) SigningMigration.CLASSICAL_SDK else SigningMigration.HYBRID_SDK
    val rootFingerprint: String get() = history.first().fingerprint
    val fallbackFingerprint: String get() = history[history.lastIndex - 1].fingerprint

    fun extends(source: IdentityMeta): Boolean =
        if (source.migration == null) history.size == 2 && rootFingerprint == source.fingerprintSha256
        else source.migration.postQuantum == null && history.dropLast(1) == source.migration.history
}

internal fun List<IdentityMeta>.hasFallbackFor(profile: MigrationProfile): Boolean =
    any { it.migration == null && it.fingerprintSha256 == profile.rootFingerprint } &&
        (profile.postQuantum == null || profile.rootFingerprint == profile.fallbackFingerprint ||
            any { it.fingerprintSha256 == profile.fallbackFingerprint &&
                it.migration?.postQuantum == null && it.migration?.history == profile.history.dropLast(1) })


class MigrationMaterial(
    val lineage: ByteArray,
    val pqLineage: ByteArray? = null,
    val pqPkcs12: ByteArray? = null,
) : AutoCloseable {
    override fun close() {
        pqPkcs12?.wipe()
    }
}

object SigningMigration {
    const val CLASSICAL_SDK = 33
    const val HYBRID_SDK = 37
    const val MAX_LINEAGE_BYTES = 256 * 1024
    private const val MAX_GENERATIONS = 32

    private fun capabilities(permissions: Boolean, sharedUid: Boolean = false) =
        SigningCertificateLineage.SignerCapabilities.Builder(0)
        .setInstalledData(true)
        .setAuth(true)
        .setPermission(permissions)
        .setSharedUid(sharedUid)
        .build()

    fun extend(
        previous: LoadedKeyMaterial,
        successor: LoadedKeyMaterial,
        priorLineage: ByteArray?,
        sharedUidRotation: Boolean = false,
    ): ByteArray {
        require(!sharedUidRotation || priorLineage == null) { "Shared UID rotation requires the original signer" }
        KeyMaterial.requireMatchingKey(previous.privateKey, previous.chain.first())
        val parent = previous.lineageSigner()
        val child = successor.lineageSigner()
        val sourceCapabilities = capabilities(permissions = sharedUidRotation)
        val lineage = if (priorLineage == null) {
            // Android's hybrid capability check also checks the active classical certificate.
            // Both active signers keep the permission and UID capabilities needed for the same pair.
            SigningCertificateLineage.Builder(parent, child)
                .setOriginalCapabilities(sourceCapabilities)
                .setNewCapabilities(capabilities(permissions = sharedUidRotation, sharedUid = sharedUidRotation))
                .build()
        } else {
            read(priorLineage).spawnDescendant(parent, child, sourceCapabilities)
        }
        return lineage.bytes
    }

    fun read(bytes: ByteArray): SigningCertificateLineage {
        require(bytes.size in 1..MAX_LINEAGE_BYTES) { "Invalid signing lineage size" }
        ApksigCertificates.install()
        val lineage = SigningCertificateLineage.readFromBytes(bytes)
        require(lineage.size() in 2..MAX_GENERATIONS) { "Expected a signing lineage with 2–32 certificates" }
        require(bytes.contentEquals(lineage.bytes)) { "Invalid or non-canonical lineage encoding" }
        val certificates = lineage.certificatesInLineage
        require(certificates.map { sha256(it.publicKey.encoded).toHex() }.distinct().size == certificates.size) {
            "Every signing generation must use a distinct key"
        }
        for (certificate in certificates) {
            val flags = lineage.getSignerCapabilities(certificate)
            require(!flags.hasRollback()) { "Lineages that grant rollback are unsupported" }
            require(flags.hasInstalledData()) { "Lineage must preserve installed app data" }
        }
        return lineage
    }

    fun describe(
        classical: SigningCertificateLineage,
        pq: SigningCertificateLineage? = null,
    ): MigrationProfile {
        val history = classical.history()
        require(history.all { it.algorithm in setOf("RSA", "EC", "DSA") }) {
            "Classical lineage requires RSA, ECDSA or DSA certificates"
        }
        val pqHistory = pq?.history()
        if (pqHistory != null) {
            require(history.dropLast(1) == pqHistory.dropLast(1)) {
                "Hybrid signers must have identical signing ancestry and capabilities"
            }
            require(pqHistory.last().algorithm in KeyAlgorithm.hybridParameters.map { it.label }) {
                "Hybrid lineage requires ML-DSA-65 or ML-DSA-87"
            }
        }
        return MigrationProfile(history, pqHistory?.last())
    }

    fun matchesFingerprint(entered: String, expected: String): Boolean =
        entered.trim().replace(":", "").equals(expected.replace(":", ""), ignoreCase = true)

    fun assertCertificate(certificate: X509Certificate, expectedFingerprint: String) {
        require(KeyMaterial.fingerprintSha256(certificate) == expectedFingerprint) {
            "The certificate does not match the selected signing identity"
        }
    }

    private fun SigningCertificateLineage.history(): List<HistoryCertificate> = certificatesInLineage.map { cert ->
        val flags = getSignerCapabilities(cert)
        val (algorithm, keySize) = KeyMaterial.describeKey(cert.publicKey)
        HistoryCertificate(
            KeyMaterial.fingerprintSha256(cert), algorithm, keySize, cert.notAfter.time,
            flags.hasInstalledData(), flags.hasSharedUid(), flags.hasPermission(), flags.hasRollback(), flags.hasAuth(),
        )
    }

    private fun LoadedKeyMaterial.lineageSigner() =
        SigningCertificateLineage.SignerConfig.Builder(KeyConfig.Jca(privateKey), chain.first()).build()
}
