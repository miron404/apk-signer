package io.github.miron404.apksigner.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.UUID

/** Payload sealed inside an identity envelope: exactly the keystore and the password that opens it. */
@Serializable
private data class SealedIdentity(
    val keystorePassword: String,
    val pkcs12: String,
    val migration: StoredMigration? = null,
    val keyOwnerId: String? = null,
    val packages: Set<String> = emptySet(),
    val sharedUidScope: String? = null,
)

@Serializable
internal data class StoredMigration(
    val lineage: String,
    val pqLineage: String? = null,
    val pqPkcs12: String? = null,
) {
    fun decode() = MigrationMaterial(
        Base64.getDecoder().decode(lineage),
        pqLineage?.let(Base64.getDecoder()::decode),
        pqPkcs12?.let(Base64.getDecoder()::decode),
    )
}

internal fun MigrationMaterial.encode() = StoredMigration(
    Base64.getEncoder().encodeToString(lineage),
    pqLineage?.let(Base64.getEncoder()::encodeToString),
    pqPkcs12?.let(Base64.getEncoder()::encodeToString),
)

/** Everything needed to re-create an identity elsewhere. Used by backup and by restore. */
class PortableIdentity(
    val meta: IdentityMeta,
    val keystorePassword: CharArray,
    val pkcs12: ByteArray,
    val migration: MigrationMaterial? = null,
) : AutoCloseable {
    override fun close() {
        keystorePassword.wipe()
        pkcs12.wipe()
        migration?.close()
    }
}

class VaultLockedException(message: String) : Exception(message)

/**
 * The subset of [MasterKey] the vault depends on.
 *
 * Split out so the staging-and-commit logic below can be exercised on a plain JVM, where
 * AndroidKeyStore does not exist.
 */
interface MasterKeyStore {
    fun state(alias: String): MasterKeyState
    fun exists(alias: String): Boolean
    fun create(alias: String, policy: AuthPolicy): Boolean
    fun wrapper(alias: String, policy: AuthPolicy): KeyWrapper
    fun delete(alias: String)
    fun deleteOrphans(keep: Set<String>)
    fun newAlias(): String
}

/** The subset of [AppSettings] the vault depends on. */
interface VaultSettings {
    var masterKeyAlias: String?
    var pendingMasterKeyAlias: String?
    var desiredPolicy: AuthPolicy
}

/**
 * Stores signing identities on disk.
 *
 * Metadata is cleartext so the list screen works without authentication; it only repeats what is
 * public in every signed APK. The private key and its randomly generated keystore password live in
 * an [Envelope] sealed by the hardware master key, so reading them always costs an authentication.
 */
class Vault(
    root: File,
    private val masterKey: MasterKeyStore,
    private val settings: VaultSettings,
) {
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = false }
    private val root = root.apply { mkdirs() }
    private val mutations = Mutex()

    @Serializable
    private data class Record(val version: Int, val meta: IdentityMeta, val envelope: String)


    /** Resumes an interrupted rekey and clears stray state. Safe to call repeatedly. */
    fun repair() {
        val pending = settings.pendingMasterKeyAlias
        if (pending != null) {
            if (!masterKey.exists(pending)) throw VaultLockedException("Pending vault key is missing")
            root.listFiles { file -> file.name.endsWith(STAGED_SUFFIX) }?.forEach { staged ->
                val target = File(root, staged.name.removeSuffix(STAGED_SUFFIX))
                // No copying fallback: a half-copied blob is unreadable under either key. Left
                // staged, the swap is simply tried again on the next start.
                if (!staged.renameTo(target)) throw IOException("Could not swap in ${staged.name}")
            }
            // Each step has to be on disk before the next one depends on it: the swapped blobs
            // before the settings stop naming the old key, and the settings before that key is
            // deleted. Out of order, a power cut leaves blobs no remaining key can open.
            root.syncDirectory()
            val previous = settings.masterKeyAlias
            settings.masterKeyAlias = pending
            settings.pendingMasterKeyAlias = null
            if (previous != null && previous != pending) masterKey.delete(previous)
        } else {
            // A rekey that never reached its commit point: discard the half-written copies.
            root.listFiles { file -> file.name.endsWith(STAGED_SUFFIX) }?.forEach { it.delete() }
        }
        // With no alias recorded there is nothing to tell an orphan from the key the vault is
        // sealed with, and deleting cannot be undone, so every key is kept.
        settings.masterKeyAlias?.let { alias -> masterKey.deleteOrphans(setOf(alias)) }
    }

    fun state(): MasterKeyState {
        val alias = settings.masterKeyAlias
            ?: return MasterKeyState(false, false, settings.desiredPolicy)
        return masterKey.state(alias)
    }

    /** Creates the master key on first use. Returns whether it landed in the secure element. */
    suspend fun ensureMasterKey(): Boolean = mutations.withLock {
        repair()
        val existing = settings.masterKeyAlias
        if (existing != null && masterKey.exists(existing)) return@withLock masterKey.state(existing).strongBoxBacked
        if (root.listFiles { file -> file.name.endsWith(KEY_SUFFIX) }.orEmpty().isNotEmpty()) {
            throw VaultLockedException("The master key is missing. Restore a backup in a separate installation.")
        }
        val alias = masterKey.newAlias()
        val strongBox = masterKey.create(alias, settings.desiredPolicy)
        settings.masterKeyAlias = alias
        masterKey.deleteOrphans(setOf(alias))
        strongBox
    }

    fun list(strict: Boolean = false): List<IdentityMeta> =
        root.listFiles { file -> file.name.endsWith(KEY_SUFFIX) }
            .orEmpty()
            .mapNotNull { file ->
                runCatching { readMeta(file.name.removeSuffix(KEY_SUFFIX)) }.getOrElse {
                    if (strict) throw VaultLockedException("Vault has an unreadable identity. Backup cancelled.")
                    null
                }
            }
            .sortedBy { it.label.lowercase() }

    private fun readMeta(id: String): IdentityMeta {
        val file = keyFile(id)
        val record = file.inputStream().use { stream ->
            if (stream.readNBytes(RECORD_MAGIC.size).contentEquals(RECORD_MAGIC)) {
                decodeRecord(stream.readNBytes(MAX_KEY_FILE + 1), id)
            } else null
        }
        val meta = record?.meta ?: json.decodeFromString<IdentityMeta>(File(root, id + META_SUFFIX).readText())
        require(meta.id == id)
        return meta
    }

    private fun keyFile(id: String): File {
        require(UUID.fromString(id).toString() == id) { "Invalid vault identity ID" }
        return File(root, id + KEY_SUFFIX)
    }

    private fun decodeRecord(bytes: ByteArray, id: String): Record {
        require(bytes.size <= MAX_KEY_FILE) { "Vault record is too large" }
        val record = json.decodeFromString<Record>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(record.version in 1..2 && record.meta.id == id && record.meta.migration != null &&
            (record.version == 2 || (record.meta.keyOwnerId == null && record.meta.packages.isEmpty() &&
                record.meta.sharedUidScope == null))) {
            "Unsupported vault record"
        }
        return record
    }

    private fun persistEnvelope(file: File, meta: IdentityMeta?, envelope: ByteArray) {
        if (meta?.migration == null) {
            file.writeBytesAtomically(envelope)
        } else {
            val version = if (meta.keyOwnerId == null && meta.packages.isEmpty()) 1 else 2
            val record = Record(version, meta, Base64.getEncoder().encodeToString(envelope))
            val encoded = json.encodeToString(record).toByteArray(Charsets.UTF_8)
            require(encoded.size <= MAX_KEY_FILE) { "Vault record is too large" }
            file.writeBytesAtomically(RECORD_MAGIC + encoded)
        }
    }

    private fun decodeKeyFile(file: File, id: String): Pair<ByteArray, IdentityMeta?> =
        file.inputStream().use { stream ->
            val prefix = stream.readNBytes(RECORD_MAGIC.size)
            val contents = stream.readNBytes(MAX_KEY_FILE + 1)
            require(contents.size <= MAX_KEY_FILE) { "Vault record is too large" }
            if (!prefix.contentEquals(RECORD_MAGIC)) return prefix + contents to null
            val record = decodeRecord(contents, id)
            Base64.getDecoder().decode(record.envelope) to record.meta
        }

    suspend fun create(request: NewIdentityRequest): IdentityMeta = mutations.withLock { createClassical(request) }

    private suspend fun createClassical(request: NewIdentityRequest): IdentityMeta = withContext(Dispatchers.Default) {
        require(!request.algorithm.postQuantum) { "ML-DSA requires a hybrid signing identity" }
        val material = KeyMaterial.generate(request)
        val password = KeyMaterial.randomKeystorePassword()
        try {
            val alias = request.alias.ifBlank { UNKNOWN }
            val pkcs12 = KeyMaterial.writePkcs12(
                alias = alias,
                privateKey = material.keyPair.private,
                certificate = material.certificate,
                password = password,
            )
            val meta = metaFor(
                label = request.label.ifBlank { request.dn.withDefaults().commonName },
                alias = alias,
                certificate = material.certificate,
            )
            try {
                store(meta, password, pkcs12)
                meta
            } finally {
                pkcs12.wipe()
            }
        } finally {
            password.wipe()
        }
    }

    /**
     * Adopts a key from a keystore the user created elsewhere.
     *
     * The original file's protection is not carried over: the key is rewritten into this app's own
     * PKCS#12 under a fresh 256-bit random password and sealed by the hardware master key, which is
     * an upgrade over what a JKS or a passphrase-protected PKCS#12 offered. Metadata is read from
     * the certificate rather than asked for, because the certificate is what signatures prove.
     *
     * Returns null when an identity with the same certificate is already present.
     */
    suspend fun importKeystore(entry: KeystoreEntry): IdentityMeta? = mutations.withLock {
        val certificate = entry.certificate
        val fingerprint = KeyMaterial.fingerprintSha256(certificate)
        if (list().any { it.fingerprintSha256 == fingerprint }) return@withLock null

        val password = KeyMaterial.randomKeystorePassword()
        try {
            val alias = entry.alias.ifBlank { UNKNOWN }
            val pkcs12 = withContext(Dispatchers.Default) {
                KeyMaterial.requireMatchingKey(entry.privateKey, certificate)
                KeyMaterial.writePkcs12(alias, entry.privateKey, certificate, password)
            }
            val meta = metaFor(label = alias, alias = alias, certificate = certificate)
            try {
                store(meta, password, pkcs12)
            } finally {
                pkcs12.wipe()
            }
            meta
        } finally {
            password.wipe()
        }
    }

    /** Everything in the metadata is derived from the certificate, which is the authoritative copy. */
    private fun metaFor(label: String, alias: String, certificate: X509Certificate): IdentityMeta {
        val (algorithm, keySize) = KeyMaterial.describeKey(certificate.publicKey)
        return IdentityMeta(
            id = UUID.randomUUID().toString(),
            label = label,
            alias = alias,
            dn = KeyMaterial.subjectOf(certificate),
            algorithm = algorithm,
            keySize = keySize,
            signatureAlgorithm = certificate.sigAlgName,
            serialNumberHex = certificate.serialNumber.toString(16).uppercase(),
            createdAt = System.currentTimeMillis(),
            notBefore = certificate.notBefore.time,
            notAfter = certificate.notAfter.time,
            certificatePem = KeyMaterial.toPem(certificate),
            fingerprintSha256 = KeyMaterial.fingerprintSha256(certificate),
        )
    }

    /** Adds an identity that came from a backup archive, keeping its original key and certificate. */
    suspend fun restore(portable: PortableIdentity, overwrite: Boolean): Boolean = mutations.withLock {
        var meta = portable.meta
        val key = keyFile(meta.id)
        if (key.exists()) {
            if (!overwrite) return@withLock false
            val current = readMeta(meta.id)
            require(current.fingerprintSha256 == meta.fingerprintSha256) {
                "Backup identity ID belongs to a different certificate"
            }
            require((current.migration == null || current.migration == meta.migration) &&
                current.keyOwnerId == meta.keyOwnerId && current.sharedUidScope == meta.sharedUidScope) {
                "Backup would replace existing signing history, key ownership or package scope"
            }
            meta = meta.copy(packages = current.packages + meta.packages)
        }
        if (meta.keyOwnerId != null) requireDependencies(meta)
        if (meta.packages.isNotEmpty()) require(list().hasFallbackFor(requireNotNull(meta.migration))) {
            "Restore the classical root and fallback before this signing profile"
        }
        withContext(Dispatchers.Default) { validate(portable) }
        store(meta, portable.keystorePassword, portable.pkcs12, portable.migration)
        true
    }

    /** Creates a new, separately stored generation. The prior identity stays usable. */
    suspend fun rotate(
        source: IdentityMeta,
        algorithm: KeyAlgorithm,
        hybrid: KeyAlgorithm? = null,
        packages: Set<String> = emptySet(),
        sharedUidScope: String? = null,
    ): IdentityMeta = mutations.withLock { rotateLocked(source, algorithm, hybrid, packages, sharedUidScope) }

    private suspend fun rotateLocked(
        source: IdentityMeta,
        algorithm: KeyAlgorithm,
        hybrid: KeyAlgorithm?,
        packages: Set<String> = emptySet(),
        sharedUidScope: String? = null,
    ): IdentityMeta {
        require(!algorithm.postQuantum && (hybrid == null || hybrid.postQuantum))
        require(source.migration?.postQuantum == null) { "Migration from a hybrid identity is unavailable" }
        require(sharedUidScope == null || (source.migration == null && hybrid != null && packages.size == 1)) {
            "Shared UID rotation requires a new hybrid pair for one package and its original signer"
        }
        return openLocked(source).use { previous ->
            withContext(Dispatchers.Default) {
                val current = KeyMaterial.readPkcs12(previous.pkcs12, previous.keystorePassword, previous.meta.alias)
                SigningMigration.assertCertificate(current.chain.first(), source.fingerprintSha256)
                val label = source.label + if (hybrid == null) " (rotated)" else " (hybrid)"
                val request = NewIdentityRequest(label, source.alias, source.dn, DEFAULT_VALIDITY_YEARS, algorithm)
                val next = KeyMaterial.generate(request)
                val lineage = SigningMigration.extend(
                    current, LoadedKeyMaterial(next.keyPair.private, listOf(next.certificate)),
                    previous.migration?.lineage, preservePermissions = sharedUidScope != null,
                )
                val pq = hybrid?.let { KeyMaterial.generate(request.copy(algorithm = it)) }
                val pqLineage = pq?.let {
                    SigningMigration.extend(
                        current, LoadedKeyMaterial(it.keyPair.private, listOf(it.certificate)),
                        previous.migration?.lineage, preservePermissions = sharedUidScope != null,
                    )
                }
                val profile = SigningMigration.describe(
                    SigningMigration.read(lineage), pqLineage?.let(SigningMigration::read),
                )
                require(list().hasFallbackFor(profile)) { "The classical root and fallback must be present in the vault" }
                val password = KeyMaterial.randomKeystorePassword()
                try {
                    val pkcs12 = KeyMaterial.writePkcs12(request.alias, next.keyPair.private, next.certificate, password)
                    try {
                        val pqPkcs12 = pq?.let {
                            KeyMaterial.writePkcs12(request.alias, it.keyPair.private, it.certificate, password)
                        }
                        MigrationMaterial(lineage, pqLineage, pqPkcs12).use { migration ->
                            val meta = metaFor(label, request.alias, next.certificate).copy(
                                migration = profile, packages = packages, sharedUidScope = sharedUidScope,
                            )
                            store(meta, password, pkcs12, migration)
                            meta
                        }
                    } finally {
                        pkcs12.wipe()
                    }
                } finally {
                    password.wipe()
                }
            }
        }
    }

    /**
     * Reuses the exact certificates and private keys from the owner record. Each additional
     * profile stores two proofs and an authenticated reference under its own envelope.
     */
    suspend fun rotateToExisting(
        source: IdentityMeta,
        owner: IdentityMeta,
        packages: Set<String> = emptySet(),
    ): IdentityMeta = mutations.withLock {
        require(source.migration?.postQuantum == null) { "Migration from a hybrid identity is unavailable" }
        val target = readMeta(owner.id)
        require(target == owner && target.keyOwnerId == null && target.migration?.postQuantum != null &&
            target.sharedUidScope == null) {
            "Select an existing hybrid key owner"
        }
        val current = readMeta(source.id)
        require(current == source) { "Signing identity changed. Select it again." }
        val candidates = list().filter { it.hybridOwnerId == target.id && it.migration?.extends(current) == true }
        require(candidates.size <= 1) { "Choose the original profile with the matching signing history" }
        candidates.singleOrNull()?.let { existing ->
            if (existing.packages.containsAll(packages)) return@withLock existing
            openLocked(existing).use { portable ->
                val updated = existing.copy(packages = existing.packages + packages)
                store(updated, portable.keystorePassword, portable.pkcs12, portable.migration)
                return@withLock updated
            }
        }

        openLocked(current).use { previous ->
            openLocked(target).use { pair ->
                withContext(Dispatchers.Default) {
                    val old = KeyMaterial.readPkcs12(previous.pkcs12, previous.keystorePassword, current.alias)
                    val classical = KeyMaterial.readPkcs12(pair.pkcs12, pair.keystorePassword, target.alias)
                    val pq = KeyMaterial.readPkcs12(requireNotNull(pair.migration?.pqPkcs12),
                        pair.keystorePassword, target.alias)
                    val classicalLineage = SigningMigration.extend(old, classical, previous.migration?.lineage)
                    val pqLineage = SigningMigration.extend(old, pq, previous.migration?.lineage)
                    val profile = SigningMigration.describe(
                        SigningMigration.read(classicalLineage), SigningMigration.read(pqLineage),
                    )
                    val meta = target.copy(
                        id = UUID.randomUUID().toString(),
                        label = "${current.label} → ${target.label}",
                        migration = profile,
                        keyOwnerId = target.id,
                        packages = packages,
                    )
                    requireDependencies(meta)
                    store(meta, CharArray(0), ByteArray(0), MigrationMaterial(classicalLineage, pqLineage))
                    meta
                }
            }
        }
    }

    private fun requireDependencies(meta: IdentityMeta) {
        val ownerId = requireNotNull(meta.keyOwnerId)
        require(keyFile(ownerId).isFile) { "The shared hybrid identity must be present first" }
        val owner = readMeta(ownerId)
        require(owner.id != meta.id && owner.keyOwnerId == null && owner.sharedUidScope == null &&
            owner.fingerprintSha256 == meta.fingerprintSha256 &&
            owner.migration?.postQuantum?.fingerprint == meta.migration?.postQuantum?.fingerprint &&
            owner.migration?.postQuantum != null) { "Shared hybrid keys are missing or do not match this profile" }
        require(list().hasFallbackFor(requireNotNull(meta.migration))) {
            "Import the classical root and fallback signing identities first"
        }
    }

    suspend fun createHybrid(request: NewIdentityRequest, hybrid: KeyAlgorithm): IdentityMeta = mutations.withLock {
        val fallback = createClassical(request.copy(label = request.label.ifBlank { request.dn.withDefaults().commonName } +
            " (fallback)"))
        rotateLocked(fallback, request.algorithm, hybrid)
    }

    suspend fun importLineage(meta: IdentityMeta, expectedRoot: String, bytes: ByteArray) = mutations.withLock {
        val lineage = SigningMigration.read(bytes)
        val profile = SigningMigration.describe(lineage)
        require(SigningMigration.matchesFingerprint(expectedRoot, profile.rootFingerprint)) {
            "Lineage root differs from the confirmed certificate"
        }
        require(list().any { it.fingerprintSha256 == profile.rootFingerprint && it.migration == null }) {
            "Import the original signing identity first"
        }
        require(profile.history.last().fingerprint == meta.fingerprintSha256) {
            "Lineage must end with the selected identity's certificate"
        }
        openLocked(meta).use { portable ->
            require(portable.migration == null || portable.migration.lineage.contentEquals(bytes)) {
                "This identity already has a different signing lineage"
            }
            val updated = portable.meta.copy(migration = profile)
            store(updated, portable.keystorePassword, portable.pkcs12, MigrationMaterial(bytes))
            updated
        }
    }

    /** Renames the label and, when requested, the alias of every key in the identity. */
    suspend fun rename(meta: IdentityMeta, label: String, alias: String): IdentityMeta = mutations.withLock {
        val current = readMeta(meta.id)
        val newLabel = label.trim().ifEmpty { current.label }
        val newAlias = alias.trim().ifEmpty { current.alias }
        require(current.keyOwnerId == null || newAlias == current.alias) {
            "Change the key alias on the shared hybrid identity"
        }
        val updated = current.copy(label = newLabel, alias = newAlias)
        if (updated == current) return@withLock current
        if (newAlias == current.alias) {
            withContext(Dispatchers.IO) {
                if (current.migration == null) writeMeta(updated)
                else persistEnvelope(keyFile(current.id), updated, decodeKeyFile(keyFile(current.id), current.id).first)
            }
            return@withLock updated
        }

        openLocked(current).use { portable ->
            withContext(Dispatchers.Default) {
                fun renameKey(encoded: ByteArray): ByteArray {
                    val material = KeyMaterial.readPkcs12(encoded, portable.keystorePassword, current.alias)
                    return KeyMaterial.writePkcs12(newAlias, material.privateKey, material.chain.first(),
                        portable.keystorePassword)
                }
                val pkcs12 = renameKey(portable.pkcs12)
                try {
                    val old = portable.migration
                    val migration = old?.let {
                        MigrationMaterial(it.lineage, it.pqLineage, it.pqPkcs12?.let(::renameKey))
                    }
                    migration.use { store(updated, portable.keystorePassword, pkcs12, it) }
                } finally {
                    pkcs12.wipe()
                }
            }
        }
        updated
    }

    private fun writeMeta(meta: IdentityMeta) {
        // Atomic like the key itself: a sealed key whose metadata is lost no longer appears in
        // the list, and so cannot be used, exported or backed up.
        File(root, meta.id + META_SUFFIX)
            .writeBytesAtomically(json.encodeToString(meta).toByteArray(Charsets.UTF_8))
    }

    private suspend fun store(
        meta: IdentityMeta,
        password: CharArray,
        pkcs12: ByteArray,
        migration: MigrationMaterial? = null,
    ) {
        require((meta.migration == null) == (migration == null))
        SharedUidMigration.validateProfile(meta)
        val file = keyFile(meta.id)
        val wrapper = requireWrapper()
        val payload = json.encodeToString(
            SealedIdentity(
                keystorePassword = String(password),
                pkcs12 = Base64.getEncoder().encodeToString(pkcs12),
                migration = migration?.encode(),
                keyOwnerId = meta.keyOwnerId,
                packages = meta.packages,
                sharedUidScope = meta.sharedUidScope,
            )
        ).toByteArray(Charsets.UTF_8)
        try {
            val sealed = Envelope.seal(wrapper, meta.id.toByteArray(Charsets.UTF_8), payload)
            withContext(Dispatchers.IO) {
                persistEnvelope(file, meta, sealed)
                if (meta.migration == null) writeMeta(meta)
            }
        } finally {
            payload.wipe()
        }
    }

    suspend fun unlock(meta: IdentityMeta): UnlockedIdentity = mutations.withLock {
        val profile = openLocked(meta)
        if (profile.meta.keyOwnerId == null) {
            return@withLock UnlockedIdentity(profile.meta, profile.keystorePassword, profile.pkcs12, profile.migration)
        }
        profile.use {
            requireDependencies(profile.meta)
            val owner = readMeta(requireNotNull(profile.meta.keyOwnerId))
            openLocked(owner).use { pair ->
                val migration = requireNotNull(profile.migration)
                val material = MigrationMaterial(
                    migration.lineage, migration.pqLineage, requireNotNull(pair.migration?.pqPkcs12).copyOf(),
                )
                UnlockedIdentity(profile.meta.copy(alias = owner.alias), pair.keystorePassword.copyOf(),
                    pair.pkcs12.copyOf(), material)
            }
        }
    }

    suspend fun open(meta: IdentityMeta): PortableIdentity = mutations.withLock { openLocked(meta) }

    private suspend fun openLocked(meta: IdentityMeta): PortableIdentity {
        val wrapper = requireWrapper()
        val (blob, recordMeta) = withContext(Dispatchers.IO) { decodeKeyFile(keyFile(meta.id), meta.id) }
        val current = recordMeta ?: withContext(Dispatchers.IO) { readMeta(meta.id) }
        require(current.fingerprintSha256 == meta.fingerprintSha256 && current.migration == meta.migration &&
            current.keyOwnerId == meta.keyOwnerId && current.packages == meta.packages &&
            current.sharedUidScope == meta.sharedUidScope) {
            "Signing identity changed. Select it again."
        }
        val plaintext = Envelope.open(wrapper, meta.id.toByteArray(Charsets.UTF_8), blob)
        try {
            val sealed = json.decodeFromString<SealedIdentity>(String(plaintext, Charsets.UTF_8))
            require(sealed.keyOwnerId == current.keyOwnerId && sealed.packages == current.packages &&
                sealed.sharedUidScope == current.sharedUidScope) {
                "Signing profile metadata does not match its authenticated record"
            }
            val portable = PortableIdentity(
                meta = current,
                keystorePassword = sealed.keystorePassword.toCharArray(),
                pkcs12 = Base64.getDecoder().decode(sealed.pkcs12),
                migration = sealed.migration?.decode(),
            )
            try {
                withContext(Dispatchers.Default) { validate(portable, checkPossession = false) }
                return portable
            } catch (error: Throwable) {
                portable.close()
                throw error
            }
        } finally {
            plaintext.wipe()
        }
    }

    private fun validate(portable: PortableIdentity, checkPossession: Boolean = true) {
        val meta = portable.meta
        val reference = meta.keyOwnerId != null
        require(meta.packages.all { it.isNotBlank() && it.length <= 255 } &&
            (meta.packages.isEmpty() || meta.migration != null))
        SharedUidMigration.validateProfile(meta)
        if (reference) {
            require(portable.pkcs12.isEmpty() && portable.keystorePassword.isEmpty() && meta.migration?.postQuantum != null)
        } else {
            val key = KeyMaterial.readPkcs12(portable.pkcs12, portable.keystorePassword, meta.alias)
            SigningMigration.assertCertificate(key.chain.first(), meta.fingerprintSha256)
            if (checkPossession) KeyMaterial.requireMatchingKey(key.privateKey, key.chain.first())
        }
        val migration = portable.migration
        require((migration == null) == (meta.migration == null)) { "Signing history is missing" }
        if (migration != null) {
            val lineage = SigningMigration.read(migration.lineage)
            val pq = migration.pqLineage?.let(SigningMigration::read)
            require(SigningMigration.describe(lineage, pq) == meta.migration)
            SigningMigration.assertCertificate(lineage.certificatesInLineage.last(), meta.fingerprintSha256)
            require((pq != null && !reference) == (migration.pqPkcs12 != null)) { "Hybrid signer is missing" }
            if (pq != null && !reference) {
                val pqKey = KeyMaterial.readPkcs12(requireNotNull(migration.pqPkcs12), portable.keystorePassword, meta.alias)
                SigningMigration.assertCertificate(
                    pqKey.chain.first(), KeyMaterial.fingerprintSha256(pq.certificatesInLineage.last()),
                )
                if (checkPossession) KeyMaterial.requireMatchingKey(pqKey.privateKey, pqKey.chain.first(), postQuantum = true)
            }
        }
    }

    suspend fun delete(id: String) = mutations.withLock {
        val records = withContext(Dispatchers.IO) {
            root.listFiles { file -> file.name.endsWith(KEY_SUFFIX) }.orEmpty()
                .map { readMeta(it.name.removeSuffix(KEY_SUFFIX)) }
        }
        val remaining = records.filterNot { it.id == id }
        require(remaining.none { it.keyOwnerId == id }) {
            "Delete the linked signing profiles before deleting their shared hybrid identity"
        }
        val old = records.firstOrNull { it.id == id }
        require(old == null || remaining.none {
            it.migration?.let { profile ->
                old.fingerprintSha256 in setOf(profile.rootFingerprint, profile.fallbackFingerprint) &&
                    !remaining.hasFallbackFor(profile)
            } == true
        }) { "A signing profile still needs this classical identity" }
        withContext(Dispatchers.IO) {
            val key = keyFile(id)
            if (key.exists() && !key.delete()) throw IOException("Could not delete key")
            File(root, id + META_SUFFIX).delete()
            root.syncDirectory()
        }
    }

    /**
     * Applies a new [AuthPolicy] by minting a fresh master key and re-sealing every identity under
     * it. Re-sealed blobs are staged next to the originals and only swapped in after the new alias
     * is committed, so an interruption at any point leaves a state [repair] can finish.
     */
    suspend fun rekey(policy: AuthPolicy) = mutations.withLock {
        repair()
        val previousAlias = settings.masterKeyAlias
        val oldWrapper = previousAlias?.let { masterKey.wrapper(it, masterKey.state(it).policy) }
        val newAlias = masterKey.newAlias()
        val strongBox = masterKey.create(newAlias, policy)
        if (previousAlias != null && masterKey.state(previousAlias).strongBoxBacked && !strongBox) {
            masterKey.delete(newAlias)
            throw VaultLockedException("StrongBox is required to rekey this vault")
        }
        val newWrapper = masterKey.wrapper(newAlias, policy)

        try {
            val keys = root.listFiles { file -> file.name.endsWith(KEY_SUFFIX) }.orEmpty()
            for (file in keys) {
                val id = file.name.removeSuffix(KEY_SUFFIX)
                keyFile(id)
                val context = id.toByteArray(Charsets.UTF_8)
                val (blob, meta) = withContext(Dispatchers.IO) { decodeKeyFile(file, id) }
                val plaintext = if (oldWrapper == null) {
                    throw VaultLockedException("No master key to read the vault with")
                } else {
                    Envelope.open(oldWrapper, context, blob)
                }
                try {
                    val resealed = Envelope.seal(newWrapper, context, plaintext)
                    withContext(Dispatchers.IO) {
                        persistEnvelope(File(root, file.name + STAGED_SUFFIX), meta, resealed)
                    }
                } finally {
                    plaintext.wipe()
                }
            }
        } catch (error: Throwable) {
            root.listFiles { file -> file.name.endsWith(STAGED_SUFFIX) }?.forEach { it.delete() }
            masterKey.delete(newAlias)
            throw error
        }

        // Commit point: from here on, repair() can always finish the swap. Both write to disk
        // synchronously, which is why they are kept off the main thread.
        withContext(Dispatchers.IO) {
            settings.pendingMasterKeyAlias = newAlias
            settings.desiredPolicy = policy
            repair()
        }
    }

    private fun requireWrapper(): KeyWrapper {
        if (settings.pendingMasterKeyAlias != null) repair()
        val alias = settings.masterKeyAlias ?: throw VaultLockedException("Vault is not initialised")
        if (!masterKey.exists(alias)) throw VaultLockedException("Master key is missing")
        return masterKey.wrapper(alias, masterKey.state(alias).policy)
    }

    private companion object {
        const val META_SUFFIX = ".meta.json"
        const val KEY_SUFFIX = ".key"
        const val STAGED_SUFFIX = ".staged"
        const val MAX_KEY_FILE = 2 * 1024 * 1024
        val RECORD_MAGIC = "AKR1".toByteArray(Charsets.US_ASCII)
    }
}
