package io.github.miron404.apksigner

import io.github.miron404.apksigner.core.Aead
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import io.github.miron404.apksigner.core.ApkCertificateEvidence
import io.github.miron404.apksigner.core.ApkInfo
import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.ApplicationCertificates
import io.github.miron404.apksigner.core.CertificateSnapshot
import io.github.miron404.apksigner.core.InstalledApplication
import io.github.miron404.apksigner.core.MigrationStatus
import io.github.miron404.apksigner.core.SigningProfiles
import io.github.miron404.apksigner.core.AuthPolicy
import io.github.miron404.apksigner.core.BackupArchive
import io.github.miron404.apksigner.core.Bc
import io.github.miron404.apksigner.core.DistinguishedName
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.KeyMaterial
import io.github.miron404.apksigner.core.KeyWrapper
import io.github.miron404.apksigner.core.KeystoreEntry
import io.github.miron404.apksigner.core.MasterKeyState
import io.github.miron404.apksigner.core.MasterKeyStore
import io.github.miron404.apksigner.core.NewIdentityRequest
import io.github.miron404.apksigner.core.SignOptions
import io.github.miron404.apksigner.core.SignatureSchemes
import io.github.miron404.apksigner.core.SigningMigration
import io.github.miron404.apksigner.core.SharedUidMigration
import io.github.miron404.apksigner.core.UNKNOWN
import io.github.miron404.apksigner.core.Vault
import io.github.miron404.apksigner.core.VerificationReport
import io.github.miron404.apksigner.core.VaultSettings
import io.github.miron404.apksigner.core.WrappedKey
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** In-memory stand-in for AndroidKeyStore. Each alias is just a random AES key. */
private class FakeKeyStore : MasterKeyStore {
    val keys = mutableMapOf<String, ByteArray>()
    private val policies = mutableMapOf<String, AuthPolicy>()
    private var counter = 0
    private val hardware = mutableMapOf<String, Boolean>()
    var failWrap = false

    /** Set to make the next create() behave like a device without a secure element. */
    var strongBox = true

    override fun state(alias: String) = MasterKeyState(
        exists = keys.containsKey(alias),
        strongBoxBacked = hardware[alias] == true,
        policy = policies[alias] ?: AuthPolicy.DEFAULT,
    )

    override fun exists(alias: String) = keys.containsKey(alias)

    override fun create(alias: String, policy: AuthPolicy): Boolean {
        keys[alias] = Aead.newKey()
        policies[alias] = policy
        hardware[alias] = strongBox
        return strongBox
    }

    override fun wrapper(alias: String, policy: AuthPolicy): KeyWrapper = object : KeyWrapper {
        override val isHardwareBacked = hardware[alias] == true

        private fun key() = keys[alias] ?: error("Master key $alias is missing")

        override suspend fun wrap(aad: ByteArray, plaintext: ByteArray): WrappedKey {
            check(!failWrap) { "Interrupted before sealing" }
            val (iv, ciphertext) = Aead.encrypt(key(), aad, plaintext)
            return WrappedKey(iv, ciphertext)
        }

        override suspend fun unwrap(aad: ByteArray, iv: ByteArray, ciphertext: ByteArray) =
            Aead.decrypt(key(), aad, iv, ciphertext)
    }

    override fun delete(alias: String) {
        keys.remove(alias)
        policies.remove(alias)
        hardware.remove(alias)
    }

    override fun deleteOrphans(keep: Set<String>) {
        keys.keys.filterNot { it in keep }.forEach(::delete)
    }

    override fun newAlias(): String = "master.${counter++}"
}

private class FakeSettings : VaultSettings {
    override var masterKeyAlias: String? = null
    override var pendingMasterKeyAlias: String? = null
    override var desiredPolicy: AuthPolicy = AuthPolicy.DEFAULT
}

class VaultTest {

    @get:Rule
    val temporaryFolder = TemporaryFolder()

    private lateinit var root: File
    private lateinit var keyStore: FakeKeyStore
    private lateinit var settings: FakeSettings
    private lateinit var vault: Vault

    @Before
    fun setUp() {
        root = temporaryFolder.newFolder("vault")
        keyStore = FakeKeyStore()
        settings = FakeSettings()
        vault = Vault(root, keyStore, settings)
    }

    private fun request(label: String) = NewIdentityRequest(
        label = label,
        alias = label,
        dn = DistinguishedName(commonName = label, country = "NL"),
        validityYears = 30,
        algorithm = KeyAlgorithm.EC_P256,
    )

    @Test
    fun `stores metadata in the clear and key material sealed`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("alpha"))

        val metaFile = File(root, meta.id + ".meta.json")
        val keyFile = File(root, meta.id + ".key")
        assertTrue(metaFile.isFile)
        assertTrue(keyFile.isFile)

        val onDisk = String(keyFile.readBytes(), Charsets.ISO_8859_1)
        val password = vault.open(meta).use { String(it.keystorePassword) }
        assertFalse("keystore password leaked to disk", onDisk.contains(password))
        assertFalse("certificate subject leaked into the sealed blob", onDisk.contains("alpha"))
        assertTrue("metadata should stay readable without authenticating", metaFile.readText().contains("alpha"))
    }

    @Test
    fun `create then open returns usable key material`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("beta"))

        vault.open(meta).use { portable ->
            val loaded = KeyMaterial.readPkcs12(portable.pkcs12, portable.keystorePassword, "beta")
            assertEquals(meta.fingerprintSha256, KeyMaterial.fingerprintSha256(loaded.chain.first()))
        }
    }

    @Test
    fun `blank subject fields are certified as Unknown`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(
            NewIdentityRequest(
                label = "",
                alias = "",
                dn = DistinguishedName(),
                validityYears = 30,
                algorithm = KeyAlgorithm.EC_P256,
            )
        )

        assertEquals(UNKNOWN, meta.dn.commonName)
        assertEquals(UNKNOWN, meta.alias)
        assertEquals(UNKNOWN, meta.label)
    }

    @Test
    fun `sealed blobs cannot be swapped between identities`() = runTest {
        vault.ensureMasterKey()
        val first = vault.create(request("one"))
        val second = vault.create(request("two"))

        File(root, first.id + ".key").copyTo(File(root, second.id + ".key"), overwrite = true)

        assertThrows(javax.crypto.AEADBadTagException::class.java) {
            kotlinx.coroutines.runBlocking { vault.open(second) }
        }
    }

    @Test
    fun `deleting removes both files`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("gone"))

        vault.delete(meta.id)

        assertTrue(vault.list().isEmpty())
        assertFalse(File(root, meta.id + ".key").exists())
        assertFalse(File(root, meta.id + ".meta.json").exists())
    }

    @Test
    fun `rekey re-seals every identity under a new master key`() = runTest {
        vault.ensureMasterKey()
        val first = vault.create(request("one"))
        val second = vault.create(request("two"))
        val originalAlias = settings.masterKeyAlias
        val originalBlob = File(root, first.id + ".key").readBytes()
        val originalSecret = vault.open(first).use { it.pkcs12.copyOf() }

        vault.rekey(AuthPolicy(timeoutSeconds = 0, allowDeviceCredential = false))

        assertNotEquals(originalAlias, settings.masterKeyAlias)
        assertNull(settings.pendingMasterKeyAlias)
        assertFalse("old master key should be gone", keyStore.exists(originalAlias!!))
        assertNotEquals(
            originalBlob.toList(),
            File(root, first.id + ".key").readBytes().toList(),
        )
        assertArrayEquals(originalSecret, vault.open(first).use { it.pkcs12.copyOf() })
        vault.open(second).use { assertEquals("two", it.meta.label) }
        assertEquals(0, vault.state().policy.timeoutSeconds)
    }

    @Test
    fun `rekey leaves no staged files behind`() = runTest {
        vault.ensureMasterKey()
        vault.create(request("one"))

        vault.rekey(AuthPolicy(timeoutSeconds = 60, allowDeviceCredential = true))

        assertTrue(root.listFiles()!!.none { it.name.endsWith(".staged") })
    }

    @Test
    fun `a crash before the commit point leaves the vault on the old key`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("one"))
        val originalAlias = settings.masterKeyAlias
        val originalSecret = vault.open(meta).use { it.pkcs12.copyOf() }

        // Simulate dying midway: re-sealed copies exist, but nothing was committed.
        File(root, meta.id + ".key.staged").writeBytes(ByteArray(64) { 0x7F })

        Vault(root, keyStore, settings).repair()

        assertEquals(originalAlias, settings.masterKeyAlias)
        assertTrue(root.listFiles()!!.none { it.name.endsWith(".staged") })
        assertArrayEquals(originalSecret, vault.open(meta).use { it.pkcs12.copyOf() })
    }

    @Test
    fun `a crash after the commit point is finished on the next start`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("one"))
        val oldAlias = settings.masterKeyAlias!!

        // Re-seal by hand against a new key, then stop right after recording the pending alias.
        val newAlias = keyStore.newAlias()
        keyStore.create(newAlias, AuthPolicy(timeoutSeconds = 0, allowDeviceCredential = true))
        val plaintext = io.github.miron404.apksigner.core.Envelope.open(
            keyStore.wrapper(oldAlias, AuthPolicy.DEFAULT),
            meta.id.toByteArray(),
            File(root, meta.id + ".key").readBytes(),
        )
        File(root, meta.id + ".key.staged").writeBytes(
            io.github.miron404.apksigner.core.Envelope.seal(
                keyStore.wrapper(newAlias, AuthPolicy.DEFAULT),
                meta.id.toByteArray(),
                plaintext,
            )
        )
        settings.pendingMasterKeyAlias = newAlias

        val restarted = Vault(root, keyStore, settings)
        restarted.repair()

        assertEquals(newAlias, settings.masterKeyAlias)
        assertNull(settings.pendingMasterKeyAlias)
        assertFalse(keyStore.exists(oldAlias))
        assertTrue(root.listFiles()!!.none { it.name.endsWith(".staged") })
        restarted.open(meta).use { assertEquals("one", it.meta.label) }
    }

    @Test
    fun `settings that name no master key never cost the keys that exist`() = runTest {
        vault.ensureMasterKey()
        vault.create(request("one"))
        val alias = settings.masterKeyAlias!!

        // Settings lost while the keystore and the sealed blobs were not: every key is now an
        // "orphan", and one of them is the only thing that opens the vault.
        settings.masterKeyAlias = null
        Vault(root, keyStore, settings).repair()

        assertTrue(keyStore.exists(alias))
    }

    @Test
    fun `writes leave no temporary files behind`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("one"))
        vault.rename(meta, "renamed", "")
        vault.rekey(AuthPolicy(timeoutSeconds = 60, allowDeviceCredential = true))

        assertTrue(root.listFiles()!!.none { it.name.endsWith(".tmp") })
    }

    @Test
    fun `renaming the label leaves the sealed keystore untouched`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("before"))
        val sealed = File(root, meta.id + ".key").readBytes()

        val renamed = vault.rename(meta, label = "after", alias = "")

        assertEquals("after", renamed.label)
        assertEquals(meta.alias, renamed.alias)
        assertEquals("after", vault.list().single().label)
        assertArrayEquals(sealed, File(root, meta.id + ".key").readBytes())
    }

    @Test
    fun `renaming the alias rewrites the keystore but keeps the key`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("one"))
        val originalFingerprint = meta.fingerprintSha256

        val renamed = vault.rename(meta, label = "renamed", alias = "newalias")

        assertEquals("renamed", renamed.label)
        assertEquals("newalias", renamed.alias)
        assertEquals(originalFingerprint, renamed.fingerprintSha256)

        vault.open(renamed).use { portable ->
            val loaded = KeyMaterial.readPkcs12(portable.pkcs12, portable.keystorePassword, "newalias")
            assertEquals(originalFingerprint, KeyMaterial.fingerprintSha256(loaded.chain.first()))
        }
    }

    @Test
    fun `renaming keeps values the user left blank`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("keep"))

        val renamed = vault.rename(meta, label = "  ", alias = "  ")

        assertEquals(meta.label, renamed.label)
        assertEquals(meta.alias, renamed.alias)
    }

    @Test
    fun `renaming to the same names is a no-op`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("same"))
        val sealed = File(root, meta.id + ".key").readBytes()

        val renamed = vault.rename(meta, label = meta.label, alias = meta.alias)

        assertEquals(meta, renamed)
        assertArrayEquals(sealed, File(root, meta.id + ".key").readBytes())
    }

    @Test
    fun `importing a keystore adopts its key and reads metadata off the certificate`() = runTest {
        vault.ensureMasterKey()
        val material = KeyMaterial.generate(
            NewIdentityRequest(
                label = "ignored",
                alias = "ignored",
                dn = DistinguishedName(commonName = "Old Key", organization = "Acme", country = "NL"),
                validityYears = 25,
                algorithm = KeyAlgorithm.EC_P256,
            )
        )
        val entry = KeystoreEntry("legacy", material.keyPair.private, listOf(material.certificate))

        val meta = vault.importKeystore(entry)!!

        assertEquals("legacy", meta.alias)
        assertEquals("legacy", meta.label)
        assertEquals("Old Key", meta.dn.commonName)
        assertEquals("NL", meta.dn.country)
        assertEquals("EC", meta.algorithm)
        assertEquals(256, meta.keySize)
        assertEquals(
            KeyMaterial.fingerprintSha256(material.certificate),
            meta.fingerprintSha256,
        )

        // The imported key is now sealed like any other and opens under a password of our own.
        vault.open(meta).use { portable ->
            val loaded = KeyMaterial.readPkcs12(portable.pkcs12, portable.keystorePassword, "legacy")
            assertEquals(material.certificate, loaded.chain.first())
        }
    }

    @Test
    fun `importing the same certificate twice is skipped`() = runTest {
        vault.ensureMasterKey()
        val material = KeyMaterial.generate(
            NewIdentityRequest("x", "x", DistinguishedName(commonName = "dup"), 30, KeyAlgorithm.EC_P256)
        )
        val entry = KeystoreEntry("dup", material.keyPair.private, listOf(material.certificate))

        assertNotNull(vault.importKeystore(entry))
        assertNull(vault.importKeystore(entry))
        assertEquals(1, vault.list().size)
    }

    @Test
    fun `restore skips identities that are already present`() = runTest {
        vault.ensureMasterKey()
        val meta = vault.create(request("one"))
        val portable = vault.open(meta)

        assertFalse(vault.restore(portable, overwrite = false))
        assertEquals(1, vault.list().size)
    }

    @Test
    fun `opening without a master key is refused rather than silently failing`() = runTest {
        assertThrows(io.github.miron404.apksigner.core.VaultLockedException::class.java) {
            kotlinx.coroutines.runBlocking { vault.create(request("nope")) }
        }
    }

    @Test
    fun `reports when the device has no secure element`() = runTest {
        keyStore.strongBox = false

        assertFalse(vault.ensureMasterKey())
        assertFalse(vault.state().strongBoxBacked)
    }

    @Test
    fun `classical rotation verifies RSA-4096 and ECDSA with classical compatibility`() = runTest {
        val source = signingFixture()
        vault.ensureMasterKey()
        val original = vault.create(request("rsa").copy(algorithm = KeyAlgorithm.RSA_2048))
        for (algorithm in listOf(KeyAlgorithm.RSA_4096, KeyAlgorithm.EC_P256)) {
            val successor = vault.rotate(original, algorithm)
            val output = signMigration(source, original, successor)
            checkSigner(output, 21, original.fingerprintSha256)
            checkSigner(output, 28, original.fingerprintSha256)
            checkSigner(output, 32, original.fingerprintSha256)
            for (sdk in 33..37) {
                val report = checkSigner(output, sdk, successor.fingerprintSha256)
                assertTrue(report.v31)
                val lineage = requireNotNull(report.lineage)
                assertFalse(lineage.getSignerCapabilities(lineage.certificatesInLineage.first()).hasRollback())
            }
        }
        assertTrue(vault.list().contains(original))
    }

    @Test
    fun `both ML-DSA parameter sets sign and verify with the native hybrid scheme`() = runTest {
        val source = signingFixture()
        vault.ensureMasterKey()
        val original = vault.create(request("baseline").copy(algorithm = KeyAlgorithm.RSA_2048))
        val modern = vault.rotate(original, KeyAlgorithm.EC_P256)
        for ((fallback, algorithm, pq) in listOf(
            Triple(original, KeyAlgorithm.EC_P256, KeyAlgorithm.ML_DSA_65),
            Triple(modern, KeyAlgorithm.RSA_3072, KeyAlgorithm.ML_DSA_87),
        )) {
            val migrated = vault.rotate(fallback, algorithm, pq)
            val hybrid = migrated.migration!!.postQuantum!!
            assertEquals(pq.label, hybrid.algorithm)
            val output = signMigration(source, original, migrated, fallback.takeUnless { it == original })
            checkSigner(output, 32, original.fingerprintSha256)
            for (sdk in 33..36) assertFalse(checkSigner(output, sdk, fallback.fingerprintSha256).v32)
            val report = checkSigner(output, 37, hybrid.fingerprint)
            assertTrue(report.v32)
            assertEquals(setOf(migrated.fingerprintSha256, hybrid.fingerprint),
                report.schemeSigners.filter { it.scheme.startsWith("v3.2") }.map { it.signer!!.fingerprintSha256 }.toSet())
        }
    }

    @Test
    fun `hybrid backup restores history and keys under a different vault master key`() = runTest {
        vault.ensureMasterKey()
        val original = vault.create(request("new"))
        val migrated = vault.rotate(original, KeyAlgorithm.RSA_3072, KeyAlgorithm.ML_DSA_65)
        val pass = "backup-only-test-password".toCharArray()
        val archive = vault.open(original).use { old ->
            vault.open(migrated).use { latest -> BackupArchive.create(listOf(old, latest), pass) }
        }
        val destination = Vault(temporaryFolder.newFolder("restored"), FakeKeyStore(), FakeSettings())
        destination.ensureMasterKey()
        BackupArchive.open(archive, pass).forEach { portable ->
            portable.use { assertTrue(destination.restore(it, overwrite = false)) }
        }
        destination.open(migrated).use { portable ->
            val migration = portable.migration!!
            assertEquals(migrated.migration, SigningMigration.describe(
                SigningMigration.read(migration.lineage), SigningMigration.read(migration.pqLineage!!),
            ))
        }
        assertTrue(destination.list().contains(original))
    }

    @Test
    fun `interruption before rotation commit keeps original and can be retried`() = runTest {
        vault.ensureMasterKey()
        val original = vault.create(request("original"))
        val diskBefore = File(root, original.id + ".key").readBytes()
        keyStore.failWrap = true
        assertThrows(IllegalStateException::class.java) {
            kotlinx.coroutines.runBlocking { vault.rotate(original, KeyAlgorithm.EC_P384) }
        }
        val restarted = Vault(root, keyStore, settings)
        restarted.repair()
        assertEquals(listOf(original), restarted.list())
        assertArrayEquals(diskBefore, File(root, original.id + ".key").readBytes())
        keyStore.failWrap = false
        assertEquals(original.fingerprintSha256, restarted.rotate(original, KeyAlgorithm.EC_P384).migration!!.rootFingerprint)
    }

    @Test
    fun `StrongBox rekey refuses security downgrade`() = runTest {
        vault.ensureMasterKey()
        val original = vault.create(request("protected"))
        val alias = settings.masterKeyAlias
        keyStore.strongBox = false
        assertThrows(io.github.miron404.apksigner.core.VaultLockedException::class.java) {
            kotlinx.coroutines.runBlocking { vault.rekey(AuthPolicy(30, true)) }
        }
        assertEquals(alias, settings.masterKeyAlias)
        assertTrue(vault.open(original).use { it.pkcs12.isNotEmpty() })
    }

    @Test
    fun `lineage import rejects a different root and an unrelated terminal certificate`() = runTest {
        vault.ensureMasterKey()
        val original = vault.create(request("one"))
        val unrelated = vault.create(request("unrelated"))
        val successor = vault.rotate(original, KeyAlgorithm.EC_P384)
        vault.open(successor).use { portable ->
            val bytes = portable.migration!!.lineage
            assertThrows(IllegalArgumentException::class.java) {
                kotlinx.coroutines.runBlocking { vault.importLineage(successor, unrelated.fingerprintSha256, bytes) }
            }
            assertThrows(IllegalArgumentException::class.java) {
                kotlinx.coroutines.runBlocking { vault.importLineage(unrelated, original.fingerprintSha256, bytes) }
            }
        }
    }

    @Test
    fun `imports a classical lineage and retains it after rekey`() = runTest {
        vault.ensureMasterKey()
        val original = vault.create(request("original"))
        val successor = vault.rotate(original, KeyAlgorithm.EC_P384)
        val transferred = Vault(temporaryFolder.newFolder("transfer"), FakeKeyStore(), FakeSettings())
        transferred.ensureMasterKey()
        vault.open(original).use { assertTrue(transferred.restore(it, overwrite = false)) }
        val imported = vault.open(successor).use { portable ->
            val key = KeyMaterial.readPkcs12(portable.pkcs12, portable.keystorePassword, successor.alias)
            val identity = requireNotNull(transferred.importKeystore(
                KeystoreEntry(successor.alias, key.privateKey, key.chain),
            ))
            val fingerprint = original.fingerprintSha256.replace(":", "").lowercase()
            transferred.importLineage(identity, fingerprint, portable.migration!!.lineage)
        }
        assertEquals(successor.migration, imported.migration)
        transferred.rekey(AuthPolicy(30, true))
        assertTrue(transferred.open(imported).use { it.migration != null })
    }

    @Test
    fun `independent RSA and ECDSA sources reuse both exact hybrid certificates`() = runTest {
        val fixture = signingFixture()
        vault.ensureMasterKey()
        val sources = listOf(KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_4096, KeyAlgorithm.EC_P256)
            .mapIndexed { i, algorithm -> vault.create(request("source$i").copy(algorithm = algorithm)) }
        val pair = vault.rotate(sources.first(), KeyAlgorithm.RSA_4096, KeyAlgorithm.ML_DSA_87,
            setOf("test.source0"))
        val profiles = sources.drop(1).mapIndexed { i, source ->
            vault.rotateToExisting(source, pair, setOf("test.source${i + 1}"))
        }
        val certs = listOf(pair.fingerprintSha256, pair.migration!!.postQuantum!!.fingerprint)
        for ((source, profile) in sources.zip(listOf(pair) + profiles)) {
            val output = signMigration(fixture, source, profile)
            val report = SigningProfiles.verifyOutput(output, null, profile, 37)
            assertTrue(report.verified && report.v32)
            assertEquals(certs.toSet(), report.schemeSigners.filter { it.scheme.startsWith("v3.2") }
                .map { it.signer!!.fingerprintSha256 }.toSet())
            assertEquals(listOf(source.fingerprintSha256, certs[0], certs[1]),
                ApplicationCertificates.inspect(output, 37).certificates?.history)
            assertEquals(source.fingerprintSha256, checkSigner(output, 36, source.fingerprintSha256)
                .signers.single().fingerprintSha256)
            for (sdk in listOf(33, 36, 37)) {
                val detected = ApplicationCertificates.inspect(output, sdk)
                assertEquals(listOf(profile.id), SigningProfiles.candidates(detected, vault.list()).map { it.id })
            }
            if (profile.keyOwnerId != null) {
                vault.open(profile).use {
                    assertTrue(it.pkcs12.isEmpty() && it.keystorePassword.isEmpty() && it.migration!!.pqPkcs12 == null)
                }
                vault.open(pair).use { owner ->
                    vault.unlock(profile).use { unlocked ->
                        assertArrayEquals(owner.pkcs12, unlocked.pkcs12)
                        assertArrayEquals(owner.migration!!.pqPkcs12, unlocked.migration!!.pqPkcs12)
                    }
                }
            }
        }
        val wrong = profiles.first()
        assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking {
                signMigration(fixture, sources.first(), wrong)
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking { vault.delete(pair.id) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking { vault.delete(sources[1].id) }
        }
    }

    @Test
    fun `interrupted bulk profile resumes with the same owner and restores its dependency graph`() = runTest {
        vault.ensureMasterKey()
        val a = vault.create(request("a"))
        val b = vault.create(request("b"))
        val owner = vault.rotate(a, KeyAlgorithm.EC_P384, KeyAlgorithm.ML_DSA_65, setOf("test.a"))
        keyStore.failWrap = true
        assertThrows(IllegalStateException::class.java) {
            kotlinx.coroutines.runBlocking { vault.rotateToExisting(b, owner, setOf("test.b")) }
        }
        keyStore.failWrap = false
        val restarted = Vault(root, keyStore, settings).also { it.repair() }
        assertEquals(setOf(a, b, owner), restarted.list().toSet())
        val profile = restarted.rotateToExisting(b, owner, setOf("test.b"))
        val reused = restarted.rotateToExisting(b, owner, setOf("test.other.b"))
        assertEquals(profile.id, reused.id)
        assertEquals(setOf("test.b", "test.other.b"), reused.packages)
        val pass = "test-shared-archive".toCharArray()
        val records = listOf(reused, owner, b, a).map { restarted.open(it) }
        val archive = try { BackupArchive.create(records, pass) } finally { records.forEach { it.close() } }
        val restored = Vault(temporaryFolder.newFolder("restoredProfiles"), FakeKeyStore(), FakeSettings())
        restored.ensureMasterKey()
        val entries = BackupArchive.open(archive, pass)
        try {
            assertThrows(IllegalArgumentException::class.java) {
                kotlinx.coroutines.runBlocking { restored.restore(entries.last(), false) }
            }
            entries.forEach { assertTrue(restored.restore(it, false)) }
            assertEquals(setOf(a, b, reused, owner), restored.list().toSet())
            restored.unlock(reused).use { resolved ->
                assertTrue(resolved.pkcs12.isNotEmpty())
                assertTrue(resolved.migration!!.pqPkcs12!!.isNotEmpty())
            }
        } finally {
            entries.forEach { it.close() }
        }
    }

    @Test
    fun `certificate detection distinguishes the current signer from history and multiple signers`() = runTest {
        val fixture = signingFixture()
        vault.ensureMasterKey()
        val a = vault.create(request("a"))
        val b = vault.create(request("b"))
        val successor = vault.rotate(a, KeyAlgorithm.EC_P256, packages = setOf("test.classical"))
        val signed = signMigration(fixture, a, successor)
        val snapshot = requireNotNull(ApplicationCertificates.inspect(signed, 33).certificates)
        assertFalse(snapshot.matchesSource(a))
        assertTrue(snapshot.matchesSource(successor))
        assertFalse(snapshot.matchesSource(b))
        val application = InstalledApplication("test.classical", "Test", null, "2", 2L, snapshot, false, null)
        assertEquals(MigrationStatus.Historical, SigningProfiles.status(application, a, 33))
        assertEquals(MigrationStatus.Completed, SigningProfiles.status(application, successor, 33))

        val multi = File(temporaryFolder.root, "two-signers.apk")
        val configs = listOf(a, b).map { meta ->
            vault.open(meta).use {
                val key = KeyMaterial.readPkcs12(it.pkcs12, it.keystorePassword, meta.alias)
                ApkSigner.SignerConfig.Builder(meta.alias, KeyConfig.Jca(key.privateKey), key.chain).build()
            }
        }
        ApkSigner.Builder(configs).setInputApk(fixture).setOutputApk(multi)
            .setV1SigningEnabled(false).setV2SigningEnabled(true).setV3SigningEnabled(false)
            .setV4SigningEnabled(false).build().sign()
        val multiple = ApplicationCertificates.inspect(multi, 37)
        val current = requireNotNull(multiple.certificates)
        assertEquals(setOf(a.fingerprintSha256, b.fingerprintSha256), current.current.toSet())
        assertNull(current.singleCurrent)
        assertTrue(SigningProfiles.candidates(multiple, vault.list()).isEmpty())
        assertEquals(MigrationStatus.Unsupported, SigningProfiles.status(application.copy(certificates = current), a, 37))

        val certificate = KeyMaterial.fromPem(a.certificatePem)
        val expected = java.security.MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            .joinToString(":") { "%02X".format(it) }
        assertEquals(expected, a.fingerprintSha256)
        assertTrue(CertificateSnapshot(listOf(expected), emptyList()).matchesSource(a))
    }

    @Test
    fun `unsigned APK uses only an explicitly saved package association`() = runTest {
        val fixture = signingFixture()
        val unsigned = File(temporaryFolder.root, "unsigned.apk")
        java.util.zip.ZipFile(fixture).use { zip ->
            java.util.zip.ZipOutputStream(unsigned.outputStream()).use { output ->
                zip.entries().asSequence().filterNot { it.name.startsWith("META-INF/") }.forEach { entry ->
                    output.putNextEntry(java.util.zip.ZipEntry(entry.name))
                    zip.getInputStream(entry).use { it.copyTo(output) }
                    output.closeEntry()
                }
            }
        }
        val evidence = ApplicationCertificates.inspect(unsigned, 37)
        assertTrue(evidence.report.errors.toString(), evidence.report.unsigned)
        assertNull(evidence.certificates)
        vault.ensureMasterKey()
        val source = vault.create(request("unsigned-source"))
        val unrelated = vault.create(request("other-source"))
        val saved = vault.rotate(source, KeyAlgorithm.EC_P256, KeyAlgorithm.ML_DSA_65,
            setOf(requireNotNull(evidence.info.packageName)))
        vault.rotateToExisting(unrelated, saved, setOf("test.different"))
        assertEquals(listOf(saved.id), SigningProfiles.candidates(evidence, vault.list()).map { it.id })
        assertTrue(SigningProfiles.candidates(
            evidence.copy(report = evidence.report.copy(unsigned = false)), vault.list(),
        ).isEmpty())
    }

    @Test
    fun `shared UID update retains permissions and stays bound to its package`() = runTest {
        vault.ensureMasterKey()
        val source = vault.create(request("profile-manager").copy(algorithm = KeyAlgorithm.RSA_2048))
        val packageName = "io.github.miron404.apksigner.rotationtest"
        val scope = "$packageName.shared"
        val snapshot = CertificateSnapshot(listOf(source.fingerprintSha256), emptyList())
        val app = InstalledApplication(packageName, "Test profile owner", null, "1", 1,
            snapshot, false, scope, setOf(packageName))
        assertTrue(SharedUidMigration.canRotate(app, source, 37))
        assertFalse(SharedUidMigration.canRotate(app, source, 36))
        assertFalse(SharedUidMigration.canRotate(app.copy(visibleUidPackages = null), source, 37))
        assertFalse(SharedUidMigration.canRotate(app.copy(visibleUidPackages = setOf(packageName, "test.peer")), source, 37))
        val profile = vault.rotate(source, KeyAlgorithm.RSA_4096, KeyAlgorithm.ML_DSA_87, setOf(packageName), scope)
        val migration = requireNotNull(profile.migration)
        val old = migration.history.first()
        assertTrue(old.installedData && old.permission)
        assertFalse(old.sharedUid || old.rollback)
        listOf(migration.history.last(), requireNotNull(migration.postQuantum)).forEach {
            assertTrue(it.permission && it.sharedUid)
            assertFalse(it.rollback)
        }
        val reopened = Vault(root, keyStore, settings).also { it.repair() }
        assertEquals(profile, reopened.list(strict = true).single { it.id == profile.id })
        reopened.open(profile).use { portable -> assertEquals(scope, portable.meta.sharedUidScope) }
        val backupPassphrase = "shared-uid-fixture-passphrase".toCharArray()
        val archive = reopened.open(source).use { rootEntry ->
            reopened.open(profile).use { entry -> BackupArchive.create(listOf(rootEntry, entry), backupPassphrase) }
        }
        val restored = Vault(temporaryFolder.newFolder("sharedUidRestore"), FakeKeyStore(), FakeSettings())
        restored.ensureMasterKey()
        BackupArchive.open(archive, backupPassphrase).forEach { entry ->
            entry.use { assertTrue(restored.restore(it, false)) }
        }
        assertEquals(setOf(source, profile), restored.list(strict = true).toSet())
        restored.open(profile).use { assertEquals(scope, it.meta.sharedUidScope) }
        val unsigned = ApkCertificateEvidence(
            ApkInfo(packageName, 33, 2, false, sharedUserId = scope), null, null,
            VerificationReport(false, false, false, false, false, emptyList(), emptyList(), emptyList(), unsigned = true),
        )
        val identities = reopened.list()
        SharedUidMigration.validateUpdate(unsigned, app, profile, identities, 37)
        for (invalid in listOf(
            unsigned.copy(info = unsigned.info.copy(versionCode = 1)),
            unsigned.copy(info = unsigned.info.copy(sharedUserId = "test.other.uid")),
            unsigned.copy(info = unsigned.info.copy(packageName = "test.other")),
            unsigned.copy(info = unsigned.info.copy(requiresSplits = true)),
            unsigned.copy(report = unsigned.report.copy(unsigned = false)),
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                SharedUidMigration.validateUpdate(invalid, app, profile, identities, 37)
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            SharedUidMigration.validateUpdate(unsigned, app.copy(certificates = snapshot.copy(current = listOf("other"))),
                profile, identities, 37)
        }
        assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking { reopened.rotateToExisting(source, profile, setOf("test.other")) }
        }

        // The API 37 emulator job supplies standalone manifests and exercises these exact outputs.
        System.getenv("APK_SIGNER_SHARED_UID_TEST_DIR")?.let { path ->
            val directory = File(path)
            val options = SignOptions(SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false))
            val baseline = File(directory, "baseline.apk")
            SigningProfiles.sign(reopened, source, File(directory, "unsigned-1.apk"), baseline, null, options)
            val negative = reopened.rotate(source, KeyAlgorithm.RSA_4096, KeyAlgorithm.ML_DSA_87)
            val negativeOutput = File(directory, "without-permission.apk")
            SigningProfiles.sign(reopened, negative, File(directory, "unsigned-2.apk"), negativeOutput, null, options)
            assertTrue(SigningProfiles.verifyOutput(negativeOutput, null, negative, 37, app).v32)

            val update = File(directory, "unsigned-3.apk")
            val evidence = ApplicationCertificates.inspect(update, 37)
            SharedUidMigration.validateUpdate(evidence, app, profile, reopened.list(), 37)
            val output = File(directory, "with-permission.apk")
            SigningProfiles.sign(reopened, profile, update, output, null, options)
            assertTrue(SigningProfiles.verifyOutput(output, null, profile, 37, app).v32)
            val signed = ApplicationCertificates.inspect(output, 37)
            assertTrue(SigningProfiles.matchesProfile(signed, profile))
            assertEquals(listOf(profile.id), SigningProfiles.candidates(signed, reopened.list()).map { it.id })
            assertTrue(SigningProfiles.matchesSource(ApplicationCertificates.inspect(baseline, 37), source))
            val nextUpdate = File(directory, "unsigned-4.apk")
            val migratedApp = app.copy(versionCode = 3, certificates = requireNotNull(signed.certificates))
            SharedUidMigration.validateUpdate(ApplicationCertificates.inspect(nextUpdate, 37),
                migratedApp, profile, reopened.list(), 37)
            val followUp = File(directory, "hybrid-follow-up.apk")
            SigningProfiles.sign(reopened, profile, nextUpdate, followUp, null, options)
            assertTrue(SigningProfiles.verifyOutput(followUp, null, profile, 37, migratedApp).v32)
            SigningProfiles.sign(reopened, source, File(directory, "unsigned-peer.apk"), File(directory, "old-key-peer.apk"),
                null, options)
            preparePermissionFixtures(directory, reopened, source, negative, options)
            File(directory, "source.sha256").writeText(source.fingerprintSha256)
            File(directory, "terminal.sha256").writeText(requireNotNull(migration.postQuantum).fingerprint)
        }
    }

    private suspend fun preparePermissionFixtures(
        directory: File,
        vault: Vault,
        source: IdentityMeta,
        profile: IdentityMeta,
        options: SignOptions,
    ) {
        val baseline = File(directory, "permission-unsigned-1.apk")
        val renamed = File(directory, "permission-unsigned-2.apk")
        val oldInfo = ApkSigningService.inspect(baseline)
        val newInfo = ApkSigningService.inspect(renamed)
        val packageName = requireNotNull(oldInfo.packageName)
        val permission = "$packageName.SERVICE"
        assertNull(oldInfo.sharedUserId)
        assertEquals(listOf(permission), oldInfo.permissionDeclarations.map { it.name })
        assertEquals(listOf("$permission.V2"), newInfo.permissionDeclarations.map { it.name })
        val app = InstalledApplication(packageName, "Permissions test", null, "1", 1,
            CertificateSnapshot(listOf(source.fingerprintSha256), emptyList()), false, null)
        val error = assertThrows(IllegalArgumentException::class.java) {
            SigningProfiles.checkPermissionCompatibility(oldInfo, app, profile, 37) { it.name == permission }
        }
        assertTrue(error.message.orEmpty().contains(permission))
        SigningProfiles.checkPermissionCompatibility(newInfo, app, profile, 37) { it.name == permission }
        SigningProfiles.checkPermissionCompatibility(oldInfo, app, profile, 36) { it.name == permission }
        val hybrid = requireNotNull(profile.migration?.postQuantum)
        val migrated = app.copy(certificates = CertificateSnapshot(listOf(hybrid.fingerprint), emptyList()))
        SigningProfiles.checkPermissionCompatibility(oldInfo, migrated, profile, 37) { it.name == permission }

        SigningProfiles.sign(vault, source, baseline, File(directory, "permission-baseline.apk"), null, options)
        for ((input, name) in listOf(baseline to "permission-conflict", renamed to "permission-renamed")) {
            val output = File(directory, "$name.apk")
            SigningProfiles.sign(vault, profile, input, output, null, options)
            assertTrue(SigningProfiles.verifyOutput(output, null, profile, 37, app).v32)
        }
    }

    @Test
    fun `backup enumeration refuses to omit unreadable records`() = runTest {
        vault.ensureMasterKey()
        val source = vault.create(request("readable"))
        val newFormat = File(root, "${java.util.UUID.randomUUID()}.key")
        val contents = "AKR1{\"version\":99}".toByteArray()
        newFormat.writeBytes(contents)
        assertEquals(listOf(source), vault.list())
        assertThrows(io.github.miron404.apksigner.core.VaultLockedException::class.java) { vault.list(strict = true) }
        assertArrayEquals(contents, newFormat.readBytes())
    }

    @Test
    fun `new DSA and P-521 hybrid keys verify with the supported parameter sets`() = runTest {
        val fixture = signingFixture()
        vault.ensureMasterKey()
        val original = vault.create(request("supported"))
        for (algorithm in listOf(KeyAlgorithm.DSA_2048, KeyAlgorithm.EC_P521)) {
            val owner = vault.rotate(original, algorithm, KeyAlgorithm.ML_DSA_65)
            val output = signMigration(fixture, original, owner)
            assertTrue(SigningProfiles.verifyOutput(output, null, owner, 37).v32)
        }
    }

    private fun signingFixture(): File {
        val fixture = File("build/outputs/apk/debug").listFiles()?.firstOrNull { it.extension == "apk" }
        assumeTrue("Build the debug APK first", fixture != null)
        return requireNotNull(fixture)
    }

    private suspend fun signMigration(
        source: File,
        original: IdentityMeta,
        migrated: IdentityMeta,
        fallback: IdentityMeta? = null,
    ): File {
        val output = File(temporaryFolder.root, "${migrated.id}.apk")
        vault.unlock(migrated).use { identity ->
            vault.unlock(original).use { root ->
                fallback?.let { vault.unlock(it) }.use { previous ->
                    ApkSigningService.sign(
                        identity, source, output, null,
                        SignOptions(SignatureSchemes(v1 = true, v2 = true, v3 = true, v4 = false),
                            minSdkOverride = 21),
                        root, previous,
                    )
                }
            }
        }
        return output
    }

    private fun checkSigner(apk: File, sdk: Int, fingerprint: String): VerificationReport {
        val report = ApkSigningService.verify(apk, null, minSdkOverride = sdk, maxSdk = sdk)
        assertTrue("API $sdk: ${report.errors}", report.verified)
        assertEquals("API $sdk", fingerprint, report.signers.single().fingerprintSha256)
        return report
    }

    companion object {
        @BeforeClass
        @JvmStatic
        fun installProvider() {
            Bc.install()
        }
    }
}
