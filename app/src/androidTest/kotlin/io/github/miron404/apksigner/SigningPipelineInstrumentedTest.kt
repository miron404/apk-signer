package io.github.miron404.apksigner

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.ApplicationCertificates
import io.github.miron404.apksigner.core.SigningProfiles
import io.github.miron404.apksigner.core.Bc
import io.github.miron404.apksigner.core.DistinguishedName
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.KeyMaterial
import io.github.miron404.apksigner.core.MigrationMaterial
import io.github.miron404.apksigner.core.NewIdentityRequest
import io.github.miron404.apksigner.core.SelfUpdate
import io.github.miron404.apksigner.core.SigningMigration
import io.github.miron404.apksigner.core.SignOptions
import io.github.miron404.apksigner.core.SignatureSchemes
import io.github.miron404.apksigner.core.UnlockedIdentity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import kotlin.system.measureTimeMillis

/**
 * Runs the whole signing pipeline on a device, using the app's own installed APK as the fixture.
 *
 * The JVM tests cover the same code but with the JDK's providers. Here the key comes from
 * Conscrypt, the PKCS#12 round trip goes through BouncyCastle, and the signature is produced on
 * ART — the exact combination a user's phone runs, and the one place a provider mismatch between
 * those three would show up.
 */
@RunWith(AndroidJUnit4::class)
class SigningPipelineInstrumentedTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var workDir: File

    @Before
    fun setUp() {
        workDir = File(context.cacheDir, "pipeline-test").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        workDir.deleteRecursively()
    }

    @Test
    fun signsAndVerifiesTheInstalledApk() {
        val source = File(context.applicationInfo.sourceDir)
        assertTrue("Installed APK is not readable", source.canRead())

        val output = File(workDir, "signed.apk")
        val identity = identity(KeyAlgorithm.RSA_2048)

        val elapsed = measureTimeMillis {
            identity.use {
                ApkSigningService.sign(
                    identity = it,
                    input = source,
                    output = output,
                    v4Output = null,
                    options = SignOptions(
                        schemes = SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false),
                    ),
                )
            }
        }
        Log.i(TAG, "signed ${source.length() / 1024}KB APK in ${elapsed}ms")

        val report = ApkSigningService.verify(output, null)
        assertTrue(report.errors.joinToString(" | "), report.verified)
        assertTrue(report.v3)
    }

    @Test
    fun conscryptKeysSurviveTheKeystoreRoundTrip() {
        // Generation is Conscrypt, storage is BouncyCastle: the two must agree on the encoding.
        listOf(KeyAlgorithm.RSA_2048, KeyAlgorithm.EC_P256).forEach { algorithm ->
            val material = KeyMaterial.generate(request(algorithm))
            val password = KeyMaterial.randomKeystorePassword()

            val encoded = KeyMaterial.writePkcs12(
                "roundtrip",
                material.keyPair.private,
                material.certificate,
                password,
            )
            val loaded = KeyMaterial.readPkcs12(encoded, password, "roundtrip")

            assertEquals(
                "$algorithm certificate changed across the keystore",
                material.certificate,
                loaded.chain.first(),
            )
        }
    }

    @Test
    fun inspectReadsTheInstalledApkManifest() {
        val info = ApkSigningService.inspect(File(context.applicationInfo.sourceDir))

        assertEquals(context.packageName, info.packageName)
        assertTrue(info.minSdkVersion >= 33)
    }

    @Test
    fun verifiesHybridSigningWithAndroidProviders() {
        val source = File(context.applicationInfo.sourceDir)
        val output = File(workDir, "hybrid.apk")
        identity(KeyAlgorithm.RSA_2048).use { root ->
            identity(KeyAlgorithm.EC_P256).use { classical ->
                identity(KeyAlgorithm.ML_DSA_65).use { pq ->
                    fun load(identity: UnlockedIdentity) = KeyMaterial.readPkcs12(
                        identity.pkcs12, identity.keystorePassword, identity.meta.alias,
                    )
                    val baseline = load(root)
                    val pqKey = load(pq)
                    val classicalLineage = SigningMigration.extend(baseline, load(classical), null)
                    val pqLineage = SigningMigration.extend(baseline, pqKey, null)
                    val profile = SigningMigration.describe(
                        SigningMigration.read(classicalLineage), SigningMigration.read(pqLineage),
                    )
                    val pqStore = KeyMaterial.writePkcs12(
                        classical.meta.alias, pqKey.privateKey, pqKey.chain.first(), classical.keystorePassword,
                    )
                    UnlockedIdentity(
                        classical.meta.copy(migration = profile), classical.keystorePassword.copyOf(),
                        classical.pkcs12.copyOf(), MigrationMaterial(classicalLineage, pqLineage, pqStore),
                    ).use { hybrid ->
                        ApkSigningService.sign(
                            hybrid, source, output, null,
                            SignOptions(SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false)),
                            root = root,
                        )
                    }
                    val report = ApkSigningService.verify(output, null, minSdkOverride = 37, maxSdk = 37)
                    assertTrue(report.errors.joinToString(), report.verified && report.v32)
                    assertEquals(pq.meta.fingerprintSha256, report.signers.single().fingerprintSha256)
                }
            }
        }
    }

    @Test
    fun installedCertificateMatchesTheSignerOnThisDevice() {
        val sdk = android.os.Build.VERSION.SDK_INT
        val apk = File(context.applicationInfo.sourceDir)
        val report = ApkSigningService.verify(apk, null, minSdkOverride = sdk, maxSdk = sdk)
        assertTrue(report.errors.toString(), report.verified)
        assertEquals(report.signers.single().fingerprintSha256, SelfUpdate(context).installed().fingerprint)
    }

    @Test
    fun packageManagerAndVerifiedApkExposeTheSameCurrentCertificate() {
        val installed = requireNotNull(ApplicationCertificates(context).installed(context.packageName))
        val evidence = ApplicationCertificates.inspect(File(context.applicationInfo.sourceDir))
        assertEquals(installed.packageName, evidence.info.packageName)
        assertEquals(installed.versionCode, evidence.info.versionCode)
        assertEquals(installed.certificates?.current, evidence.certificates?.current)
        assertTrue(requireNotNull(installed.certificates).algorithms.isNotEmpty())
        assertEquals(SelfUpdate(context).installed().fingerprint, evidence.certificates?.singleCurrent)
    }

    @Test
    fun hybridCertificateDetectionUsesTheAndroidVersionAndRetainsIndependentAncestry() {
        val input = File(context.applicationInfo.sourceDir)
        identity(KeyAlgorithm.RSA_4096).use { classical ->
            identity(KeyAlgorithm.ML_DSA_87).use { pq ->
                fun load(key: UnlockedIdentity) = KeyMaterial.readPkcs12(key.pkcs12, key.keystorePassword, key.meta.alias)
                for (rootAlgorithm in listOf(KeyAlgorithm.RSA_2048, KeyAlgorithm.EC_P256)) {
                    identity(rootAlgorithm).use { root ->
                        val parent = load(root)
                        val history = SigningMigration.extend(parent, load(classical), null)
                        val pqKey = load(pq)
                        val pqHistory = SigningMigration.extend(parent, pqKey, null)
                        val profile = SigningMigration.describe(SigningMigration.read(history), SigningMigration.read(pqHistory))
                        val target = classical.meta.copy(migration = profile)
                        val pqStore = KeyMaterial.writePkcs12(target.alias, pqKey.privateKey, pqKey.chain.first(),
                            classical.keystorePassword)
                        val output = File(workDir, "${rootAlgorithm.name}-shared.apk")
                        UnlockedIdentity(target, classical.keystorePassword.copyOf(), classical.pkcs12.copyOf(),
                            MigrationMaterial(history, pqHistory, pqStore)).use { hybrid ->
                            ApkSigningService.sign(hybrid, input, output, null,
                                SignOptions(SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false)), root)
                        }
                        val older = ApplicationCertificates.inspect(output, 36)
                        val current = ApplicationCertificates.inspect(output, 37)
                        assertEquals(root.meta.fingerprintSha256, older.certificates?.singleCurrent)
                        assertEquals(pq.meta.fingerprintSha256, current.certificates?.singleCurrent)
                        assertEquals(listOf(root.meta.fingerprintSha256, classical.meta.fingerprintSha256,
                            pq.meta.fingerprintSha256), current.certificates?.history)
                        assertTrue(SigningProfiles.matchesProfile(current, target))
                    }
                }
            }
        }
    }

    private fun request(algorithm: KeyAlgorithm) = NewIdentityRequest(
        label = "pipeline",
        alias = "pipeline",
        dn = DistinguishedName(commonName = "pipeline"),
        validityYears = 30,
        algorithm = algorithm,
    )

    private fun identity(algorithm: KeyAlgorithm): UnlockedIdentity {
        val material = KeyMaterial.generate(request(algorithm))
        val password = KeyMaterial.randomKeystorePassword()
        val pkcs12 = KeyMaterial.writePkcs12(
            "pipeline",
            material.keyPair.private,
            material.certificate,
            password,
        )
        val meta = IdentityMeta(
            id = UUID.randomUUID().toString(),
            label = "pipeline",
            alias = "pipeline",
            dn = DistinguishedName(commonName = "pipeline").withDefaults(),
            algorithm = algorithm.jcaName,
            keySize = algorithm.keySize,
            signatureAlgorithm = algorithm.signatureAlgorithm,
            serialNumberHex = material.certificate.serialNumber.toString(16),
            createdAt = 0,
            notBefore = material.certificate.notBefore.time,
            notAfter = material.certificate.notAfter.time,
            certificatePem = KeyMaterial.toPem(material.certificate),
            fingerprintSha256 = KeyMaterial.fingerprintSha256(material.certificate),
        )
        return UnlockedIdentity(meta, password, pkcs12)
    }

    companion object {
        private const val TAG = "ApkSignerTiming"

        @BeforeClass
        @JvmStatic
        fun installProvider() {
            Bc.install()
        }
    }
}
