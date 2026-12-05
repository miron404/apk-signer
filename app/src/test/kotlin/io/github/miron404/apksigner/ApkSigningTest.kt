package io.github.miron404.apksigner

import io.github.miron404.apksigner.core.ApkSigningService
import io.github.miron404.apksigner.core.DistinguishedName
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.KeyMaterial
import io.github.miron404.apksigner.core.NewIdentityRequest
import io.github.miron404.apksigner.core.SignOptions
import io.github.miron404.apksigner.core.SignatureSchemes
import io.github.miron404.apksigner.core.UnlockedIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.UUID

/**
 * Signs a real APK end to end.
 *
 * The fixture is this app's own debug build, so the test only runs after `assembleDebug` has
 * produced one; it is skipped otherwise rather than shipping a binary blob in the repository.
 */
class ApkSigningTest {

    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun `signs and verifies with the modern schemes`() {
        val output = signFixture(SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false))
            ?: return

        val report = ApkSigningService.verify(output, null)

        assertTrue(report.errors.joinToString(" | "), report.verified)
        // apksig only verifies the newest scheme that applies to the checked platform range, so at
        // the fixture's API 33 floor v3 is the one that gets exercised.
        assertTrue(report.v3)
        assertEquals(1, report.signers.size)
    }

    @Test
    fun `signs and verifies with the jar scheme as well`() {
        val output = signFixture(SignatureSchemes(v1 = true, v2 = true, v3 = true, v4 = false))
            ?: return

        val modern = ApkSigningService.verify(output, null)
        assertTrue("at API 33: " + modern.errors.joinToString(" | "), modern.verified)

        // Only a platform range that reaches below API 24 exercises the JAR signature.
        val legacy = ApkSigningService.verify(output, null, minSdkOverride = 21)
        assertTrue("at API 21: " + legacy.errors.joinToString(" | "), legacy.verified)
        assertTrue("v1 signature was not verified", legacy.v1)
    }

    @Test
    fun `classical APK and v4 companion verify together`() {
        val source = findDebugApk()
        assumeTrue("No debug APK built yet", source != null)
        val output = File(temporaryFolder.root, "signed.apk")
        val idsig = File(temporaryFolder.root, "signed.apk.idsig")
        identity("v4").use {
            ApkSigningService.sign(
                it, requireNotNull(source), output, idsig,
                SignOptions(SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = true)),
            )
        }
        val report = ApkSigningService.verify(output, idsig)
        assertTrue(report.errors.toString(), report.verified && report.v4)
    }

    @Test
    fun `reads package metadata out of the binary manifest`() {
        val source = findDebugApk()
        assumeTrue("No debug APK built yet", source != null)
        requireNotNull(source)

        val info = ApkSigningService.inspect(source)

        assertEquals("io.github.miron404.apksigner.debug", info.packageName)
        assertTrue(info.minSdkVersion >= 33)
    }

    @Test
    fun `signed output carries the identity certificate`() {
        val source = findDebugApk()
        assumeTrue("No debug APK built yet", source != null)
        requireNotNull(source)

        val input = temporaryFolder.newFile("in.apk").also { source.copyTo(it, overwrite = true) }
        val output = File(temporaryFolder.root, "out.apk")
        val unlocked = identity("mine")
        val expected = KeyMaterial.fingerprintSha256(
            KeyMaterial.readPkcs12(unlocked.pkcs12, unlocked.keystorePassword, "mine").chain.first()
        )

        unlocked.use {
            ApkSigningService.sign(
                identity = it,
                input = input,
                output = output,
                v4Output = null,
                options = SignOptions(schemes = SignatureSchemes(v1 = false, v2 = true, v3 = true, v4 = false)),
            )
        }

        assertEquals(expected, ApkSigningService.verify(output, null).signers.single().fingerprintSha256)
    }

    @Test
    fun `rejects invalid signatures and stripping in official CTS vectors`() {
        val directory = System.getenv("APKSIG_CTS_FIXTURES")?.let(::File)
        assumeTrue("Set APKSIG_CTS_FIXTURES to the AOSP pkgsigverify fixture directory", directory != null)
        val fixtures = requireNotNull(directory)
        fun verify(name: String) = ApkSigningService.verify(File(fixtures, name), null,
            minSdkOverride = 37, maxSdk = 37)
        val valid = verify("v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk")
        assertTrue(valid.errors.toString(), valid.verified && valid.v32)
        for (name in listOf(
            "v32-mldsa-invalid-sig-rsa-2048_2-v3-rsa-2048.apk",
            "v32-mldsa-rsa-2048_2-invalid-sig-v3-rsa-2048.apk",
            "v32-sig-stripped-v3-rsa-2048.apk",
            "v32-diff-caps-in-lineage-v3-rsa-2048.apk",
        )) {
            val invalid = verify(name)
            assertTrue("$name should fail: ${invalid.errors}", !invalid.verified && invalid.errors.isNotEmpty())
        }
    }

    /** Signs the debug-build fixture, or returns null (test skipped) when there is not one. */
    private fun signFixture(schemes: SignatureSchemes): File? {
        val source = findDebugApk()
        assumeTrue("No debug APK built yet", source != null)
        requireNotNull(source)

        val input = temporaryFolder.newFile("in-${schemes.hashCode()}.apk")
            .also { source.copyTo(it, overwrite = true) }
        val output = File(temporaryFolder.root, "out-${schemes.hashCode()}.apk")
        identity("release").use { unlocked ->
            ApkSigningService.sign(
                identity = unlocked,
                input = input,
                output = output,
                v4Output = null,
                options = SignOptions(schemes = schemes),
            )
        }
        return output
    }

    private fun identity(alias: String): UnlockedIdentity {
        val material = KeyMaterial.generate(
            NewIdentityRequest(
                label = alias,
                alias = alias,
                dn = DistinguishedName(commonName = alias),
                validityYears = 30,
                algorithm = KeyAlgorithm.RSA_2048,
            )
        )
        val password = KeyMaterial.randomKeystorePassword()
        val pkcs12 = KeyMaterial.writePkcs12(alias, material.keyPair.private, material.certificate, password)
        val meta = IdentityMeta(
            id = UUID.randomUUID().toString(),
            label = alias,
            alias = alias,
            dn = DistinguishedName(commonName = alias).withDefaults(),
            algorithm = "RSA",
            keySize = 2048,
            signatureAlgorithm = KeyAlgorithm.RSA_2048.signatureAlgorithm,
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
        @BeforeClass
        @JvmStatic
        fun installProvider() {
            io.github.miron404.apksigner.core.Bc.install()
        }

        /** Unit tests run with the module directory as their working directory. */
        private fun findDebugApk(): File? =
            File("build/outputs/apk/debug")
                .listFiles { file -> file.extension == "apk" }
                ?.firstOrNull()
    }
}
