package io.github.miron404.apksigner.core

import com.android.apksig.internal.util.DelegatingX509Certificate
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.io.InputStream
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.cert.CRL
import java.security.cert.CertPath
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.CertificateFactorySpi
import java.security.cert.X509Certificate

/** Bridges the parameter-set key names used by some X.509 providers to the SDK's JCA name. */
internal object ApksigCertificates {
    private const val X509 = "X.509"

    // apksig obtains its verifier certificate factory through JCA without a provider parameter.
    // Install a single-service provider for this process. All parsing stays with the platform's
    // original factory, and the adapter leaves the DER certificate and public key intact.
    private val provider by lazy {
        val delegate = CertificateFactory.getInstance(X509).provider
        X509Provider(delegate).also { check(Security.insertProviderAt(it, 1) == 1) }
    }

    fun install() {
        check(Security.getProvider(provider.name) === provider)
    }

    fun normalise(certificate: X509Certificate): X509Certificate {
        val key = certificate.publicKey ?: return certificate
        when (key.algorithm) {
            "RSA", "EC", "DSA", "ML-DSA" -> return certificate
        }
        val encoded = key.encoded ?: return certificate
        val algorithm = SubjectPublicKeyInfo.getInstance(encoded).algorithm.algorithm
        return when (algorithm) {
            NISTObjectIdentifiers.id_ml_dsa_65, NISTObjectIdentifiers.id_ml_dsa_87 ->
                MlDsaCertificate(certificate, key)
            else -> certificate
        }
    }

    private class MlDsaCertificate(certificate: X509Certificate, delegate: PublicKey) :
        DelegatingX509Certificate(certificate) {
        private val key = object : PublicKey {
            override fun getAlgorithm() = "ML-DSA"
            override fun getFormat() = delegate.format
            override fun getEncoded() = delegate.encoded
        }
        override fun getPublicKey(): PublicKey = key
    }

    @Suppress("DEPRECATION") // Use the Provider constructor available on older Android versions.
    private class X509Provider(delegate: Provider) : Provider(
        "APKSignerX509", 1.0, "X.509 certificate key names for apksig",
    ) {
        init {
            putService(object : Service(
                this, "CertificateFactory", X509, X509Factory::class.java.name, emptyList(), emptyMap(),
            ) {
                override fun newInstance(constructorParameter: Any?): Any =
                    X509Factory(CertificateFactory.getInstance(X509, delegate))
            })
        }
    }

    private class X509Factory(private val delegate: CertificateFactory) : CertificateFactorySpi() {
        override fun engineGenerateCertificate(input: InputStream): Certificate =
            normalise(delegate.generateCertificate(input) as X509Certificate)

        override fun engineGenerateCertificates(input: InputStream): Collection<Certificate> =
            delegate.generateCertificates(input).map { normalise(it as X509Certificate) }

        override fun engineGenerateCRL(input: InputStream): CRL = delegate.generateCRL(input)

        override fun engineGenerateCRLs(input: InputStream): Collection<CRL> = delegate.generateCRLs(input)

        override fun engineGetCertPathEncodings(): Iterator<String> = delegate.certPathEncodings

        override fun engineGenerateCertPath(input: InputStream): CertPath = delegate.generateCertPath(input)

        override fun engineGenerateCertPath(input: InputStream, encoding: String): CertPath =
            delegate.generateCertPath(input, encoding)

        override fun engineGenerateCertPath(certificates: List<Certificate>): CertPath =
            delegate.generateCertPath(certificates)
    }
}
