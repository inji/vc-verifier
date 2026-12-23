package io.mosip.vercred.vcverifier.testHelpers

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.util.Base64
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicLong

/**
 * Builds x5c certificates and ES256 SD-JWTs at test time, with validity periods relative to now,
 * so certificate validity tests do not depend on the date the suite runs.
 */
object X5cTestData {

    val ONE_YEAR: Duration = Duration.ofDays(365)

    private val serial = AtomicLong(1)

    class IssuedCertificate(val certificate: X509Certificate, val keyPair: KeyPair, val subject: String)

    fun validFor(
        notBefore: Instant = Instant.now().minus(ONE_YEAR),
        notAfter: Instant = Instant.now().plus(ONE_YEAR),
        subject: String = "CN=x5c test leaf",
        issuer: IssuedCertificate? = null,
        isCa: Boolean = false,
    ): IssuedCertificate {
        val keyPair = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuer?.subject ?: subject),
            BigInteger.valueOf(serial.getAndIncrement()),
            Date.from(notBefore),
            Date.from(notAfter),
            X500Name(subject),
            keyPair.public
        )
        if (isCa) builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        val signer = JcaContentSignerBuilder("SHA256withECDSA")
            .build((issuer?.keyPair ?: keyPair).private)
        val certificate = JcaX509CertificateConverter().getCertificate(builder.build(signer))
        return IssuedCertificate(certificate, keyPair, subject)
    }

    /** An SD-JWT with no disclosures, signed by [leaf] and carrying [chain] (leaf first) as x5c. */
    fun sdJwtSignedBy(leaf: IssuedCertificate, chain: List<X509Certificate> = listOf(leaf.certificate)): String {
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("vc+sd-jwt"))
            .x509CertChain(chain.map { Base64.encode(it.encoded) })
            .build()
        val jws = JWSObject(header, Payload("""{"iss":"https://issuer.example","vct":"urn:x5c:test"}"""))
        jws.sign(ECDSASigner(leaf.keyPair.private as ECPrivateKey))
        return jws.serialize() + "~"
    }
}
