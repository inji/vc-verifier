package io.mosip.vercred.vcverifier.keyResolver.types.x509

import com.upokecenter.cbor.CBORObject
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.verify
import io.mosip.vercred.vcverifier.exception.PublicKeyNotFoundException
import io.mosip.vercred.vcverifier.networkManager.FetchedResource
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import org.springframework.util.ResourceUtils
import java.io.ByteArrayInputStream
import java.net.URI
import java.net.UnknownHostException
import java.nio.file.Files
import java.security.cert.CertificateFactory

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class X5uPublicKeyResolverTest {

    private val x5u = "https://issuer.example.com/leaf-cert.der"
    private val issuer = URI("https://issuer.example.com")

    // Taken from `openssl x509 -outform DER | openssl dgst -sha256` on x5u-leaf-cert.der, not from the code under test.
    private val leafSha256 = hexToBytes("b6ff8639ed5b86dd9d0ed9b8cc84383ae0598e082d7ba50ea21708c44ca5ca21")

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @BeforeAll
    fun setup() {
        mockkObject(NetworkManagerClient.Companion)
        val certBytes = Files.readAllBytes(
            ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5u-leaf-cert.der").toPath()
        )
        every { NetworkManagerClient.sendHTTPRequestForResource(x5u) } returns FetchedResource("application/pkix-cert", certBytes)
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("p7")) } returns
                FetchedResource("application/pkcs7-mime; smime-type=\"certs-only\"", classpathBytes("cwt_vc/x5u-leaf-cert.p7b"))
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("cose")) } returns
                FetchedResource("application/cose-x509", classpathBytes("cwt_vc/x5u-leaf-cert.cose"))
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("cose-chain")) } returns
                FetchedResource("application/cose-x509; usage=chain", classpathBytes("cwt_vc/x5u-leaf-cert.cose"))
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("pem-type")) } returns
                FetchedResource("application/x-pem-file", certBytes)
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("no-type")) } returns
                FetchedResource(null, certBytes)
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("pem-body")) } returns
                FetchedResource("application/pkix-cert", pemOf(certBytes).toByteArray())
        every { NetworkManagerClient.sendHTTPRequestForResource(urlFor("two-certs")) } returns
                FetchedResource("application/cose-x509", classpathBytes("cwt_vc/x5u-leaf-cert.cose") + classpathBytes("cwt_vc/x5u-leaf-cert.cose"))
    }

    private fun urlFor(name: String) = "https://issuer.example.com/$name"

    private fun classpathBytes(path: String): ByteArray =
        Files.readAllBytes(ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + path).toPath())

    private fun pemOf(der: ByteArray): String =
        "-----BEGIN CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) +
                "\n-----END CERTIFICATE-----\n"

    @Test
    fun `returns key when x5t matches the fetched cert`() {
        assertNotNull(X5uPublicKeyResolver().resolve(x5u, issuer, X5tHash(-16L, leafSha256)))
    }

    @Test
    fun `accepts text sha-256 algorithm name`() {
        assertNotNull(X5uPublicKeyResolver().resolve(x5u, issuer, X5tHash("sha-256", leafSha256)))
    }

    @Test
    fun `still resolves when no x5t is present`() {
        assertNotNull(X5uPublicKeyResolver().resolve(x5u, issuer))
    }

    @Test
    fun `rejects cert whose hash differs from x5t`() {
        val tampered = leafSha256.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows<PublicKeyNotFoundException> {
            X5uPublicKeyResolver().resolve(x5u, issuer, X5tHash(-16L, tampered))
        }
    }

    @Test
    fun `accepts pkcs7-mime certs-only`() {
        assertNotNull(X5uPublicKeyResolver().resolve(urlFor("p7"), issuer, X5tHash(-16L, leafSha256)))
    }

    @Test
    fun `accepts cose-x509 and cose-x509 with usage chain`() {
        assertNotNull(X5uPublicKeyResolver().resolve(urlFor("cose"), issuer, X5tHash(-16L, leafSha256)))
        assertNotNull(X5uPublicKeyResolver().resolve(urlFor("cose-chain"), issuer, X5tHash(-16L, leafSha256)))
    }

    @Test
    fun `rejects media types outside the RFC 9360 list`() {
        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(urlFor("pem-type"), issuer, X5tHash(-16L, leafSha256)) }
        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(urlFor("no-type"), issuer, X5tHash(-16L, leafSha256)) }
    }

    @Test
    fun `rejects a PEM body served as pkix-cert`() {
        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(urlFor("pem-body"), issuer, X5tHash(-16L, leafSha256)) }
    }

    @Test
    fun `rejects several certificates when there is no x5t to pick one`() {
        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(urlFor("two-certs"), issuer) }
        assertNotNull(X5uPublicKeyResolver().resolve(urlFor("two-certs"), issuer, X5tHash(-16L, leafSha256)))
    }

    @Test
    fun `selects the thumbprint match from a multi-certificate bundle`() {
        val factory = CertificateFactory.getInstance("X.509")
        val first = factory.generateCertificate(ByteArrayInputStream(classpathBytes("cwt_vc/x5u-signer-cert.der")))
        val leaf = factory.generateCertificate(ByteArrayInputStream(classpathBytes("cwt_vc/x5u-leaf-cert.der")))
        val bundles = listOf(
            FetchedResource("application/pkcs7-mime; smime-type=certs-only",
                factory.generateCertPath(listOf(first, leaf)).getEncoded("PKCS7")),
            FetchedResource("application/cose-x509; usage=chain",
                CBORObject.FromObject(first.encoded).EncodeToBytes() + CBORObject.FromObject(leaf.encoded).EncodeToBytes()),
        )
        val url = urlFor("multiple-certs")
        for (bundle in bundles) {
            every { NetworkManagerClient.sendHTTPRequestForResource(url) } returns bundle
            assertEquals(leaf.publicKey, X5uPublicKeyResolver().resolve(url, issuer, X5tHash(-16L, leafSha256)))
        }
    }

    @Test
    fun `accepts ten certificates and rejects empty or oversized bundles`() {
        val certificate = classpathBytes("cwt_vc/x5u-leaf-cert.cose")
        val url = urlFor("certificate-count")
        val resolver = X5uPublicKeyResolver()
        val hash = X5tHash(-16L, leafSha256)
        every { NetworkManagerClient.sendHTTPRequestForResource(url) } returns
            FetchedResource("application/cose-x509", ByteArray(certificate.size * 10) { certificate[it % certificate.size] })
        assertNotNull(resolver.resolve(url, issuer, hash))
        for (count in listOf(0, 11)) {
            every { NetworkManagerClient.sendHTTPRequestForResource(url) } returns
                FetchedResource("application/cose-x509", ByteArray(certificate.size * count) { certificate[it % certificate.size] })
            val failure = assertThrows<PublicKeyNotFoundException> { resolver.resolve(url, issuer, hash) }
            assertTrue(failure.message.orEmpty().contains("Unexpected number of certificates: $count"))
        }
    }

    @Test
    fun `rejects malformed cose-x509 byte strings`() {
        val url = urlFor("invalid-cose")
        val malformedBodies = listOf(
            byteArrayOf(0x01) to "item must be a CBOR byte string",
            byteArrayOf(0x59, 0x01) to "Truncated CBOR length",
            byteArrayOf(0x5f, 0xff.toByte()) to "Unsupported CBOR length encoding",
        )
        for ((body, message) in malformedBodies) {
            every { NetworkManagerClient.sendHTTPRequestForResource(url) } returns FetchedResource("application/cose-x509", body)
            val failure = assertThrows<PublicKeyNotFoundException> {
                X5uPublicKeyResolver().resolve(url, issuer, X5tHash(-16L, leafSha256))
            }
            assertTrue(failure.message.orEmpty().contains(message), failure.message)
        }
    }

    @Test
    fun `reports the certificate lookup error when the host cannot resolve`() {
        val url = urlFor("unresolvable-host")
        every { NetworkManagerClient.sendHTTPRequestForResource(url) } throws UnknownHostException("unresolvable issuer")
        val failure = assertThrows<PublicKeyNotFoundException> {
            X5uPublicKeyResolver().resolve(url, issuer, X5tHash(-16L, leafSha256))
        }
        assertTrue(failure.message.orEmpty().contains("unresolvable issuer"))
    }

    @Test
    fun `rejects unsupported x5t hash algorithm`() {
        assertThrows<PublicKeyNotFoundException> {
            X5uPublicKeyResolver().resolve(x5u, issuer, X5tHash(-43L, leafSha256))
        }
    }

    @Test
    fun `rejects x5u with user info without fetching it`() {
        val withUserInfo = "https://evil.example.net@issuer.example.com/leaf-cert.der"

        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(withUserInfo, issuer, X5tHash(-16L, leafSha256)) }

        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(withUserInfo) }
    }

    @Test
    fun `rejects x5u longer than 2048 characters without fetching it`() {
        val tooLong = urlFor("a".repeat(2048))

        assertThrows<PublicKeyNotFoundException> { X5uPublicKeyResolver().resolve(tooLong, issuer, X5tHash(-16L, leafSha256)) }

        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(tooLong) }
    }

    @Test
    fun `accepts x5u on another port of the issuer host`() {
        val otherPort = "https://issuer.example.com:8443/leaf-cert.der"
        every { NetworkManagerClient.sendHTTPRequestForResource(otherPort) } returns
                FetchedResource("application/pkix-cert", classpathBytes("cwt_vc/x5u-leaf-cert.der"))

        val key = X5uPublicKeyResolver().resolve(otherPort, issuer, X5tHash(-16L, leafSha256))

        assertNotNull(key)
    }

    @Test
    fun `compares issuer and certificate hosts case insensitively without treating subdomains or IPs as aliases`() {
        val resolver = X5uPublicKeyResolver()
        val hash = X5tHash(-16L, leafSha256)
        val mixedCase = "https://ISSUER.example.com/leaf-cert.der"
        every { NetworkManagerClient.sendHTTPRequestForResource(mixedCase) } returns
            FetchedResource("application/pkix-cert", classpathBytes("cwt_vc/x5u-leaf-cert.der"))
        assertNotNull(resolver.resolve(mixedCase, issuer, hash))

        for (host in listOf("other.example.com", "certs.issuer.example.com", "127.0.0.1")) {
            val url = "https://$host/leaf-cert.der"
            val failure = assertThrows<PublicKeyNotFoundException> { resolver.resolve(url, issuer, hash) }
            assertTrue(failure.message.orEmpty().contains("host must match"))
            verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(url) }
        }
    }
}
