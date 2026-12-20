package io.mosip.vercred.vcverifier.credentialverifier.verifier

import com.upokecenter.cbor.CBORObject
import io.ipfs.multibase.Base16.bytesToHex
import io.ipfs.multibase.Multibase
import io.mockk.clearMocks
import io.mockk.every
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.unmockkConstructor
import io.mockk.verify
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat.CWT_VC
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.exception.PublicKeyNotFoundException
import io.mosip.vercred.vcverifier.exception.SignatureVerificationException
import io.mosip.vercred.vcverifier.exception.UnknownException
import io.mosip.vercred.vcverifier.keyResolver.PublicKeyResolverFactory
import io.mosip.vercred.vcverifier.keyResolver.types.did.DidPublicKeyResolver
import io.mosip.vercred.vcverifier.utils.Util.hexToBytes
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import testutils.mockHttpResponse
import testutils.readClasspathFile
import io.mosip.vercred.vcverifier.networkManager.FetchedResource
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient
import org.junit.jupiter.api.assertThrows
import org.springframework.util.ResourceUtils
import java.nio.file.Files
import java.math.BigInteger
import java.net.URI
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.time.Instant
import java.util.Base64
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder


@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CwtVerifierTest {

    // x5u fixtures are signed for https://issuer.example.com; the cert fetch goes through the mocked NetworkManagerClient.
    private val signerCertUrl = "https://issuer.example.com/x5u-signer-cert.der"
    private val expiredCertUrl = "https://issuer.example.com/x5u-signer-expired-cert.der"
    private val unprotectedOnlyX5uUrl = "https://issuer.example.com/leaf-cert.der"
    private val x5tX5uCertUrl = "https://issuer.example.com/x5t-x5u-leaf-cert.der"

    @BeforeAll
    fun setup() {
        mockkObject(NetworkManagerClient.Companion)
        loadMockPublicKeys()
        val certBytes = Files.readAllBytes(
            ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5u-signer-cert.der").toPath()
        )
        every { NetworkManagerClient.sendHTTPRequestForResource(signerCertUrl) } returns FetchedResource("application/pkix-cert", certBytes)
        val x5tCertBytes = Files.readAllBytes(
            ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5t-x5u-leaf-cert.der").toPath()
        )
        every { NetworkManagerClient.sendHTTPRequestForResource(x5tX5uCertUrl) } returns FetchedResource("application/pkix-cert", x5tCertBytes)
        val expiredCertBytes = Files.readAllBytes(
            ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5u-signer-expired-cert.der").toPath()
        )
        every { NetworkManagerClient.sendHTTPRequestForResource(expiredCertUrl) } returns FetchedResource("application/pkix-cert", expiredCertBytes)
    }

    @Test
    fun `should verify valid CWT via x5u COSE header`() {
        val coseHex = readClasspathFile("cwt_vc/valid-x5u-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertTrue(CwtVerifier().verify(coseHex))
    }

    @Test
    fun `should fail when x5u-resolved CWT has wrong signature`() {
        val coseHex = readClasspathFile("cwt_vc/invalid-x5u-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<SignatureVerificationException> {
            CwtVerifier().verify(coseHex)
        }
    }

    @Test
    fun `should reject x5u whose host differs from iss host`() {
        val coseHex = readClasspathFile("cwt_vc/mismatched-host-x5u-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<PublicKeyNotFoundException> {
            CwtVerifier().verify(coseHex)
        }
    }

    @Test
    fun `should reject non-https x5u`() {
        val coseHex = readClasspathFile("cwt_vc/http-x5u-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<PublicKeyNotFoundException> {
            CwtVerifier().verify(coseHex)
        }
    }

    @Test
    fun `should reject protected x5u when x5t is missing without fetching the certificate`() {
        clearMocks(NetworkManagerClient.Companion, answers = false)
        val coseHex = readClasspathFile("cwt_vc/x5u-without-x5t-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<SignatureVerificationException> {
            CwtVerifier().verify(coseHex)
        }
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(signerCertUrl) }
    }

    @Test
    fun `should reject x5t carried only in the unprotected header`() {
        clearMocks(NetworkManagerClient.Companion, answers = false)
        val token = signedX5uFixture()
        val protected = CBORObject.DecodeFromBytes(token[0].GetByteString())
        val thumbprint = protected[CBORObject.FromObject(34)]
        protected.Remove(CBORObject.FromObject(34))
        token[0] = CBORObject.FromObject(protected.EncodeToBytes())
        token[1].Add(34, thumbprint)

        val failure = assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(token)) }
        assertTrue(failure.message.orEmpty().contains("x5u requires a protected x5t"))
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(signerCertUrl) }
    }

    @Test
    fun `should reject malformed x5t without fetching a certificate`() {
        clearMocks(NetworkManagerClient.Companion, answers = false)
        val malformedHeaders = listOf(
            CBORObject.FromObject(ByteArray(32)) to "Invalid x5t header",
            CBORObject.NewArray().apply { Add(-16) } to "Invalid x5t header",
            CBORObject.NewArray().apply { Add(-16); Add("hash") } to "Invalid x5t header",
            CBORObject.NewArray().apply { Add(true); Add(ByteArray(32)) } to "Invalid x5t hash algorithm",
        )
        for ((value, message) in malformedHeaders) {
            val token = signedX5uFixture()
            val protected = CBORObject.DecodeFromBytes(token[0].GetByteString())
            protected[CBORObject.FromObject(34)] = value
            token[0] = CBORObject.FromObject(protected.EncodeToBytes())

            val failure = assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(token)) }
            assertTrue(failure.message.orEmpty().contains(message), failure.message)
        }
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(signerCertUrl) }
    }

    @Test
    fun `should reject a signed CWT with a changed claim value`() {
        val token = signedX5uFixture()
        val claims = CBORObject.DecodeFromBytes(token[2].GetByteString())
        claims[CBORObject.FromObject(2)] = CBORObject.FromObject("changed subject")
        token[2] = CBORObject.FromObject(claims.EncodeToBytes())

        assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(token)) }
    }

    @Test
    fun `should report a verification failure, not ERR_VC_EXPIRED, for an expired CWT with a bad signature`() {
        val token = signedX5uFixture()
        val claims = CBORObject.DecodeFromBytes(token[2].GetByteString())
        // exp in 1970: the CWT is expired, and changing a signed claim breaks the signature
        claims[CBORObject.FromObject(4)] = CBORObject.FromObject(1)
        token[2] = CBORObject.FromObject(claims.EncodeToBytes())

        val result = CredentialsVerifier().verify(hex(token), CWT_VC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_VERIFICATION_FAILED, result.verificationErrorCode)
    }

    @Test
    fun `should reject a changed protected x5u even if it returns the same certificate`() {
        val otherUrl = "https://issuer.example.com/another-certificate-path"
        val cert = Files.readAllBytes(
            ResourceUtils.getFile(ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5u-signer-cert.der").toPath()
        )
        every { NetworkManagerClient.sendHTTPRequestForResource(otherUrl) } returns FetchedResource("application/pkix-cert", cert)
        val token = signedX5uFixture()
        val protected = CBORObject.DecodeFromBytes(token[0].GetByteString())
        protected[CBORObject.FromObject(35)] = CBORObject.FromObject(otherUrl)
        token[0] = CBORObject.FromObject(protected.EncodeToBytes())

        assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(token)) }
    }

    @Test
    fun `should reject COSE without its required outer tags`() {
        clearMocks(NetworkManagerClient.Companion, answers = false)
        val sign1 = signedX5uFixture().UntagOne()
        val missingCwtTag = assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(sign1)) }
        assertTrue(missingCwtTag.message.orEmpty().contains("missing required CBOR tag 61"))

        val signer = CBORObject.NewArray().apply {
            Add(sign1[0]); Add(CBORObject.NewMap()); Add(sign1[3])
        }
        val sign = CBORObject.FromObjectAndTag(CBORObject.NewArray().apply {
            Add(ByteArray(0)); Add(CBORObject.NewMap()); Add(sign1[2])
            Add(CBORObject.NewArray().apply { Add(signer) })
        }, 98)
        val wrongTag = assertThrows<SignatureVerificationException> {
            CwtVerifier().verify(hex(CBORObject.FromObjectAndTag(sign, 61)))
        }
        assertTrue(wrongTag.message.orEmpty().contains("expected COSE_Sign1 tag 18"))
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(any()) }
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequest(any(), any()) }
    }

    private fun signedX5uFixture(): CBORObject = CBORObject.DecodeFromBytes(hexToBytes(readFixture("valid-x5u-cwt.hex")))

    private fun hex(token: CBORObject): String = bytesToHex(token.EncodeToBytes())

    @Test
    fun `should reject x5u carried only in the unprotected header when no protected x5t pins it`() {
        // Earlier tests already hit sendHTTPRequestForResource, so wipe the call history (keep stubs) before counting.
        clearMocks(NetworkManagerClient.Companion, answers = false)
        val coseHex = readClasspathFile("cwt_vc/unprotected-x5u-cwt.hex")
            .replace("\\s".toRegex(), "")

        val failure = assertThrows<SignatureVerificationException> { CwtVerifier().verify(coseHex) }
        assertTrue(failure.message.orEmpty().contains("x5u requires a protected x5t"))
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(unprotectedOnlyX5uUrl) }
    }

    private fun assertKeyHeaderRejected(token: CBORObject, message: String) {
        clearMocks(NetworkManagerClient.Companion, answers = false)

        val failure = assertThrows<SignatureVerificationException> { CwtVerifier().verify(hex(token)) }
        assertTrue(failure.message.orEmpty().contains(message), failure.message)
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequestForResource(signerCertUrl) }
    }

    private fun withProtectedHeader(token: CBORObject, change: (CBORObject) -> Unit): CBORObject {
        val protected = CBORObject.DecodeFromBytes(token[0].GetByteString())
        change(protected)
        token[0] = CBORObject.FromObject(protected.EncodeToBytes())
        return token
    }

    @Test
    fun `should reject x5chain in the unprotected header`() {
        val token = signedX5uFixture().also { it[1].Add(33, ByteArray(8)) }

        assertKeyHeaderRejected(token, "x5chain/x5bag are not supported")
    }

    @Test
    fun `should reject x5bag in the protected header`() {
        val token = withProtectedHeader(signedX5uFixture()) { it.Add(32, ByteArray(8)) }

        assertKeyHeaderRejected(token, "x5chain/x5bag are not supported")
    }

    @Test
    fun `should reject x5t without x5u instead of falling back to the issuer JWKS`() {
        val token = withProtectedHeader(signedX5uFixture()) { it.Remove(CBORObject.FromObject(35)) }

        assertKeyHeaderRejected(token, "x5t without x5u is not supported")
    }

    @Test
    fun `should verify CWT with unprotected x5u when protected x5t matches the certificate`() {
        val coseHex = readClasspathFile("cwt_vc/unprotected-x5u-protected-x5t-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertTrue(CwtVerifier().verify(coseHex))
    }

    @Test
    fun `should reject unprotected x5u when protected x5t does not match the certificate`() {
        val coseHex = readClasspathFile("cwt_vc/unprotected-x5u-mismatched-x5t-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<PublicKeyNotFoundException> {
            CwtVerifier().verify(coseHex)
        }
    }

    @Test
    fun `should reject protected x5u that is an integer`() {
        assertMalformedX5uRejected("invalid-x5u-protected-int-cwt.hex")
    }

    @Test
    fun `should reject protected x5u that is a boolean`() {
        assertMalformedX5uRejected("invalid-x5u-protected-bool-cwt.hex")
    }

    @Test
    fun `should reject x5u certificate that is expired`() {
        assertThrows<PublicKeyNotFoundException> { CwtVerifier().verify(readFixture("x5u-signer-expired-cwt.hex")) }
    }

    @Test
    fun `should reject an x5u certificate before its validity period`() {
        val key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val startsTomorrow = Instant.now().plusSeconds(86400)
        val headers = x5uHeaders(key, startsTomorrow, -8)
        val token = signEd25519Cwt("https://fixture-issuer.example", headers, CBORObject.NewMap(), key.private)

        val failure = assertThrows<PublicKeyNotFoundException> { CwtVerifier().verify(token) }
        assertTrue(failure.message.orEmpty().contains("certificate is not valid"))
    }

    @Test
    fun `should reject an Ed25519 certificate key with an ES256 header`() {
        val key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val headers = x5uHeaders(key, Instant.now().minusSeconds(60), -7)
        val token = signEd25519Cwt("https://fixture-issuer.example", headers, CBORObject.NewMap(), key.private)

        assertThrows<SignatureVerificationException> { CwtVerifier().verify(token) }
    }

    @Test
    fun `should reject an x5u certificate with a point outside the P-256 curve`() {
        val signer = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val coordinates = ByteArray(65).also { it[0] = 4 } // Uncompressed point (0, 0).
        val invalidKey = SubjectPublicKeyInfo(
            AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp256r1), coordinates
        )
        val headers = x5uHeaders(signer, Instant.now().minusSeconds(60), -7, invalidKey)
        val token = signEd25519Cwt("https://fixture-issuer.example", headers, CBORObject.NewMap(), signer.private)

        val failure = assertThrows<Exception> { CwtVerifier().verify(token) }
        assertTrue(failure is PublicKeyNotFoundException || failure is SignatureVerificationException, failure.message)
    }

    private fun x5uHeaders(
        key: KeyPair,
        notBefore: Instant,
        algorithm: Int,
        subjectKey: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(key.public.encoded),
    ): CBORObject {
        val name = X500Name("CN=Local Claim 169 test")
        val certificate = X509v3CertificateBuilder(name, BigInteger.ONE, Date.from(notBefore),
            Date.from(notBefore.plusSeconds(604800)), name, subjectKey)
            .build(JcaContentSignerBuilder("Ed25519").build(key.private)).encoded
        val certUrl = "https://fixture-issuer.example/certificate"
        every { NetworkManagerClient.sendHTTPRequestForResource(certUrl) } returns FetchedResource("application/pkix-cert", certificate)
        return CBORObject.NewMap().apply {
            Add(1, algorithm)
            Add(34, CBORObject.NewArray().apply {
                Add(-16)
                Add(MessageDigest.getInstance("SHA-256").digest(certificate))
            })
            Add(35, certUrl)
        }
    }

    @Test
    fun `should verify valid EC signed CWT`() {
        val coseHex = readClasspathFile("cwt_vc/valid-ec-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertTrue(CwtVerifier().verify(coseHex))
    }

    @Test
    fun `should verify Ed25519 CWT using issuer JWKS`() {
        val result = CredentialsVerifier().verify(readFixture("valid-ed25519-jwks-cwt.hex"), CWT_VC)

        assertTrue(result.verificationStatus, result.verificationMessage)
    }

    @Test
    fun `should verify legacy key discovery with supported kid variants and a did key issuer`() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val publicBytes = SubjectPublicKeyInfo.getInstance(keyPair.public.encoded).publicKeyData.bytes
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(publicBytes)
        val issuer = "https://legacy-issuer.example"
        val keyId = "legacy-signing-key"
        mockHttpResponse("$issuer/.well-known/jwks.json",
            """{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"$keyId","x":"$encoded"}]}""")
        val binaryKid = CBORObject.FromObject(keyId.toByteArray())
        val scenarios = listOf(
            binaryKid to null,
            null to binaryKid,
            null to null,
        )
        for ((protectedKid, unprotectedKid) in scenarios) {
            val protected = CBORObject.NewMap().apply { Add(1, -8) }
            val unprotected = CBORObject.NewMap()
            protectedKid?.let { protected.Add(4, it) }
            unprotectedKid?.let { unprotected.Add(4, it) }
            assertTrue(CwtVerifier().verify(signEd25519Cwt(issuer, protected, unprotected, keyPair.private)))
        }

        val textKidHeader = CBORObject.NewMap().apply { Add(1, -8); Add(4, "text-kid") }
        val rejected = assertThrows<SignatureVerificationException> {
            CwtVerifier().verify(signEd25519Cwt(issuer, textKidHeader, CBORObject.NewMap(), keyPair.private))
        }
        assertTrue(rejected.message.orEmpty().contains("must be a byte string"))

        val did = "did:key:" + Multibase.encode(Multibase.Base.Base58BTC, byteArrayOf(0xed.toByte(), 0x01) + publicBytes)
        val protected = CBORObject.NewMap().apply { Add(1, -8) }
        assertTrue(CwtVerifier().verify(signEd25519Cwt(did, protected, CBORObject.NewMap(), keyPair.private)))

        for (header in listOf(32, 33)) {
            val unprotected = CBORObject.NewMap().apply {
                Add(header, Files.readAllBytes(ResourceUtils.getFile(
                    ResourceUtils.CLASSPATH_URL_PREFIX + "cwt_vc/x5u-signer-cert.der").toPath()))
            }
            val embeddedCertRejected = assertThrows<SignatureVerificationException> {
                CwtVerifier().verify(signEd25519Cwt(issuer, protected, unprotected, keyPair.private))
            }
            assertTrue(embeddedCertRejected.message.orEmpty().contains("x5chain/x5bag are not supported"))
        }
    }

    @Test
    fun `should address a did issuer with a bare kid as a did url fragment`() {
        assertResolverInput("did:web:example.com", "ABC123", "did:web:example.com#ABC123")
    }

    @Test
    fun `should not repeat the hash when the kid already starts with one`() {
        assertResolverInput("did:web:example.com", "#key-1", "did:web:example.com#key-1")
    }

    @Test
    fun `should use a full did url kid as the verification method`() {
        assertResolverInput("did:web:example.com", "did:web:example.com#ABC123", "did:web:example.com#ABC123")
    }

    @Test
    fun `should reject a kid that the did issuer does not control`() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val foreignKids = listOf(
            "did:web:other.example",
            "did:web:other.example#key-1",
            "did:web:example.com.evil#key-1",
            "https://other.example/key",
        )

        foreignKids.forEach { kid ->
            val cwt = signEd25519Cwt("did:web:example.com", kidHeader(kid), CBORObject.NewMap(), keyPair.private)
            assertThrows<SignatureVerificationException> { CwtVerifier().verify(cwt) }
        }
    }

    @Test
    fun `should ignore a url kid for an https issuer`() {
        assertResolverInput(
            "https://issuer.example.com",
            "https://other.example/key",
            "https://issuer.example.com/.well-known/jwks.json"
        )
    }

    @Test
    fun `should use the issuer did when the kid is missing or blank`() {
        assertResolverInput("did:web:example.com", null, "did:web:example.com")
        assertResolverInput("did:web:example.com", "  ", "did:web:example.com")
    }

    @Test
    fun `should use the issuer jwks for an https issuer whatever the kid is`() {
        val jwksUri = "https://issuer.example.com/.well-known/jwks.json"
        assertResolverInput("https://issuer.example.com", "key-1", jwksUri)
        assertResolverInput("https://issuer.example.com/", null, jwksUri)
        assertResolverInput("https://issuer.example.com", "  ", jwksUri)
    }

    @Test
    fun `should verify a did web issuer by picking the key that matches the bare kid`() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        mockDidWebDocument(
            "example.com",
            decoyMethod("did:web:example.com#key-0"),
            decoyMethod("did:web:example.com#key-1"),
            signerMethod("did:web:example.com#ABC123", keyPair.public),
        )

        assertTrue(CwtVerifier().verify(signEd25519Cwt("did:web:example.com", kidHeader("ABC123"), CBORObject.NewMap(), keyPair.private)))
    }

    @Test
    fun `should reject a did web issuer when no verification method matches the kid`() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        mockDidWebDocument("example.com", decoyMethod("did:web:example.com#key-0"), decoyMethod("did:web:example.com#key-1"))

        assertThrows<UnknownException> {
            CwtVerifier().verify(signEd25519Cwt("did:web:example.com", kidHeader("ABC123"), CBORObject.NewMap(), keyPair.private))
        }
    }

    @Test
    fun `should reject a did web issuer whose document only lists the bare did as a key id`() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        mockDidWebDocument("example.com", signerMethod("did:web:example.com", keyPair.public))

        assertThrows<UnknownException> {
            CwtVerifier().verify(signEd25519Cwt("did:web:example.com", kidHeader("ABC123"), CBORObject.NewMap(), keyPair.private))
        }
    }

    private fun signEd25519Cwt(
        issuer: String,
        protected: CBORObject,
        unprotected: CBORObject,
        privateKey: PrivateKey,
    ): String {
        val headers = protected.EncodeToBytes()
        val payload = CBORObject.NewMap().apply { Add(1, issuer) }.EncodeToBytes()
        val signedData = CBORObject.NewArray().apply {
            Add("Signature1")
            Add(headers)
            Add(ByteArray(0))
            Add(payload)
        }.EncodeToBytes()
        val signature = Signature.getInstance("Ed25519").run {
            initSign(privateKey)
            update(signedData)
            sign()
        }
        val sign1 = CBORObject.NewArray().apply {
            Add(headers)
            Add(unprotected)
            Add(payload)
            Add(signature)
        }
        return hex(CBORObject.FromObjectAndTag(CBORObject.FromObjectAndTag(sign1, 18), 61))
    }

    @Test
    fun `should reject an invalid Ed25519 signature when using issuer JWKS`() {
        val coseHex = readFixture("valid-ed25519-jwks-cwt.hex")
        val lastDigit = coseHex.last().digitToInt(16) xor 1
        val invalidSignature = coseHex.dropLast(1) + lastDigit.toString(16)

        assertThrows<SignatureVerificationException> { CwtVerifier().verify(invalidSignature) }
    }

    @Test
    fun `should fail when EC CWT is verified with wrong public key`() {


        val coseHex = readClasspathFile("cwt_vc/invalid-ec-cwt.hex")
            .replace("\\s".toRegex(), "")

        assertThrows<SignatureVerificationException> {
            CwtVerifier().verify(coseHex)
        }

    }


    private fun kidHeader(kid: String?) = CBORObject.NewMap().apply {
        Add(1, -8)
        kid?.let { Add(4, CBORObject.FromObject(it.toByteArray())) }
    }

    private fun ed25519PublicBytes(publicKey: PublicKey) =
        SubjectPublicKeyInfo.getInstance(publicKey.encoded).publicKeyData.bytes

    // The factory is stubbed to hand back the signer's own key, so only the URI and kid it was called with are under test.
    private fun assertResolverInput(issuer: String, kid: String?, expectedUri: String) {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val didKey = "did:key:" + Multibase.encode(
            Multibase.Base.Base58BTC, byteArrayOf(0xed.toByte(), 0x01) + ed25519PublicBytes(keyPair.public)
        )
        val signerKey = DidPublicKeyResolver().resolve(didKey)
        mockkConstructor(PublicKeyResolverFactory::class)
        try {
            every { anyConstructed<PublicKeyResolverFactory>().get(any(), any()) } returns signerKey

            assertTrue(CwtVerifier().verify(signEd25519Cwt(issuer, kidHeader(kid), CBORObject.NewMap(), keyPair.private)))

            verify(exactly = 1) { anyConstructed<PublicKeyResolverFactory>().get(URI(expectedUri), kid) }
        } finally {
            unmockkConstructor(PublicKeyResolverFactory::class)
        }
    }

    private fun signerMethod(id: String, publicKey: PublicKey): String {
        val x = Base64.getUrlEncoder().withoutPadding().encodeToString(ed25519PublicBytes(publicKey))
        return """{"id":"$id","type":"Ed25519VerificationKey2020","publicKeyJwk":{"kty":"OKP","crv":"Ed25519","x":"$x"}}"""
    }

    private fun decoyMethod(id: String) =
        """{"id":"$id","type":"Ed25519VerificationKey2020","publicKeyMultibase":"z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"}"""

    private fun mockDidWebDocument(host: String, vararg methods: String) {
        mockHttpResponse("https://$host/.well-known/did.json", """{"verificationMethod":[${methods.joinToString(",")}]}""")
    }

    private fun readFixture(name: String) = readClasspathFile("cwt_vc/$name").replace("\\s".toRegex(), "")

    // The stubbed fallback JWKS URL must never be requested for a malformed x5u.
    private fun assertMalformedX5uRejected(fixture: String) {
        val jwksUrl = "https://issuer.example.com/.well-known/jwks.json"
        clearMocks(NetworkManagerClient.Companion, answers = false)
        every { NetworkManagerClient.sendHTTPRequest(jwksUrl, any()) } returns null

        assertThrows<SignatureVerificationException> { CwtVerifier().verify(readFixture(fixture)) }
        verify(exactly = 0) { NetworkManagerClient.sendHTTPRequest(jwksUrl, any()) }
    }

    private fun loadMockPublicKeys() {
        mockHttpResponse("https://claim169-jwks.example/.well-known/jwks.json",
            readClasspathFile("cwt_vc/public_key/jwksEd25519key.json"))
        mockHttpResponse("https://221f38cc3ffc.ngrok-free.app/v1/certify/.well-known/jwks.json", readClasspathFile("cwt_vc/public_key/jwksECkey.json"))
        mockHttpResponse("https://9c65dc69fafc.ngrok-free.app/v1/certify/.well-known/jwks.json", readClasspathFile("cwt_vc/public_key/jwksinvalidECkey.json"))
    }
}