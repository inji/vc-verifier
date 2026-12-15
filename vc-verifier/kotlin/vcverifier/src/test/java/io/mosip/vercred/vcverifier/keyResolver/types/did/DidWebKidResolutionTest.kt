package io.mosip.vercred.vcverifier.keyResolver.types.did

import io.mockk.clearAllMocks
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.unmockkAll
import io.mosip.vercred.vcverifier.exception.PublicKeyResolutionFailedException
import io.mosip.vercred.vcverifier.networkManager.HttpMethod
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient.Companion.sendHTTPRequest
import io.mosip.vercred.vcverifier.testHelpers.assertPublicKey
import io.mosip.vercred.vcverifier.testHelpers.encodedEd25519PublicKey
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class DidWebKidResolutionTest {
    private val did = "did:web:example.com"
    private val didJsonUrl = "https://example.com/.well-known/did.json"

    // Same Ed25519 key as encodedEd25519PublicKey, in JWK form.
    private val targetJwk = """{"kty":"OKP","crv":"Ed25519","x":"8g9d_MB0iU2nmgb_9P4Df0TRQm5RJTmaiEk2HkZy5pE"}"""
    private val decoyMultibase = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"

    @BeforeEach
    fun setUp() {
        mockkObject(NetworkManagerClient.Companion)
    }

    @AfterEach
    fun tearDown() {
        clearAllMocks()
        unmockkAll()
    }

    @Test
    fun `should resolve the key when bare kid and did web iss match a verification method`() {
        mockDidDocument(didJsonUrl, jwkMethod("$did#ABC123"))

        val publicKey = DidPublicKeyResolver().resolve(did, "ABC123")

        assertPublicKey(publicKey, encodedEd25519PublicKey)
    }

    @Test
    fun `should pick the exact matching key when it is not the first one in the did document`() {
        mockDidDocument(
            didJsonUrl,
            multibaseMethod("$did#key-0"),
            multibaseMethod("$did#key-1"),
            jwkMethod("$did#ABC123"),
        )

        val publicKey = DidPublicKeyResolver().resolve(did, "ABC123")

        assertPublicKey(publicKey, encodedEd25519PublicKey)
    }

    @Test
    fun `should fail when no verification method matches the kid even if other keys exist`() {
        mockDidDocument(didJsonUrl, multibaseMethod("$did#key-0"), multibaseMethod("$did#key-1"))

        assertThrows<PublicKeyResolutionFailedException> {
            DidPublicKeyResolver().resolve(did, "ABC123")
        }
    }

    @Test
    fun `should fail when the document only has the bare did as a key id`() {
        mockDidDocument(didJsonUrl, multibaseMethod(did))

        assertThrows<PublicKeyResolutionFailedException> {
            DidPublicKeyResolver().resolve(did, "ABC123")
        }
    }

    @Test
    fun `should keep resolving an already complete did url without a kid`() {
        mockDidDocument(didJsonUrl, multibaseMethod("$did#key-0"), jwkMethod("$did#ABC123"))

        val publicKey = DidPublicKeyResolver().resolve("$did#ABC123")

        assertPublicKey(publicKey, encodedEd25519PublicKey)
    }

    private fun jwkMethod(id: String) = mapOf(
        "id" to id,
        "type" to "Ed25519VerificationKey2020",
        "publicKeyJwk" to targetJwk,
    )

    private fun multibaseMethod(id: String) = mapOf(
        "id" to id,
        "type" to "Ed25519VerificationKey2020",
        "publicKeyMultibase" to decoyMultibase,
    )

    private fun mockDidDocument(url: String, vararg methods: Map<String, String>) {
        every { sendHTTPRequest(url, HttpMethod.GET) } returns mapOf("verificationMethod" to methods.toList())
    }
}