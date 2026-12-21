package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import testutils.MdocDeviceResponseTestDataGenerator
import java.security.interfaces.ECPublicKey
import co.nstant.`in`.cbor.model.Map as CborMap

class MdocSessionTranscriptTest {

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** Example from OpenID4VP 1.0, Appendix B.2.6.1 (SHA-256 of the info bytes checked against the stated hash). */
    @Test
    fun `SessionTranscript matches the OpenID4VP 1_0 example`() {
        val input = OpenID4VPHandoverInput(
            clientId = "x509_san_dns:example.com",
            nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
            jwkThumbprint = hex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"),
            responseUri = "https://example.com/response",
        )

        assertArrayEquals(
            hex("048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"),
            MdocSessionTranscript.openId4VpHandoverInfoHash(input)
        )
        assertArrayEquals(
            hex(
                "83f6f682714f70656e494434565048616e646f7665725820" +
                    "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
            ),
            CborDataItemUtils.toByteArray(MdocSessionTranscript.build(input))
        )
    }

    @Test
    fun `SessionTranscript matches the independent wallet-side construction`() {
        val session = MdocDeviceResponseTestDataGenerator.DEFAULT_SESSION
        val input = OpenID4VPHandoverInput(session.clientId, session.nonce, session.jwkThumbprint, session.responseUri)

        assertArrayEquals(
            MdocDeviceResponseTestDataGenerator.encode(MdocDeviceResponseTestDataGenerator.sessionTranscript(session)),
            CborDataItemUtils.toByteArray(MdocSessionTranscript.build(input))
        )
    }

    @Test
    fun `SessionTranscript keeps untagged nulls when the shared CBOR null is tagged elsewhere`() {
        val input = OpenID4VPHandoverInput("client", "nonce", null, "https://verifier.example.com/response")
        val expected = CborDataItemUtils.toByteArray(MdocSessionTranscript.build(input))

        try {
            SimpleValue.NULL.setTag(0)
            assertArrayEquals(expected, CborDataItemUtils.toByteArray(MdocSessionTranscript.build(input)))
        } finally {
            SimpleValue.NULL.removeTag()
        }
    }

    @Test
    fun `map values keep number and text keys apart`() {
        val map = CborMap().apply {
            put(UnsignedInteger(1), UnicodeString("number"))
            put(UnicodeString("1"), UnicodeString("text"))
        }

        assertEquals(mapOf(1L to "number", "1" to "text"), map.toKotlinValue())
    }

    @Test
    fun `map keys that convert to the same value are rejected`() {
        val map = CborMap().apply {
            put(SimpleValue(SimpleValueType.NULL), UnicodeString("A"))
            put(SimpleValue(SimpleValueType.UNDEFINED), UnicodeString("B"))
        }

        assertThrows<ValidationException> { map.toKotlinValue() }
        assertEquals(mapOf(1L to "int", "1" to "text"), CborMap().apply {
            put(UnsignedInteger(1), UnicodeString("int"))
            put(UnicodeString("1"), UnicodeString("text"))
        }.toKotlinValue())
    }

    @Test
    fun `null and undefined become null but an unassigned simple value is rejected`() {
        assertEquals(null, SimpleValue(SimpleValueType.NULL).toKotlinValue())
        assertEquals(null, SimpleValue(SimpleValueType.UNDEFINED).toKotlinValue())
        assertThrows<ValidationException> { SimpleValue(5).toKotlinValue() }
    }

    @Test
    fun `P-256 COSE_Key decodes to the same public key`() {
        val keyPair = MdocDeviceResponseTestDataGenerator.newDeviceKeyPair()
        val publicKey = keyPair.public as ECPublicKey

        val decoded = MdocDeviceKey.toPublicKey(MdocDeviceResponseTestDataGenerator.coseKey(publicKey)) as ECPublicKey

        assertEquals(publicKey.w, decoded.w)
    }

    @Test
    fun `COSE_Key off the curve, of another curve or key type is rejected`() {
        val valid = MdocDeviceResponseTestDataGenerator.coseKey(
            MdocDeviceResponseTestDataGenerator.newDeviceKeyPair().public as ECPublicKey
        )
        val offCurve = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(NegativeInteger(-3), ByteString(ByteArray(32) { 1 }))
        }
        val p384 = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(NegativeInteger(-1), UnsignedInteger(2))
        }
        val okp = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(UnsignedInteger(1), UnsignedInteger(1))
        }

        listOf(offCurve, p384, okp, null, CborMap()).forEach { key ->
            val exception = assertThrows<ValidationException> { MdocDeviceKey.toPublicKey(key) }
            assertEquals(ERROR_CODE_INVALID_DEVICE_KEY, exception.errorCode)
        }
    }
}
