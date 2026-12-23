package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.SimpleValue
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Test
import testutils.MdocDeviceResponseTestDataGenerator

class MdocSessionTranscriptTest {

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** Example from OpenID4VP 1.0, Appendix B.2.6.1 (SHA-256 of the info bytes checked against the stated hash). */
    @Test
    fun `SessionTranscript matches the OpenID4VP 1_0 example`() {
        val clientId = "x509_san_dns:example.com"
        val nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
        val jwkThumbprint = hex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047")
        val responseUri = "https://example.com/response"

        assertArrayEquals(
            hex("048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"),
            MdocSessionTranscript.openId4VpHandoverInfoHash(clientId, nonce, jwkThumbprint, responseUri)
        )
        assertArrayEquals(
            hex(
                "83f6f682714f70656e494434565048616e646f7665725820" +
                    "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
            ),
            CborDataItemUtils.toByteArray(MdocSessionTranscript.build(clientId, nonce, jwkThumbprint, responseUri))
        )
    }

    @Test
    fun `SessionTranscript matches the independent wallet-side construction`() {
        val session = MdocDeviceResponseTestDataGenerator.DEFAULT_SESSION

        assertArrayEquals(
            MdocDeviceResponseTestDataGenerator.encode(MdocDeviceResponseTestDataGenerator.sessionTranscript(session)),
            CborDataItemUtils.toByteArray(
                MdocSessionTranscript.build(session.clientId, session.nonce, session.jwkThumbprint, session.responseUri)
            )
        )
    }

    @Test
    fun `SessionTranscript keeps untagged nulls when the shared CBOR null is tagged elsewhere`() {
        fun build() = MdocSessionTranscript.build("client", "nonce", null, "https://verifier.example.com/response")
        val expected = CborDataItemUtils.toByteArray(build())

        try {
            SimpleValue.NULL.setTag(0)
            assertArrayEquals(expected, CborDataItemUtils.toByteArray(build()))
        } finally {
            SimpleValue.NULL.removeTag()
        }
    }
}
