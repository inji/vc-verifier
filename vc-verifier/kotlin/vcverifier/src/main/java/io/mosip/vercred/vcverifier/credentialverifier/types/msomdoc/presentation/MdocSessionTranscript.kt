package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

private const val OPENID4VP_HANDOVER = "OpenID4VPHandover"
private const val DEVICE_AUTHENTICATION = "DeviceAuthentication"
private const val CBOR_ARRAY_OF_FOUR: Byte = 0x84.toByte()

/**
 * Builds the ISO 18013-5 SessionTranscript for the OpenID4VP 1.0 redirect flow
 * (OpenID4VP 1.0 Appendix B.2.6.1):
 *
 * ```
 * OpenID4VPHandoverInfo = [ clientId, nonce, jwkThumbprint / null, responseUri ]
 * OpenID4VPHandover     = [ "OpenID4VPHandover", SHA-256(CBOR(OpenID4VPHandoverInfo)) ]
 * SessionTranscript     = [ null, null, OpenID4VPHandover ]
 * ```
 *
 * The ISO 18013-7:2024 `OID4VPHandover` (with a wallet-generated mdoc nonce) and the DC API
 * handover are not supported. The values are the verifier's own request values; they are checked
 * by the caller ([io.mosip.vercred.vcverifier.PresentationVerifier]).
 */
internal object MdocSessionTranscript {

    fun openId4VpHandoverInfoHash(
        clientId: String,
        nonce: String,
        jwkThumbprint: ByteArray?,
        responseUri: String,
    ): ByteArray {
        val handoverInfo = Array().apply {
            add(UnicodeString(clientId))
            add(UnicodeString(nonce))
            add(if (jwkThumbprint != null) ByteString(jwkThumbprint) else cborNull())
            add(UnicodeString(responseUri))
        }
        return MessageDigest.getInstance("SHA-256").digest(CborDataItemUtils.toByteArray(handoverInfo))
    }

    fun build(clientId: String, nonce: String, jwkThumbprint: ByteArray?, responseUri: String): Array {
        val handover = Array().apply {
            add(UnicodeString(OPENID4VP_HANDOVER))
            add(ByteString(openId4VpHandoverInfoHash(clientId, nonce, jwkThumbprint, responseUri)))
        }
        return Array().apply {
            add(cborNull()) // DeviceEngagementBytes: not used in OpenID4VP
            add(cborNull()) // EReaderKeyBytes: not used in OpenID4VP
            add(handover)
        }
    }

    /** Not the shared [SimpleValue.NULL]: decoding a tagged null elsewhere would change the transcript. */
    private fun cborNull() = SimpleValue(SimpleValueType.NULL)

    /**
     * ISO 18013-5 §9.1.3.4: the detached COSE payload of deviceSignature,
     * `DeviceAuthenticationBytes = #6.24(bstr .cbor DeviceAuthentication)` with
     * `DeviceAuthentication = [ "DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes ]`.
     *
     * [rawDocType] and [rawDeviceNameSpaces] are spliced in exactly as received, so a wallet's
     * encoding choices cannot make a valid signature fail (or be re-encoded into a different one).
     */
    fun deviceAuthenticationBytes(
        sessionTranscript: Array,
        rawDocType: ByteArray,
        rawDeviceNameSpaces: ByteArray,
    ): ByteArray {
        val deviceAuthentication = ByteArrayOutputStream().apply {
            write(byteArrayOf(CBOR_ARRAY_OF_FOUR))
            write(CborDataItemUtils.toByteArray(UnicodeString(DEVICE_AUTHENTICATION)))
            write(CborDataItemUtils.toByteArray(sessionTranscript))
            write(rawDocType)
            write(rawDeviceNameSpaces)
        }.toByteArray()
        return CborDataItemUtils.toByteArray(
            ByteString(deviceAuthentication).apply { setTag(TAG_ENCODED_CBOR) }
        )
    }
}
