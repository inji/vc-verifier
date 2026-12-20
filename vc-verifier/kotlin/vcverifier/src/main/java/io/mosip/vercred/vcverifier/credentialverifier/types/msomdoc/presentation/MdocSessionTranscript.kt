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

internal const val DEVICE_RESPONSE_VERSION = "version"
internal const val DEVICE_RESPONSE_VERSION_1_0 = "1.0"
internal const val DEVICE_RESPONSE_DOCUMENTS = "documents"
internal const val DEVICE_RESPONSE_STATUS = "status"
internal const val DOCUMENT_DOC_TYPE = "docType"
internal const val DOCUMENT_ISSUER_SIGNED = "issuerSigned"
internal const val DOCUMENT_DEVICE_SIGNED = "deviceSigned"
internal const val DEVICE_SIGNED_NAME_SPACES = "nameSpaces"
internal const val DEVICE_SIGNED_DEVICE_AUTH = "deviceAuth"
internal const val DEVICE_AUTH_SIGNATURE = "deviceSignature"
internal const val DEVICE_AUTH_MAC = "deviceMac"
internal const val MSO_DEVICE_KEY_INFO = "deviceKeyInfo"
internal const val MSO_DEVICE_KEY = "deviceKey"
internal const val MSO_KEY_AUTHORIZATIONS = "keyAuthorizations"
internal const val KEY_AUTHORIZATIONS_NAME_SPACES = "nameSpaces"
internal const val KEY_AUTHORIZATIONS_DATA_ELEMENTS = "dataElements"
/** ISO 18013-5 §8.3.2.1.2.3: status 0 = OK. */
internal const val DEVICE_RESPONSE_STATUS_OK = 0L

private const val OPENID4VP_HANDOVER = "OpenID4VPHandover"
private const val DEVICE_AUTHENTICATION = "DeviceAuthentication"
private const val CBOR_ARRAY_OF_FOUR: Byte = 0x84.toByte()

/**
 * The session values the verifier used in its OpenID4VP 1.0 request. The verifier passes its own
 * values: they are never taken from the wallet's response.
 *
 * @param clientId `client_id` exactly as sent in the request, including its prefix
 *   (e.g. `x509_san_dns:verifier.example.com`).
 * @param nonce `nonce` from the request.
 * @param jwkThumbprint JWK SHA-256 thumbprint (RFC 7638) of the verifier's response-encryption key,
 *   or null when the response was not encrypted.
 * @param responseUri `response_uri` (direct_post / direct_post.jwt) or `redirect_uri` from the request.
 */
internal class OpenID4VPHandoverInput(
    val clientId: String,
    val nonce: String,
    val jwkThumbprint: ByteArray?,
    val responseUri: String,
)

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
 * handover are not supported.
 */
internal object MdocSessionTranscript {

    fun openId4VpHandoverInfoHash(input: OpenID4VPHandoverInput): ByteArray {
        val handoverInfo = Array().apply {
            add(UnicodeString(input.clientId))
            add(UnicodeString(input.nonce))
            add(input.jwkThumbprint?.let { ByteString(it) } ?: cborNull())
            add(UnicodeString(input.responseUri))
        }
        return MessageDigest.getInstance("SHA-256").digest(CborDataItemUtils.toByteArray(handoverInfo))
    }

    fun build(input: OpenID4VPHandoverInput): Array = Array().apply {
        add(cborNull()) // DeviceEngagementBytes: not used in OpenID4VP
        add(cborNull()) // EReaderKeyBytes: not used in OpenID4VP
        add(Array().apply {
            add(UnicodeString(OPENID4VP_HANDOVER))
            add(ByteString(openId4VpHandoverInfoHash(input)))
        })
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
