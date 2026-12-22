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
private const val SHA256_BYTES = 32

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

    /**
     * The values are the verifier's own OpenID4VP request values, never values read from the
     * wallet's response.
     *
     * @param clientId `client_id` exactly as sent in the request, including its prefix
     *   (e.g. `x509_san_dns:verifier.example.com`).
     * @param nonce `nonce` from the request.
     * @param jwkThumbprint JWK SHA-256 thumbprint (RFC 7638) of the verifier's response-encryption key,
     *   or null when the response was not encrypted.
     * @param responseUri `response_uri` (direct_post / direct_post.jwt) or `redirect_uri` from the request.
     * @throws IllegalArgumentException when a value is blank or [jwkThumbprint] is not 32 bytes. These are
     *   mistakes in the calling verifier, not in the presentation.
     */
    fun build(clientId: String, nonce: String, jwkThumbprint: ByteArray?, responseUri: String): Array {
        require(clientId.isNotBlank()) { "clientId must not be blank" }
        require(nonce.isNotBlank()) { "nonce must not be blank" }
        require(responseUri.isNotBlank()) { "responseUri must not be blank" }
        require(jwkThumbprint == null || jwkThumbprint.size == SHA256_BYTES) {
            "jwkThumbprint must be the $SHA256_BYTES-byte SHA-256 digest, not its base64url text"
        }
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
     * [deviceNameSpacesBytes] is spliced in exactly as received, so a wallet's encoding choices cannot
     * make a valid signature fail (or be re-encoded into a different one). [docType] is plain text,
     * so it is encoded again.
     */
    fun deviceAuthenticationBytes(
        sessionTranscript: Array,
        docType: String,
        deviceNameSpacesBytes: ByteArray,
    ): ByteArray {
        val deviceAuthentication = ByteArrayOutputStream().apply {
            write(byteArrayOf(CBOR_ARRAY_OF_FOUR))
            write(CborDataItemUtils.toByteArray(UnicodeString(DEVICE_AUTHENTICATION)))
            write(CborDataItemUtils.toByteArray(sessionTranscript))
            write(CborDataItemUtils.toByteArray(UnicodeString(docType)))
            write(deviceNameSpacesBytes)
        }.toByteArray()
        return CborDataItemUtils.toByteArray(
            ByteString(deviceAuthentication).apply { setTag(TAG_ENCODED_CBOR) }
        )
    }
}
