package io.mosip.vercred.vcverifier

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import testutils.MdocDeviceResponseTestDataGenerator.DEFAULT_SESSION
import testutils.readClasspathFile

/**
 * Runs the static samples in `src/test/resources/mso_mdoc/presentation` through the public API. Each
 * failing sample is a valid DeviceResponse with one change, so it fails only the validation it is
 * named after. See the README in `mso_mdoc`.
 */
internal class MsoMdocPresentationSamplesTest {

    @ParameterizedTest(name = "{0} -> {1} {2}")
    @CsvSource(
        "valid, true, ''",
        "valid-selective-disclosure, true, ''",
        "valid-two-documents, true, ''",
        "valid-device-signed-element, true, ''",
        // Expiry is a soft result: true with a code, as for credentials.
        "expired, true, ERR_VC_EXPIRED",
        // Holder proof
        "wrong-nonce, false, ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-client-id, false, ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-response-uri, false, ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-jwk-thumbprint, false, ERR_INVALID_DEVICE_SIGNATURE",
        // Signed over a null jwkThumbprint, but the verifier asked for an encrypted response.
        "valid-unencrypted-response, false, ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-device-key, false, ERR_INVALID_DEVICE_SIGNATURE",
        "unsupported-device-alg, false, ERR_INVALID_DEVICE_SIGNATURE",
        "device-signature-and-mac, false, ERR_INVALID_DEVICE_SIGNATURE",
        "missing-device-auth, false, ERR_INVALID_DEVICE_SIGNATURE",
        "device-mac, false, ERR_UNSUPPORTED_DEVICE_AUTH",
        "missing-device-key, false, ERR_INVALID_DEVICE_KEY",
        "unauthorized-device-signed-element, false, ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT",
        // Issuer proof
        "doctype-mismatch, false, ERR_INVALID_DOC_TYPE",
        "tampered-element, false, ERR_LIKELY_TAMPERED",
        "second-document-invalid, false, ERR_LIKELY_TAMPERED",
        "invalid-issuer-signature, false, ERR_SIGNATURE_VERIFICATION_FAILED",
        // DeviceResponse structure
        "unsupported-version, false, ERR_INVALID_DEVICE_RESPONSE",
        "missing-device-signed, false, ERR_INVALID_DEVICE_RESPONSE",
        "missing-issuer-signed, false, ERR_INVALID_DEVICE_RESPONSE",
        "trailing-bytes, false, ERR_INVALID_DEVICE_RESPONSE",
        "duplicate-map-key, false, ERR_INVALID_DEVICE_RESPONSE",
        "malformed-cbor, false, ERR_INVALID_DEVICE_RESPONSE",
        "huge-declared-length, false, ERR_INVALID_DEVICE_RESPONSE",
        "deeply-nested, false, ERR_INVALID_DEVICE_RESPONSE",
        "non-zero-status, false, ERR_DEVICE_RESPONSE_STATUS",
        "missing-documents, false, ERR_DEVICE_RESPONSE_STATUS",
        "empty-documents, false, ERR_DEVICE_RESPONSE_STATUS",
    )
    fun `presentation sample gives its expected result`(name: String, status: Boolean, errorCode: String) {
        val result = verifyPresentation(name, DEFAULT_SESSION.jwkThumbprint)

        assertEquals(errorCode, result.verificationErrorCode, result.verificationMessage)
        assertEquals(status, result.verificationStatus)
    }

    @Test
    fun `unencrypted presentation sample passes with a null jwkThumbprint`() {
        val result = verifyPresentation("valid-unencrypted-response", jwkThumbprint = null)

        assertEquals("", result.verificationErrorCode, result.verificationMessage)
        assertEquals(true, result.verificationStatus)
    }

    private fun verifyPresentation(name: String, jwkThumbprint: ByteArray?) =
        PresentationVerifier().verifyMsoMdocPresentation(
            readClasspathFile("mso_mdoc/presentation/$name.b64url").trim(),
            DEFAULT_SESSION.clientId,
            DEFAULT_SESSION.nonce,
            jwkThumbprint,
            DEFAULT_SESSION.responseUri,
        ).verificationResult
}
