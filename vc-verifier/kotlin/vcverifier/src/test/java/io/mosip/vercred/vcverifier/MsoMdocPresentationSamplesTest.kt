package io.mosip.vercred.vcverifier

import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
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

    /**
     * @param vcCode the code of the first `vcResults` entry that is not a plain success (issuer proof),
     *   '' when every entry passed, or '-' when there is none because the DeviceResponse was rejected.
     * @param proofCode the `proofVerificationResult` code (holder proof), '' when it passed.
     */
    @ParameterizedTest(name = "{0} -> vc {1}, proof {2}")
    @CsvSource(
        "valid, '', ''",
        "valid-selective-disclosure, '', ''",
        "valid-two-documents, '', ''",
        "valid-device-signed-element, '', ''",
        // Expiry is a soft result: true with a code, as for credentials.
        "expired, ERR_VC_EXPIRED, ''",
        // Holder proof
        "wrong-nonce, '', ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-client-id, '', ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-response-uri, '', ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-jwk-thumbprint, '', ERR_INVALID_DEVICE_SIGNATURE",
        // Signed over a null jwkThumbprint, but the verifier asked for an encrypted response.
        "valid-unencrypted-response, '', ERR_INVALID_DEVICE_SIGNATURE",
        "wrong-device-key, '', ERR_INVALID_DEVICE_SIGNATURE",
        "unsupported-device-alg, '', ERR_INVALID_DEVICE_AUTH",
        "device-signature-and-mac, '', ERR_INVALID_DEVICE_AUTH",
        "missing-device-auth, '', ERR_INVALID_DEVICE_AUTH",
        "device-mac, '', ERR_UNSUPPORTED_DEVICE_AUTH",
        "missing-device-key, '', ERR_INVALID_DEVICE_KEY",
        "unauthorized-device-signed-element, '', ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT",
        // Issuer proof: the holder proof of that document cannot be checked
        "doctype-mismatch, ERR_INVALID_DOC_TYPE, ERR_HOLDER_PROOF_NOT_CHECKED",
        "tampered-element, ERR_LIKELY_TAMPERED, ERR_HOLDER_PROOF_NOT_CHECKED",
        "second-document-invalid, ERR_LIKELY_TAMPERED, ERR_HOLDER_PROOF_NOT_CHECKED",
        "invalid-issuer-signature, ERR_SIGNATURE_VERIFICATION_FAILED, ERR_HOLDER_PROOF_NOT_CHECKED",
        // Document structure
        "missing-device-signed, ERR_INVALID_DEVICE_RESPONSE, ERR_HOLDER_PROOF_NOT_CHECKED",
        "missing-issuer-signed, ERR_INVALID_DEVICE_RESPONSE, ERR_HOLDER_PROOF_NOT_CHECKED",
        // DeviceResponse structure
        "unsupported-version, -, ERR_INVALID_DEVICE_RESPONSE",
        "trailing-bytes, -, ERR_INVALID_DEVICE_RESPONSE",
        "duplicate-map-key, -, ERR_INVALID_DEVICE_RESPONSE",
        "malformed-cbor, -, ERR_INVALID_DEVICE_RESPONSE",
        "huge-declared-length, -, ERR_INVALID_DEVICE_RESPONSE",
        "deeply-nested, -, ERR_INVALID_DEVICE_RESPONSE",
        "non-zero-status, -, ERR_DEVICE_RESPONSE_STATUS",
        "missing-documents, -, ERR_DEVICE_RESPONSE_STATUS",
        "empty-documents, -, ERR_DEVICE_RESPONSE_STATUS",
    )
    fun `presentation sample gives its expected result`(name: String, vcCode: String, proofCode: String) {
        val result = verifyPresentation(name, DEFAULT_SESSION.jwkThumbprint)

        val proof = result.proofVerificationResult
        assertEquals(proofCode, proof.verificationErrorCode, proof.verificationMessage)
        assertEquals(proofCode.isEmpty(), proof.verificationStatus)
        if (vcCode == "-") {
            assertTrue(result.vcResults.isEmpty())
            return
        }
        assertTrue(result.vcResults.isNotEmpty())
        val vc = result.vcResults.map { it.verificationResult }
            .firstOrNull { !it.verificationStatus || it.verificationErrorCode.isNotEmpty() }
        assertEquals(vcCode, vc?.verificationErrorCode.orEmpty(), vc?.verificationMessage)
        if (vc != null) assertEquals(vcCode == ERROR_CODE_VC_EXPIRED, vc.verificationStatus)
    }

    @Test
    fun `unencrypted presentation sample passes with a null jwkThumbprint`() {
        val result = verifyPresentation("valid-unencrypted-response", jwkThumbprint = null)

        assertEquals("", result.proofVerificationResult.verificationErrorCode, result.proofVerificationResult.verificationMessage)
        assertTrue(result.proofVerificationResult.verificationStatus)
        assertTrue(result.vcResults.single().verificationResult.verificationStatus)
    }

    private fun verifyPresentation(name: String, jwkThumbprint: ByteArray?) =
        PresentationVerifier().verifyDeviceResponse(
            readClasspathFile("mso_mdoc/presentation/$name.b64url").trim(),
            DEFAULT_SESSION.clientId,
            DEFAULT_SESSION.nonce,
            jwkThumbprint,
            DEFAULT_SESSION.responseUri,
        )
}
