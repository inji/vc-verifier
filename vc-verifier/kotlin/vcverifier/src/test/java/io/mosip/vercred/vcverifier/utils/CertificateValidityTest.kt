package io.mosip.vercred.vcverifier.utils

import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_X5C_CERT_VALIDITY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_X5C_CERT_VALIDITY
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.testHelpers.X5cTestData
import io.mosip.vercred.vcverifier.testHelpers.X5cTestData.ONE_YEAR
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.time.Instant

class CertificateValidityTest {

    private fun assertRejected(certificate: java.security.cert.X509Certificate) {
        val error = assertThrows(ValidationException::class.java) {
            Util.validateCertificateValidity(certificate)
        }
        assertEquals(ERROR_MESSAGE_INVALID_X5C_CERT_VALIDITY, error.errorMessage)
        assertEquals(ERROR_CODE_INVALID_X5C_CERT_VALIDITY, error.errorCode)
    }

    @Test
    fun `should accept a certificate within its validity period`() {
        assertDoesNotThrow { Util.validateCertificateValidity(X5cTestData.validFor().certificate) }
    }

    @Test
    fun `should reject an expired certificate`() {
        val now = Instant.now()
        assertRejected(X5cTestData.validFor(now.minus(ONE_YEAR).minus(ONE_YEAR), now.minus(ONE_YEAR)).certificate)
    }

    @Test
    fun `should reject a certificate that is not yet valid`() {
        val now = Instant.now()
        assertRejected(X5cTestData.validFor(now.plus(ONE_YEAR), now.plus(ONE_YEAR).plus(ONE_YEAR)).certificate)
    }

    @Test
    fun `should allow clock skew up to the tolerance on notBefore`() {
        val certificate = X5cTestData.validFor().certificate
        val notBefore = certificate.notBefore.time

        assertNull(Util.certificateValidityProblem(certificate, notBefore - X5C_CLOCK_SKEW_TOLERANCE_MS))
        assertEquals(
            "not yet valid",
            Util.certificateValidityProblem(certificate, notBefore - X5C_CLOCK_SKEW_TOLERANCE_MS - 1)
        )
    }

    @Test
    fun `should allow clock skew up to the tolerance on notAfter`() {
        val certificate = X5cTestData.validFor().certificate
        val notAfter = certificate.notAfter.time

        assertNull(Util.certificateValidityProblem(certificate, notAfter + X5C_CLOCK_SKEW_TOLERANCE_MS))
        assertEquals(
            "expired",
            Util.certificateValidityProblem(certificate, notAfter + X5C_CLOCK_SKEW_TOLERANCE_MS + 1)
        )
    }

    @Test
    fun `sanitizeForLog replaces control characters so a certificate subject cannot forge log lines`() {
        val subject = "CN=issuer\nWARNING: forged line\r\u0000,O=Org"

        val sanitized = Util.sanitizeForLog(subject)

        assertEquals("CN=issuer WARNING: forged line  ,O=Org", sanitized)
        assertFalse(sanitized.contains('\n') || sanitized.contains('\r'))
    }
}
