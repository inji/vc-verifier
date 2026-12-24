package io.mosip.vercred.vcverifier.utils

import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator as Certs
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.KeyUsage
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.math.BigInteger

class MsoMdocVerificationHelperTest {

    private val namespace = "org.example"
    private val otherEku = "1.3.6.1.5.5.7.3.4"

    private fun countryItem(value: String, ns: String = namespace) =
        DecodedIssuerSignedItem(ns, BigInteger.ZERO, ISSUING_COUNTRY, UnicodeString(value))

    @Test
    fun `verifyKeyUsage accepts a critical digitalSignature key usage`() {
        assertDoesNotThrow { MsoMdocVerificationHelper.verifyKeyUsage(Certs.generateCertificate()) }
    }

    @Test
    fun `verifyKeyUsage rejects missing, non-critical or wrong key usage`() {
        listOf(
            Certs.generateCertificate(keyUsage = null),
            Certs.generateCertificate(keyUsageCritical = false),
            Certs.generateCertificate(keyUsage = KeyUsage.keyCertSign),
        ).forEach { certificate ->
            val exception = assertThrows(ValidationException::class.java) {
                MsoMdocVerificationHelper.verifyKeyUsage(certificate)
            }
            assertEquals(ERROR_CODE_INVALID_DS_CERT_KEY_USAGE, exception.errorCode)
        }
    }

    @Test
    fun `verifyExtendedKeyUsage accepts a critical EKU that lists the required value`() {
        assertDoesNotThrow {
            MsoMdocVerificationHelper.verifyExtendedKeyUsage(Certs.generateCertificate(), Certs.MDL_DS_EKU, "msg")
        }
    }

    @Test
    fun `verifyExtendedKeyUsage rejects missing, non-critical or different EKU with the given message`() {
        listOf(
            Certs.generateCertificate(ekuOid = null),
            Certs.generateCertificate(ekuCritical = false),
            Certs.generateCertificate(ekuOid = otherEku),
        ).forEach { certificate ->
            val exception = assertThrows(ValidationException::class.java) {
                MsoMdocVerificationHelper.verifyExtendedKeyUsage(certificate, Certs.MDL_DS_EKU, "custom message")
            }
            assertEquals(ERROR_CODE_INVALID_DS_CERT_EKU, exception.errorCode)
            assertEquals("custom message", exception.errorMessage)
        }
    }

    @Test
    fun `verifyIssuingCountry accepts a matching country`() {
        assertDoesNotThrow {
            MsoMdocVerificationHelper.verifyIssuingCountry(
                Certs.generateCertificate(subject = "C=IN,O=test"), listOf(countryItem("IN")), namespace
            )
        }
    }

    @Test
    fun `verifyIssuingCountry is skipped when not disclosed or in another namespace`() {
        val certificate = Certs.generateCertificate(subject = "C=IN,O=test")
        assertDoesNotThrow {
            MsoMdocVerificationHelper.verifyIssuingCountry(certificate, emptyList(), namespace)
            MsoMdocVerificationHelper.verifyIssuingCountry(certificate, listOf(countryItem("US", "other.ns")), namespace)
        }
    }

    @Test
    fun `verifyIssuingCountry rejects a mismatch, an empty value and a certificate without C`() {
        listOf(
            "C=IN,O=test" to "US",
            "C=IN,O=test" to "",
            "O=test" to "IN",
        ).forEach { (subject, country) ->
            val exception = assertThrows(ValidationException::class.java) {
                MsoMdocVerificationHelper.verifyIssuingCountry(
                    Certs.generateCertificate(subject = subject), listOf(countryItem(country)), namespace
                )
            }
            assertEquals(ERROR_CODE_INVALID_ISSUING_COUNTRY, exception.errorCode, "$subject / $country")
        }
    }

    @Test
    fun `extractDnAttribute returns the raw value or null when absent`() {
        val principal = Certs.generateCertificate(subject = "C=IN,ST=Jammu\\, Kashmir,O=test").subjectX500Principal
        assertEquals("IN", MsoMdocVerificationHelper.extractDnAttribute(principal, BCStyle.C))
        assertEquals("Jammu, Kashmir", MsoMdocVerificationHelper.extractDnAttribute(principal, BCStyle.ST))
        assertNull(MsoMdocVerificationHelper.extractDnAttribute(principal, BCStyle.L))
    }
}
