package io.mosip.vercred.vcverifier.utils

import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_VALID_FROM_MSO
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUE_DATE_FORMAT
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALIDITY_INFO
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.math.BigInteger

class MsoMdocValidationHelperTest {

    private fun item(identifier: String, value: UnicodeString) =
        DecodedIssuerSignedItem("org.example", BigInteger.ZERO, identifier, value)

    private fun msoWithValidFrom(validFrom: String?) = Map().apply {
        put(
            UnicodeString(VALIDITY_INFO),
            Map().apply {
                validFrom?.let { put(UnicodeString("validFrom"), UnicodeString(it).apply { setTag(0) }) }
            },
        )
    }

    @Test
    fun `validateIssueDate reports an issue_date that is neither a full-date nor a tdate`() {
        val exception = assertThrows(ValidationException::class.java) {
            MsoMdocValidationHelper.validateIssueDate(
                msoWithValidFrom("2025-06-01T00:00:00Z"),
                listOf(item(ISSUE_DATE, UnicodeString("2024-13-45"))),
            )
        }
        assertEquals(ERROR_CODE_INVALID_ISSUE_DATE, exception.errorCode)
        assertEquals(ERROR_MESSAGE_INVALID_ISSUE_DATE_FORMAT, exception.errorMessage)
    }

    @Test
    fun `validateIssueDate reports a missing or invalid validFrom`() {
        listOf(null, "not-a-date").forEach { validFrom ->
            val exception = assertThrows(ValidationException::class.java) {
                MsoMdocValidationHelper.validateIssueDate(
                    msoWithValidFrom(validFrom),
                    listOf(item(ISSUE_DATE, UnicodeString("2024-01-01"))),
                )
            }
            assertEquals(ERROR_CODE_INVALID_VALID_FROM_MSO, exception.errorCode, "validFrom=$validFrom")
        }
    }

    @Test
    fun `validateIssueDate skips when issue_date is not disclosed`() {
        assertDoesNotThrow { MsoMdocValidationHelper.validateIssueDate(msoWithValidFrom(null), emptyList()) }
    }
}
