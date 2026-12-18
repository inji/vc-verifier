package io.mosip.vercred.vcverifier.credentialverifier.validator

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_PHOTO_ID_ELEMENT
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALIDITY_INFO
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALUE_DIGESTS
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocDocTypes
import io.mosip.vercred.vcverifier.credentialverifier.verifier.PhotoIdVerifier
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.math.BigInteger

class PhotoIdValidatorTest {

    @Test
    fun `registers Photo ID validator and verifier by docType`() {
        val mso = Map().apply {
            put(UnicodeString("docType"), UnicodeString(PHOTO_ID_DOCTYPE))
        }
        assertSame(PhotoIdValidator, MsoMdocDocTypes.validatorFor(mso))
        assertSame(PhotoIdVerifier, MsoMdocDocTypes.verifierFor(mso))
    }

    @Test
    fun `accepts Photo ID types and tagged dates`() {
        assertDoesNotThrow {
            validate(
                true,
                "family_name" to UnicodeString("Doe"),
                "given_name" to UnicodeString("Jane"),
                "birth_date" to fullDate("1990-01-01"),
                "portrait" to ByteString(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())),
                "issue_date" to fullDate("2024-01-01"),
                "expiry_date" to fullDate("2030-01-01"),
                "issuing_authority" to UnicodeString("Authority"),
                "issuing_country" to UnicodeString("IN"),
                "age_over_18" to TRUE,
                "age_in_years" to UnsignedInteger(34),
                "age_birth_year" to UnsignedInteger(1990),
                "sex" to UnsignedInteger(9),
                "portrait_capture_date" to tdate("2024-01-01T10:00:00Z"),
            )
        }
    }

    @Test
    fun `accepts approximate birth date with a valid mask`() {
        val birthDate = Map().apply {
            put(UnicodeString("birth_date"), fullDate("1990-01-01"))
            put(UnicodeString("approximate_mask"), UnicodeString("00001111"))
        }
        assertDoesNotThrow { validate(true, "birth_date" to birthDate) }
    }

    @Test
    fun `rejects invalid strict Photo ID value types`() {
        val invalidElements = listOf(
            "issue_date" to UnicodeString("2024-01-01"),
            "issue_date" to tdate("2024-01-01T00:00:00Z"),
            "expiry_date" to tdate("2030-01-01T00:00:00Z"),
            "birth_date" to UnicodeString("1990-01-01"),
            "birth_date" to Map().apply {
                put(UnicodeString("birth_date"), fullDate("1990-01-01"))
                put(UnicodeString("approximate_mask"), UnicodeString("00001234"))
            },
            "portrait_capture_date" to fullDate("2024-01-01"),
            "age_in_years" to UnicodeString("34"),
            "age_birth_year" to UnicodeString("1990"),
            "sex" to UnsignedInteger(3),
            "age_over_18" to UnicodeString("true"),
            "portrait" to ByteString(byteArrayOf(1, 2, 3)),
        )

        invalidElements.forEach { (identifier, value) ->
            val exception = invalid { validate(true, identifier to value) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, identifier)
        }
    }

    @Test
    fun `relaxed profile skips value types but still checks issue date`() {
        assertDoesNotThrow {
            validate(
                false,
                "portrait" to UnicodeString("not an image"),
                "issue_date" to UnicodeString("2024-01-01"),
            )
        }
        val exception = invalid {
            validateWithOptions(
                strict = false,
                validFrom = "2023-12-31T23:59:59Z",
                elements = listOf("issue_date" to UnicodeString("2024-01-01")),
            )
        }
        assertEquals(ERROR_CODE_INVALID_ISSUE_DATE, exception.errorCode)
    }

    @Test
    fun `relaxed profile accepts a date-time issue date that strict rejects`() {
        val issueDate = "issue_date" to tdate("2024-01-01T00:00:00Z")
        assertDoesNotThrow { validate(false, issueDate) }
        assertEquals(
            ERROR_CODE_INVALID_PHOTO_ID_ELEMENT,
            invalid { validate(true, issueDate) }.errorCode,
        )
    }

    @Test
    fun `mandatory elements are enforced only for a fully disclosed namespace`() {
        val mandatory = listOf(
            "family_name" to UnicodeString("Doe"),
            "given_name" to UnicodeString("Jane"),
            "birth_date" to fullDate("1990-01-01"),
            "portrait" to jpeg(),
            "issue_date" to fullDate("2024-01-01"),
            "expiry_date" to fullDate("2030-01-01"),
            "issuing_authority" to UnicodeString("Authority"),
            "issuing_country" to UnicodeString("IN"),
            "age_over_18" to TRUE,
        )
        val missing = invalid {
            validateWithOptions(
                strict = false,
                validFrom = DEFAULT_VALID_FROM,
                elements = mandatory.dropLast(1),
                digestIds = mandatory.dropLast(1).indices.map { BigInteger.valueOf(it.toLong()) },
            )
        }
        assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, missing.errorCode)

        assertDoesNotThrow {
            validateWithOptions(
                strict = false,
                elements = listOf(mandatory.first()),
                digestIds = listOf(BigInteger.ZERO, BigInteger.ONE),
            )
        }
    }

    @Test
    fun `should ignore elements of other namespaces`() {
        val item = DecodedIssuerSignedItem("org.example", BigInteger.ZERO, "portrait", UnicodeString("text"))
        val mso = Map().apply {
            put(
                UnicodeString(VALUE_DIGESTS),
                Map().apply {
                    put(
                        UnicodeString(PHOTO_ID_NAMESPACE),
                        Map().apply {
                            put(UnsignedInteger(BigInteger.ZERO), ByteString(ByteArray(32)))
                            put(UnsignedInteger(BigInteger.ONE), ByteString(ByteArray(32)))
                        },
                    )
                },
            )
        }
        assertDoesNotThrow {
            PhotoIdValidator.validate(listOf(item), mso, checkElementTypes = true)
        }
    }

    @Test
    fun `should allow all mandatory elements for a fully disclosed photoId namespace`() {
        val mandatory = listOf(
            "family_name" to UnicodeString("Doe"),
            "given_name" to UnicodeString("Jane"),
            "birth_date" to fullDate("1990-01-01"),
            "portrait" to jpeg(),
            "issue_date" to fullDate("2024-01-01"),
            "expiry_date" to fullDate("2030-01-01"),
            "issuing_authority" to UnicodeString("Authority"),
            "issuing_country" to UnicodeString("IN"),
            "age_over_18" to TRUE,
        )
        assertDoesNotThrow {
            validateWithOptions(
                strict = true,
                elements = mandatory,
                digestIds = mandatory.indices.map { BigInteger.valueOf(it.toLong()) },
            )
        }
    }

    @Test
    fun `should allow an empty disclosure when the MSO has undisclosed photoId digests`() {
        assertDoesNotThrow {
            validateWithOptions(
                strict = false,
                elements = emptyList(),
                digestIds = listOf(BigInteger.ZERO),
            )
        }
    }

    @Test
    fun `should reject an empty disclosure when the MSO has no photoId digests`() {
        assertThrows(ValidationException::class.java) {
            PhotoIdValidator.validate(
                items = emptyList(),
                mso = Map(),
                checkElementTypes = false,
            )
        }
    }

    @Test
    fun `should pass when issue_date is the same day as validFrom`() {
        assertDoesNotThrow {
            validateWithOptions(
                strict = false,
                validFrom = "2025-06-01T10:00:00Z",
                elements = listOf("issue_date" to fullDate("2025-06-01")),
            )
        }
    }

    @Test
    fun `should pass when issue_date is the day before validFrom`() {
        assertDoesNotThrow {
            validateWithOptions(
                strict = false,
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("issue_date" to fullDate("2025-05-31")),
            )
        }
    }

    @Test
    fun `should skip the issue_date check when issue_date is not disclosed`() {
        assertDoesNotThrow {
            validateWithOptions(
                strict = false,
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("family_name" to UnicodeString("Doe")),
                digestIds = listOf(BigInteger.ZERO, BigInteger.ONE),
            )
        }
    }

    @Test
    fun `should fail an issue_date that is not a valid full-date or tdate`() {
        val exception = invalid {
            validateWithOptions(
                strict = false,
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("issue_date" to UnicodeString("2024-13-45")),
            )
        }
        assertEquals(ERROR_CODE_INVALID_ISSUE_DATE, exception.errorCode)
    }

    @Test
    fun `rejects issue date after validFrom even when value type checks are relaxed`() {
        val exception = invalid {
            validateWithOptions(
                strict = false,
                validFrom = "2024-01-01T00:00:00Z",
                elements = listOf("issue_date" to UnicodeString("2024-01-02")),
            )
        }
        assertEquals(ERROR_CODE_INVALID_ISSUE_DATE, exception.errorCode)
    }

    private fun validate(
        strict: Boolean,
        vararg elements: Pair<String, DataItem>,
    ) = validateWithOptions(strict, elements = elements.toList())

    private fun validateWithOptions(
        strict: Boolean,
        validFrom: String = DEFAULT_VALID_FROM,
        elements: List<Pair<String, DataItem>>,
        digestIds: List<BigInteger>? = null,
    ) {
        val items = elements.mapIndexed { index, (identifier, value) ->
            DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.valueOf(index.toLong()), identifier, value)
        }
        val digests = digestIds ?: items.map { it.digestId } + BigInteger.valueOf(items.size.toLong())
        val mso = Map().apply {
            put(
                UnicodeString(VALIDITY_INFO),
                Map().apply {
                    put(UnicodeString("validFrom"), tdate(validFrom))
                },
            )
            put(
                UnicodeString(VALUE_DIGESTS),
                Map().apply {
                    put(
                        UnicodeString(PHOTO_ID_NAMESPACE),
                        Map().apply {
                            digests.forEach { put(UnsignedInteger(it), ByteString(ByteArray(32))) }
                        },
                    )
                },
            )
        }
        PhotoIdValidator.validate(items, mso, strict)
    }

    private fun invalid(block: () -> Unit): ValidationException {
        return assertThrows(ValidationException::class.java) { block() }
    }

    private fun fullDate(value: String): DataItem = UnicodeString(value).apply { setTag(1004) }

    private fun tdate(value: String): DataItem = UnicodeString(value).apply { setTag(0) }

    private fun jpeg() = ByteString(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte()))

    companion object {
        private const val DEFAULT_VALID_FROM = "2030-01-01T00:00:00Z"
        private val TRUE = SimpleValue(SimpleValueType.TRUE)
    }
}
