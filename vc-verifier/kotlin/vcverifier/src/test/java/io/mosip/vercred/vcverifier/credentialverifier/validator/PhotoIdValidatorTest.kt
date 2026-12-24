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
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_PHOTO_ID_ELEMENT_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MISSING_PHOTO_ID_MANDATORY_ELEMENT
import io.mosip.vercred.vcverifier.constants.MdlConstants.MDL_DOCTYPE
import io.mosip.vercred.vcverifier.constants.MdlConstants.MDL_NAMESPACE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALIDITY_INFO
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALUE_DIGESTS
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocDocTypes
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MdlVerifier
import io.mosip.vercred.vcverifier.credentialverifier.verifier.PhotoIdVerifier
import io.mosip.vercred.vcverifier.testHelpers.PhotoIdPortraits
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.math.BigInteger

class PhotoIdValidatorTest {

    @Test
    fun `should register Photo ID validator and verifier by docType`() {
        val mso = msoWithDocType(PHOTO_ID_DOCTYPE)
        assertSame(PhotoIdValidator, MsoMdocDocTypes.validatorFor(mso))
        assertSame(PhotoIdVerifier, MsoMdocDocTypes.verifierFor(mso))
    }

    @Test
    fun `should not run the Photo ID checks on an mDL or the mDL checks on a Photo ID`() {
        val mdlMso = msoWithDocType(MDL_DOCTYPE)
        assertSame(MdlValidator, MsoMdocDocTypes.validatorFor(mdlMso))
        assertSame(MdlVerifier, MsoMdocDocTypes.verifierFor(mdlMso))
        assertNotSame(PhotoIdValidator, MsoMdocDocTypes.validatorFor(mdlMso))
        assertNotSame(PhotoIdVerifier, MsoMdocDocTypes.verifierFor(mdlMso))

        val photoIdMso = msoWithDocType(PHOTO_ID_DOCTYPE)
        assertNotSame(MdlValidator, MsoMdocDocTypes.validatorFor(photoIdMso))
        assertNotSame(MdlVerifier, MsoMdocDocTypes.verifierFor(photoIdMso))
    }

    @Test
    fun `should ignore elements of the mDL namespace`() {
        val items = listOf(
            DecodedIssuerSignedItem(MDL_NAMESPACE, BigInteger.ZERO, "portrait", UnicodeString("text")),
            DecodedIssuerSignedItem(MDL_NAMESPACE, BigInteger.ONE, "issue_date", UnicodeString("not a date")),
        )
        assertDoesNotThrow {
            PhotoIdValidator.validate(items, msoWithDigests(listOf(BigInteger.ZERO, BigInteger.ONE)))
        }
    }

    @Test
    fun `should ignore elements of other namespaces`() {
        val item = DecodedIssuerSignedItem("org.example", BigInteger.ZERO, "portrait", UnicodeString("text"))
        assertDoesNotThrow {
            PhotoIdValidator.validate(listOf(item), msoWithDigests(listOf(BigInteger.ZERO, BigInteger.ONE)))
        }
    }

    @Test
    fun `should accept Photo ID types and tagged dates`() {
        assertDoesNotThrow {
            validate(
                "family_name" to UnicodeString("Doe"),
                "given_name" to UnicodeString("Jane"),
                "birth_date" to fullDate("1990-01-01"),
                "portrait" to jpeg(),
                "issue_date" to fullDate("2024-01-01"),
                "expiry_date" to fullDate("2030-01-01"),
                "issuing_authority" to UnicodeString("Authority"),
                "issuing_country" to UnicodeString("IN"),
                "age_over_18" to TRUE,
                "age_in_years" to UnsignedInteger(34),
                "age_birth_year" to UnsignedInteger(1990),
                "sex" to UnsignedInteger(1),
                "portrait_capture_date" to tdate("2024-01-01T10:00:00Z"),
            )
        }
    }

    @Test
    fun `should not check age claims against birth_date`() {
        assertDoesNotThrow {
            validate(
                "birth_date" to fullDate("2020-01-01"),
                "age_over_18" to TRUE,
                "age_in_years" to UnsignedInteger(50),
            )
        }
    }

    // ---- element types always run, in any strict mode ----

    @Test
    fun `should reject invalid value types`() {
        val invalidElements = listOf(
            "issue_date" to UnicodeString("2024-01-01"),
            "issue_date" to tdate("2024-01-01T00:00:00Z"),
            "expiry_date" to tdate("2030-01-01T00:00:00Z"),
            "birth_date" to UnicodeString("1990-01-01"),
            "portrait_capture_date" to fullDate("2024-01-01"),
            "age_in_years" to UnicodeString("34"),
            "age_birth_year" to UnicodeString("1990"),
            "age_over_18" to UnicodeString("true"),
            "age_over_18" to UnicodeString("false"),
            "portrait" to ByteString(byteArrayOf(1, 2, 3)),
            "portrait" to UnicodeString("not an image"),
        )

        invalidElements.forEach { (identifier, value) ->
            val exception = invalid { validate(identifier to value) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, identifier)
            assertTrue(exception.message!!.startsWith(ERROR_MESSAGE_INVALID_PHOTO_ID_ELEMENT_TYPE), identifier)
        }
    }

    @Test
    fun `should reject a wrongly typed element whatever the strict profile`() {
        val item = DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.ZERO, "portrait", UnicodeString("abc"))
        val mso = msoWithDigests(listOf(BigInteger.ZERO, BigInteger.ONE))
        val validator = MsoMdocDocTypes.validatorFor(msoWithDocType(PHOTO_ID_DOCTYPE))!!

        listOf(true, false).forEach { strict ->
            val exception = invalid {
                validator.validate(listOf(item), mso, MsoMdocVerificationOptions(strictMdlProfile = strict))
            }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, "strict=$strict")
        }
    }

    @Test
    fun `should reject a date-time issue_date`() {
        val exception = invalid { validate("issue_date" to tdate("2024-01-01T00:00:00Z")) }
        assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode)
    }

    @ParameterizedTest
    @ValueSource(strings = ["family_name", "given_name", "issuing_authority", "issuing_country"])
    fun `should reject non-text values for the text elements`(identifier: String) {
        val nonText = listOf<DataItem>(
            ByteString(byteArrayOf(1, 2)),
            UnsignedInteger(5),
            TRUE,
        )
        nonText.forEach { value ->
            val exception = invalid { validate(identifier to value) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, "$identifier = $value")
        }
        assertDoesNotThrow { validate(identifier to UnicodeString("text")) }
    }

    // ---- portrait ----

    @Test
    fun `should accept a JPEG, a JPEG 2000 codestream and a JP2 container portrait`() {
        listOf(PhotoIdPortraits.JPEG, PhotoIdPortraits.JPEG2000_CODESTREAM, PhotoIdPortraits.JPEG2000_CONTAINER)
            .forEach { bytes ->
                assertDoesNotThrow { validate("portrait" to ByteString(bytes)) }
            }
    }

    @Test
    fun `should reject a portrait that is not a JPEG or JPEG 2000 image`() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val truncatedJp2 = PhotoIdPortraits.JPEG2000_CONTAINER.copyOf(6)
        val truncatedCodestream = PhotoIdPortraits.JPEG2000_CODESTREAM.copyOf(3)
        listOf(png, truncatedJp2, truncatedCodestream, ByteArray(0)).forEach { bytes ->
            val exception = invalid { validate("portrait" to ByteString(bytes)) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode)
        }
    }

    // ---- sex ----

    @Test
    fun `should accept sex codes 0, 1 and 2`() {
        listOf(0L, 1L, 2L).forEach { code ->
            assertDoesNotThrow { validate("sex" to UnsignedInteger(code)) }
        }
    }

    @Test
    fun `should reject sex as text or as an unknown code`() {
        listOf<DataItem>(UnicodeString("1"), UnicodeString("female"), UnsignedInteger(3), UnsignedInteger(8), UnsignedInteger(9))
            .forEach { value ->
                val exception = invalid { validate("sex" to value) }
                assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, "sex = $value")
            }
    }

    // ---- birth_date ----

    @Test
    fun `should accept approximate birth date with a valid mask`() {
        assertDoesNotThrow { validate("birth_date" to birthDateMap(mask = "00001111")) }
        assertDoesNotThrow { validate("birth_date" to birthDateMap(mask = null)) }
    }

    @Test
    fun `should reject invalid birth_date maps`() {
        val withExtraKey = birthDateMap(mask = "00001111").apply {
            put(UnicodeString("place"), UnicodeString("Pune"))
        }
        val withoutBirthDate = Map().apply {
            put(UnicodeString("approximate_mask"), UnicodeString("00001111"))
        }
        val invalidMaps = listOf(
            "extra key" to withExtraKey,
            "no birth_date" to withoutBirthDate,
            "7-digit mask" to birthDateMap(mask = "0000111"),
            "9-digit mask" to birthDateMap(mask = "000011110"),
            "non-binary mask" to birthDateMap(mask = "00001234"),
        )
        invalidMaps.forEach { (case, map) ->
            val exception = invalid { validate("birth_date" to map) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, case)
        }
    }

    // ---- portrait_capture_date (tdate) ----

    @Test
    fun `should accept a tdate with Z`() {
        assertDoesNotThrow { validate("portrait_capture_date" to tdate("2024-01-01T10:00:00Z")) }
    }

    @Test
    fun `should accept a tdate with a time offset`() {
        assertDoesNotThrow { validate("portrait_capture_date" to tdate("2024-01-01T10:00:00+05:30")) }
        assertDoesNotThrow { validate("portrait_capture_date" to tdate("2024-01-01T10:00:00-08:00")) }
    }

    @Test
    fun `should accept a tdate with fractional seconds`() {
        assertDoesNotThrow { validate("portrait_capture_date" to tdate("2024-01-01T10:00:00.123Z")) }
    }

    @Test
    fun `should accept a tdate with fractional seconds and a time offset`() {
        assertDoesNotThrow { validate("portrait_capture_date" to tdate("2024-01-01T10:00:00.5+05:30")) }
    }

    @Test
    fun `should reject a portrait_capture_date that is not a tagged RFC 3339 date-time`() {
        val badValues = listOf(
            "untagged" to UnicodeString("2024-01-01T10:00:00Z"),
            "no zone" to tdate("2024-01-01T10:00:00"),
            "date only" to tdate("2024-01-01"),
            "impossible date" to tdate("2024-13-45T10:00:00Z"),
            "full-date tag" to fullDate("2024-01-01"),
            "not text" to UnsignedInteger(1704103200),
        )
        badValues.forEach { (case, value) ->
            val exception = invalid { validate("portrait_capture_date" to value) }
            assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, case)
        }
    }

    // ---- mandatory elements ----

    @ParameterizedTest
    @ValueSource(
        strings = [
            "family_name", "given_name", "birth_date", "portrait", "issue_date",
            "expiry_date", "issuing_authority", "issuing_country", "age_over_18",
        ],
    )
    fun `should reject a fully disclosed namespace when a mandatory element is missing`(missingElement: String) {
        val elements = mandatoryElements().filterNot { it.first == missingElement }
        val exception = invalid {
            validateWithOptions(
                elements = elements,
                digestIds = elements.indices.map { BigInteger.valueOf(it.toLong()) },
            )
        }
        assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode, missingElement)
        assertEquals(ERROR_MESSAGE_MISSING_PHOTO_ID_MANDATORY_ELEMENT, exception.message, missingElement)
    }

    @Test
    fun `should enforce mandatory elements only for a fully disclosed namespace`() {
        assertDoesNotThrow {
            validateWithOptions(
                elements = listOf(mandatoryElements().first()),
                digestIds = listOf(BigInteger.ZERO, BigInteger.ONE),
            )
        }
    }

    @Test
    fun `should allow all mandatory elements for a fully disclosed Photo ID namespace`() {
        val mandatory = mandatoryElements()
        assertDoesNotThrow {
            validateWithOptions(
                elements = mandatory,
                digestIds = mandatory.indices.map { BigInteger.valueOf(it.toLong()) },
            )
        }
    }

    @Test
    fun `should allow an empty disclosure when the MSO has undisclosed Photo ID digests`() {
        assertDoesNotThrow {
            validateWithOptions(elements = emptyList(), digestIds = listOf(BigInteger.ZERO))
        }
    }

    @Test
    fun `should reject an empty disclosure when the MSO has no Photo ID digests`() {
        assertThrows(ValidationException::class.java) {
            PhotoIdValidator.validate(items = emptyList(), mso = Map())
        }
    }

    // ---- issue_date vs validFrom ----

    @Test
    fun `should pass when issue_date is the same day as validFrom`() {
        assertDoesNotThrow {
            validateWithOptions(
                validFrom = "2025-06-01T10:00:00Z",
                elements = listOf("issue_date" to fullDate("2025-06-01")),
            )
        }
    }

    @Test
    fun `should pass when issue_date is the day before validFrom`() {
        assertDoesNotThrow {
            validateWithOptions(
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("issue_date" to fullDate("2025-05-31")),
            )
        }
    }

    @Test
    fun `should skip the issue_date check when issue_date is not disclosed`() {
        assertDoesNotThrow {
            validateWithOptions(
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("family_name" to UnicodeString("Doe")),
                digestIds = listOf(BigInteger.ZERO, BigInteger.ONE),
            )
        }
    }

    @Test
    fun `should fail an issue_date that is not a valid full-date`() {
        val exception = invalid {
            validateWithOptions(
                validFrom = "2025-06-01T00:00:00Z",
                elements = listOf("issue_date" to fullDate("2024-13-45")),
            )
        }
        assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, exception.errorCode)
    }

    @Test
    fun `should reject an issue_date after validFrom`() {
        val exception = invalid {
            validateWithOptions(
                validFrom = "2024-01-01T00:00:00Z",
                elements = listOf("issue_date" to fullDate("2024-01-02")),
            )
        }
        assertEquals(ERROR_CODE_INVALID_ISSUE_DATE, exception.errorCode)
    }

    // ---- helpers ----

    private fun validate(vararg elements: Pair<String, DataItem>) =
        validateWithOptions(elements = elements.toList())

    private fun validateWithOptions(
        validFrom: String = DEFAULT_VALID_FROM,
        elements: List<Pair<String, DataItem>>,
        digestIds: List<BigInteger>? = null,
    ) {
        val items = elements.mapIndexed { index, (identifier, value) ->
            DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.valueOf(index.toLong()), identifier, value)
        }
        val digests = digestIds ?: (items.map { it.digestId } + BigInteger.valueOf(items.size.toLong()))
        PhotoIdValidator.validate(items, msoWithDigests(digests, validFrom))
    }

    private fun msoWithDigests(digestIds: List<BigInteger>, validFrom: String = DEFAULT_VALID_FROM): Map =
        Map().apply {
            put(
                UnicodeString(VALIDITY_INFO),
                Map().apply { put(UnicodeString("validFrom"), tdate(validFrom)) },
            )
            put(
                UnicodeString(VALUE_DIGESTS),
                Map().apply {
                    put(
                        UnicodeString(PHOTO_ID_NAMESPACE),
                        Map().apply {
                            digestIds.forEach { put(UnsignedInteger(it), ByteString(ByteArray(32))) }
                        },
                    )
                },
            )
        }

    private fun msoWithDocType(docType: String): Map =
        Map().apply { put(UnicodeString("docType"), UnicodeString(docType)) }

    private fun mandatoryElements(): List<Pair<String, DataItem>> = listOf(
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

    private fun birthDateMap(mask: String?): Map = Map().apply {
        put(UnicodeString("birth_date"), fullDate("1990-01-01"))
        mask?.let { put(UnicodeString("approximate_mask"), UnicodeString(it)) }
    }

    private fun invalid(block: () -> Unit): ValidationException {
        return assertThrows(ValidationException::class.java) { block() }
    }

    private fun fullDate(value: String): DataItem = UnicodeString(value).apply { setTag(1004) }

    private fun tdate(value: String): DataItem = UnicodeString(value).apply { setTag(0) }

    private fun jpeg() = ByteString(PhotoIdPortraits.JPEG)

    companion object {
        private const val DEFAULT_VALID_FROM = "2030-01-01T00:00:00Z"
        private val TRUE = SimpleValue(SimpleValueType.TRUE)
    }
}
