package io.mosip.vercred.vcverifier.credentialverifier.validator

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.Tag
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_PHOTO_ID_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_PHOTO_ID_ELEMENT_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MISSING_PHOTO_ID_MANDATORY_ELEMENT
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DATE_TAG
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.FULL_DATE_TAG
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import io.mosip.vercred.vcverifier.utils.DateUtils
import java.math.BigInteger
import java.util.logging.Logger
import io.mosip.vercred.vcverifier.utils.MsoMdocValidationHelper

/**
 * Photo ID checks for namespace [PHOTO_ID_NAMESPACE], run during validation before the signature:
 * mandatory elements (only when the namespace is fully disclosed), element value types, and
 * issue_date vs validFrom. All of them always run; the strict profile affects only the DS
 * certificate checks in [PhotoIdVerifier].
 *
 * Unlike MdlValidator, this deliberately skips the age_over_NN / age_in_years consistency checks
 * against birth_date.
 */
internal object PhotoIdValidator : MsoMdocDocTypeValidator {

    private val logger = Logger.getLogger(PhotoIdValidator::class.java.name)

    private val AGE_OVER_PATTERN = Regex("""^age_over_\d{2}$""")
    private val APPROXIMATE_MASK_PATTERN = Regex("""^[01]{8}$""")
    private val MANDATORY_ELEMENTS = setOf(
        "family_name",
        "given_name",
        "birth_date",
        "portrait",
        ISSUE_DATE,
        "expiry_date",
        "issuing_authority",
        ISSUING_COUNTRY,
        "age_over_18",
    )
    private val TEXT_ELEMENTS = setOf(
        "family_name",
        "given_name",
        "issuing_authority",
        ISSUING_COUNTRY,
    )
    private val BIRTH_DATE_MAP_KEYS = setOf("birth_date", "approximate_mask")

    fun validate(items: List<DecodedIssuerSignedItem>, mso: Map) {
        val photoIdItems = items.filter { it.namespace == PHOTO_ID_NAMESPACE }

        if (MsoMdocValidationHelper.isNamespaceFullyDisclosed(photoIdItems, mso, PHOTO_ID_NAMESPACE)) {
            val missing = MANDATORY_ELEMENTS - photoIdItems.map { it.elementIdentifier }.toSet()
            if (missing.isNotEmpty()) {
                logger.severe("Missing mandatory Photo ID elements: ${missing.sorted().joinToString()}")
                throw ValidationException(
                    ERROR_MESSAGE_MISSING_PHOTO_ID_MANDATORY_ELEMENT,
                    ERROR_CODE_INVALID_PHOTO_ID_ELEMENT,
                )
            }
        }

        photoIdItems.forEach { item -> validateElementType(item.elementIdentifier, item.elementValue) }

        MsoMdocValidationHelper.validateIssueDate(mso, photoIdItems)
    }

    override fun validate(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        options: MsoMdocVerificationOptions,
    ) = validate(items, mso)

    private fun validateElementType(identifier: String, value: DataItem) {
        when {
            identifier in TEXT_ELEMENTS -> requireText(identifier, value)
            identifier == "birth_date" -> requireBirthDate(identifier, value)
            identifier == ISSUE_DATE || identifier == "expiry_date" ->
                requireTaggedFullDate(identifier, value)
            identifier == "portrait_capture_date" -> requireTdate(identifier, value)
            identifier == "portrait" -> requirePortrait(identifier, value)
            identifier == "age_in_years" || identifier == "age_birth_year" -> requireUnsigned(identifier, value)
            identifier == "sex" -> requireSex(value)
            AGE_OVER_PATTERN.matches(identifier) -> requireBoolean(identifier, value)
        }
    }

    private fun requireBirthDate(identifier: String, value: DataItem) {
        when (value) {
            is UnicodeString -> requireTaggedFullDate(identifier, value)
            is Map -> {
                value.keys.forEach { key ->
                    val keyText = (key as? UnicodeString)?.string ?: invalidType(identifier)
                    if (keyText !in BIRTH_DATE_MAP_KEYS) {
                        invalidType(identifier)
                    }
                }
                val birthDate = value.getOrNull("birth_date") ?: invalidType(identifier)
                requireTaggedFullDate(identifier, birthDate)

                val mask = value.getOrNull("approximate_mask")
                if (mask != null) {
                    val maskText = (mask as? UnicodeString)?.string
                    if (maskText == null || !APPROXIMATE_MASK_PATTERN.matches(maskText)) {
                        invalidType(identifier)
                    }
                }
            }
            else -> invalidType(identifier)
        }
    }

    private fun requireTaggedFullDate(identifier: String, value: DataItem) {
        val text = (value as? UnicodeString)?.string
        if (text == null || !hasTag(value, FULL_DATE_TAG) || DateUtils.parseFullDateOrNull(text) == null) {
            invalidType(identifier)
        }
    }

    /** portrait_capture_date: any RFC 3339 date-time (zone offset and fractional seconds allowed). */
    private fun requireTdate(identifier: String, value: DataItem) {
        val text = (value as? UnicodeString)?.string
        if (text == null || !hasTag(value, DATE_TAG) || !DateUtils.isRfc3339DateTime(text)) {
            invalidType(identifier)
        }
    }

    private fun hasTag(value: DataItem, tag: Long): Boolean =
        value.hasTag() && value.tag == Tag(tag)

    private fun requirePortrait(identifier: String, value: DataItem) {
        val bytes = (value as? ByteString)?.bytes ?: invalidType(identifier)
        val isJpeg = bytes.hasPrefix(0xFF, 0xD8, 0xFF)
        val isJpeg2000Codestream = bytes.hasPrefix(0xFF, 0x4F, 0xFF, 0x51)
        val isJp2Container = bytes.hasPrefix(0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A)
        if (!isJpeg && !isJpeg2000Codestream && !isJp2Container) {
            invalidType(identifier)
        }
    }

    private fun ByteArray.hasPrefix(vararg bytes: Int): Boolean =
        size >= bytes.size && bytes.indices.all { (this[it].toInt() and 0xFF) == bytes[it] }

    private fun requireText(identifier: String, value: DataItem) {
        if (value !is UnicodeString) {
            invalidType(identifier)
        }
    }

    private fun requireUnsigned(identifier: String, value: DataItem) {
        if (value !is UnsignedInteger) {
            invalidType(identifier)
        }
    }

    private fun requireSex(value: DataItem) {
        val sex = (value as? UnsignedInteger)?.value ?: invalidType("sex")
        if (sex != BigInteger.ZERO &&
            sex != BigInteger.ONE &&
            sex != BigInteger.valueOf(2)
        ) {
            invalidType("sex")
        }
    }

    private fun requireBoolean(identifier: String, value: DataItem) {
        if (value !is SimpleValue ||
            (value.simpleValueType != SimpleValueType.TRUE && value.simpleValueType != SimpleValueType.FALSE)
        ) {
            invalidType(identifier)
        }
    }

    private fun invalidType(identifier: String): Nothing =
        throw ValidationException(
            "$ERROR_MESSAGE_INVALID_PHOTO_ID_ELEMENT_TYPE ($identifier)",
            ERROR_CODE_INVALID_PHOTO_ID_ELEMENT,
        )
}
