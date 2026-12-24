package io.mosip.vercred.vcverifier.credentialverifier.validator

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_VALID_FROM_MSO
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUE_DATE_FORMAT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_VALID_FROM_MSO
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.VALID_FROM
import io.mosip.vercred.vcverifier.constants.MdocConstants.ISSUE_DATE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALIDITY_INFO
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VALUE_DIGESTS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import io.mosip.vercred.vcverifier.utils.DateUtils
import org.threeten.bp.Instant
import org.threeten.bp.LocalDate
import org.threeten.bp.ZoneOffset
import java.math.BigInteger

/** Validation checks shared by the docType validators (mDL, Photo ID). */
internal object MdocValidationHelper {

    /**
     * issue_date must not be after the MSO validFrom (UTC date). issue_date may be a full-date or
     * a tdate; a tdate is compared by its UTC date. The CBOR tag is not checked here, and a
     * non-text value is left to the element type check.
     *
     * @param items only the items of the docType's own namespace.
     */
    fun validateIssueDate(mso: Map, items: List<DecodedIssuerSignedItem>) {
        val issueDateItem = items.firstOrNull { it.elementIdentifier == ISSUE_DATE }?.elementValue ?: return
        val issueDate = (issueDateItem as? UnicodeString)?.string ?: return
        // Also rejects impossible calendar dates (e.g. 2024-13-45).
        val issueLocalDate = DateUtils.parseFullDateOrTdateOrNull(issueDate)
            ?: throw ValidationException(
                ERROR_MESSAGE_INVALID_ISSUE_DATE_FORMAT,
                ERROR_CODE_INVALID_ISSUE_DATE
            )
        val validFromUtcDate = utcDateOf((mso.getOrNull(VALIDITY_INFO) as? Map)?.getOrNull(VALID_FROM))
            ?: throw ValidationException(
                ERROR_MESSAGE_INVALID_VALID_FROM_MSO,
                ERROR_CODE_INVALID_VALID_FROM_MSO
            )
        if (issueLocalDate.isAfter(validFromUtcDate)) {
            throw ValidationException(
                ERROR_MESSAGE_INVALID_ISSUE_DATE,
                ERROR_CODE_INVALID_ISSUE_DATE
            )
        }
    }

    /** UTC date of a date-time text item, or null when it is not a parseable date-time. */
    fun utcDateOf(item: DataItem?): LocalDate? {
        val text = (item as? UnicodeString)?.string ?: return null
        val date = DateUtils.parseDate(text) ?: return null
        return Instant.ofEpochMilli(date.time).atZone(ZoneOffset.UTC).toLocalDate()
    }

    /**
     * True when every digestID the MSO lists for [namespace] appears among the received items of
     * that namespace. Other namespaces do not affect the result. An MSO with no digests for the
     * namespace counts as fully disclosed only when no item of the namespace was received.
     */
    fun isNamespaceFullyDisclosed(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        namespace: String,
    ): Boolean {
        val msoDigestIds = collectMsoDigestIds(mso, namespace)
        val receivedDigestIds = items
            .filter { it.namespace == namespace }
            .map { it.digestId }
            .toSet()
        if (msoDigestIds.isEmpty()) {
            return receivedDigestIds.isEmpty()
        }
        return receivedDigestIds.containsAll(msoDigestIds)
    }

    private fun collectMsoDigestIds(mso: Map, namespace: String): Set<BigInteger> {
        val byNamespace = mso.getOrNull(VALUE_DIGESTS) as? Map ?: return emptySet()
        val digests = byNamespace[UnicodeString(namespace)] as? Map ?: return emptySet()
        return digests.keys.mapNotNull { key -> (key as? UnsignedInteger)?.value }.toSet()
    }
}
