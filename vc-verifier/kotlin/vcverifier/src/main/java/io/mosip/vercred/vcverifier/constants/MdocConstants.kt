package io.mosip.vercred.vcverifier.constants

internal object MdocConstants {
    /** Element identifiers shared by the mDL and the Photo ID. */
    const val ISSUING_COUNTRY = "issuing_country"
    const val ISSUE_DATE = "issue_date"

    /** CBOR tag 1004: full-date (RFC 8943). */
    const val FULL_DATE_TAG = 1004L

    /** CBOR tag 0: tdate, a date-time string (RFC 8949 / RFC 3339). */
    const val DATE_TAG = 0L
}
