package io.mosip.vercred.vcverifier.constants

internal object MdlConstants {
    /** ISO 18013-5 mDL docType. */
    const val MDL_DOCTYPE = "org.iso.18013.5.1.mDL"

    /** ISO 18013-5 mDL namespace. */
    const val MDL_NAMESPACE = "org.iso.18013.5.1"

    /** ISO 18013-5 Table B.3: extended key usage of an mDL Document Signer certificate. */
    const val MDL_DS_EKU = "1.0.18013.5.1.2"

    const val ISSUING_COUNTRY = "issuing_country"
    const val ISSUING_JURISDICTION = "issuing_jurisdiction"
    const val ISSUE_DATE = "issue_date"
}
