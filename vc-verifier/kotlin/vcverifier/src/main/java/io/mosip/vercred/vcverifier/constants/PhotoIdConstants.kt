package io.mosip.vercred.vcverifier.constants

internal object PhotoIdConstants {
    /** ISO 23220 Photo ID docType. */
    const val PHOTO_ID_DOCTYPE = "org.iso.23220.photoid.1"

    /** ISO 23220 Photo ID namespace. */
    const val PHOTO_ID_NAMESPACE = "org.iso.23220.1"

    /**
     * Extended key usage of a generic mdoc Document Signer certificate (ISO/IEC TS 23220-4).
     * TODO: confirm this value against the standard.
     */
    const val MDOC_DS_EKU = "1.0.23220.4.1.2"
}