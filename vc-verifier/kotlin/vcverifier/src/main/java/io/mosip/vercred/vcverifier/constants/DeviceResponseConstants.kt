package io.mosip.vercred.vcverifier.constants

/**
 * ISO 18013-5 DeviceResponse and MSO keys used only for presentations. The keys shared with
 * mso_mdoc credentials (docType, documents, issuerSigned, issuerAuth, nameSpaces, version) are in
 * [MsoMdocConstants].
 */
internal object DeviceResponseConstants {
    const val DEVICE_RESPONSE_STATUS = "status"
    const val DOCUMENT_DEVICE_SIGNED = "deviceSigned"
    const val DEVICE_SIGNED_DEVICE_AUTH = "deviceAuth"
    const val DEVICE_AUTH_SIGNATURE = "deviceSignature"
    const val DEVICE_AUTH_MAC = "deviceMac"
    const val MSO_DEVICE_KEY_INFO = "deviceKeyInfo"
    const val MSO_DEVICE_KEY = "deviceKey"
    const val MSO_KEY_AUTHORIZATIONS = "keyAuthorizations"
    const val KEY_AUTHORIZATIONS_DATA_ELEMENTS = "dataElements"

    /** ISO 18013-5 §8.3.2.1.2.3: status 0 = OK. */
    const val DEVICE_RESPONSE_STATUS_OK = 0L
}
