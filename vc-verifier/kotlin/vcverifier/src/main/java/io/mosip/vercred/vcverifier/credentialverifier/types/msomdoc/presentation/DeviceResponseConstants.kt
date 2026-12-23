package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

// ISO 18013-5 DeviceResponse and MSO keys used only for presentations; the keys shared with
// mso_mdoc credentials (docType, documents, issuerSigned, issuerAuth, nameSpaces, version) are in
// MsoMdocVerifiableCredential.kt.
internal const val DEVICE_RESPONSE_STATUS = "status"
internal const val DEVICE_RESPONSE_DOCUMENT_ERRORS = "documentErrors"
internal const val DOCUMENT_DEVICE_SIGNED = "deviceSigned"
internal const val DOCUMENT_ERRORS = "errors"
internal const val DEVICE_SIGNED_DEVICE_AUTH = "deviceAuth"
internal const val DEVICE_AUTH_SIGNATURE = "deviceSignature"
internal const val DEVICE_AUTH_MAC = "deviceMac"
internal const val MSO_DEVICE_KEY_INFO = "deviceKeyInfo"
internal const val MSO_DEVICE_KEY = "deviceKey"
internal const val MSO_KEY_AUTHORIZATIONS = "keyAuthorizations"
internal const val KEY_AUTHORIZATIONS_DATA_ELEMENTS = "dataElements"

/** ISO 18013-5 §8.3.2.1.2.3: status 0 = OK. */
internal const val DEVICE_RESPONSE_STATUS_OK = 0L
