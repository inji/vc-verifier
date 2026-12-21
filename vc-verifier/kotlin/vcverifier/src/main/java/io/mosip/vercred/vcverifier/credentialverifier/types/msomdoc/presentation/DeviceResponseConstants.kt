package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

// ISO 18013-5 DeviceResponse and MSO keys used for presentations.
internal const val DEVICE_RESPONSE_VERSION = "version"
internal const val DEVICE_RESPONSE_DOCUMENTS = "documents"
internal const val DEVICE_RESPONSE_STATUS = "status"
internal const val DEVICE_RESPONSE_DOCUMENT_ERRORS = "documentErrors"
internal const val DOCUMENT_DOC_TYPE = "docType"
internal const val DOCUMENT_ISSUER_SIGNED = "issuerSigned"
internal const val DOCUMENT_DEVICE_SIGNED = "deviceSigned"
internal const val DOCUMENT_ERRORS = "errors"
internal const val ISSUER_SIGNED_ISSUER_AUTH = "issuerAuth"
internal const val ISSUER_SIGNED_NAME_SPACES = "nameSpaces"
internal const val DEVICE_SIGNED_NAME_SPACES = "nameSpaces"
internal const val DEVICE_SIGNED_DEVICE_AUTH = "deviceAuth"
internal const val DEVICE_AUTH_SIGNATURE = "deviceSignature"
internal const val DEVICE_AUTH_MAC = "deviceMac"
internal const val MSO_DEVICE_KEY_INFO = "deviceKeyInfo"
internal const val MSO_DEVICE_KEY = "deviceKey"
internal const val MSO_KEY_AUTHORIZATIONS = "keyAuthorizations"
internal const val KEY_AUTHORIZATIONS_NAME_SPACES = "nameSpaces"
internal const val KEY_AUTHORIZATIONS_DATA_ELEMENTS = "dataElements"

/** ISO 18013-5 §8.3.2.1.2.3: status 0 = OK. */
internal const val DEVICE_RESPONSE_STATUS_OK = 0L
