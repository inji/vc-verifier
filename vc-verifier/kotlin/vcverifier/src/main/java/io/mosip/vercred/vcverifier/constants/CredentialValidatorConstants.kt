package io.mosip.vercred.vcverifier.constants

object CredentialValidatorConstants {

    const val CREDENTIALS_CONTEXT_V1_URL = "https://www.w3.org/2018/credentials/v1"
    const val CREDENTIALS_CONTEXT_V2_URL = "https://www.w3.org/ns/credentials/v2"
    const val VERIFIABLE_CREDENTIAL = "VerifiableCredential"

    const val ISSUER = "issuer"
    const val CREDENTIAL_SUBJECT = "credentialSubject"
    const val HOLDER = "holder"
    const val PROOF = "proof"
    const val TYPE = "type"
    const val CONTEXT = "@context"
    const val ISSUANCE_DATE = "issuanceDate"
    const val EXPIRATION_DATE = "expirationDate"
    const val ID = "id"
    const val JWS = "jws"
    const val VALID_FROM = "validFrom"
    const val VALID_UNTIL = "validUntil"
    const val CREDENTIAL_STATUS = "credentialStatus"
    const val EVIDENCE = "evidence"
    const val TERMS_OF_USE = "termsOfUse"
    const val REFRESH_SERVICE = "refreshService"
    const val CREDENTIAL_SCHEMA = "credentialSchema"
    const val NAME = "name"
    const val DESCRIPTION = "description"
    const val LANGUAGE = "language"
    const val VALUE = "value"

    const val ALGORITHM = "Algorithm"

    private const val VALIDATION_ERROR = "Validation Error: "
    const val ERROR_MISSING_REQUIRED_FIELDS = "${VALIDATION_ERROR}Missing required field: "


    const val ERROR_CODE_EMPTY_VC_JSON = "ERR_EMPTY_VC"
    const val ERROR_CODE_MISSING = "ERR_MISSING_"
    const val ERROR_CODE_INVALID = "ERR_INVALID_"
    const val ERROR_CODE_GENERIC = "ERR_GENERIC"

    const val ERROR_MESSAGE_CONTEXT_FIRST_LINE = "${VALIDATION_ERROR}$CREDENTIALS_CONTEXT_V1_URL or $CREDENTIALS_CONTEXT_V2_URL needs to be first in the list of contexts."
    const val ERROR_MESSAGE_EMPTY_VC_JSON = "${VALIDATION_ERROR}Input VC JSON string is null or empty."
    const val ERROR_MESSAGE_TYPE_VERIFIABLE_CREDENTIAL = "${VALIDATION_ERROR}type must include `VerifiableCredential`."
    const val ERROR_INVALID_URI = "${VALIDATION_ERROR}Invalid URI: "
    const val ERROR_INVALID_FIELD = "${VALIDATION_ERROR}Invalid Field: "
    const val EXCEPTION_DURING_VALIDATION = "Exception during Validation: "
    const val ERROR_MESSAGE_ALGORITHM_NOT_SUPPORTED = "${VALIDATION_ERROR}Algorithm used in the proof is not matching with supported algorithms"
    const val ERROR_MESSAGE_PROOF_TYPE_NOT_SUPPORTED = "${VALIDATION_ERROR}Proof Type is not matching with supported types"
    const val ERROR_CREDENTIAL_SUBJECT_NON_NULL_OBJECT = "$CREDENTIAL_SUBJECT must be a non-null object or array of objects."
    const val ERROR_ISSUANCE_DATE_INVALID = "${VALIDATION_ERROR}issuanceDate is not valid."
    const val ERROR_EXPIRATION_DATE_INVALID = "${VALIDATION_ERROR}expirationDate is not valid."
    const val ERROR_VALID_FROM_INVALID = "${VALIDATION_ERROR}validFrom is not valid."
    const val ERROR_VALID_UNTIL_INVALID = "${VALIDATION_ERROR}validUntil is not valid."

    const val ERROR_MESSAGE_EMPTY_VC_CWT="${VALIDATION_ERROR}Input VC CWT string is null or empty."

    const val ERROR_MESSAGE_INVALID_HEX_VC_CWT="${VALIDATION_ERROR}Invalid hexadecimal format"


    const val ERROR_CODE_VC_EXPIRED = "ERR_VC_EXPIRED"
    const val ERROR_MESSAGE_VC_EXPIRED = "VC is expired"

    const val ERROR_CODE_CURRENT_DATE_BEFORE_ISSUANCE_DATE = "ERR_ISSUANCE_DATE_IS_FUTURE_DATE"
    const val ERROR_CURRENT_DATE_BEFORE_ISSUANCE_DATE = "${VALIDATION_ERROR}The current date time is before the issuanceDate"

    const val ERROR_CODE_CURRENT_DATE_BEFORE_VALID_FROM = "ERR_VALID_FROM_IS_FUTURE_DATE"
    const val ERROR_CURRENT_DATE_BEFORE_VALID_FROM = "${VALIDATION_ERROR}The current date time is before the validFrom Date"

    const val ERROR_CODE_CURRENT_DATE_BEFORE_PROCESSING_DATE = "ERR_PROCESSING_DATE_IS_FUTURE_DATE"
    const val ERROR_CURRENT_DATE_BEFORE_PROCESSING_DATE = "${VALIDATION_ERROR}The current date time is before the not before(nbf) claim Date"

    const val ERROR_MESSAGE_NAME = "${VALIDATION_ERROR}name should be string or array of Language Object"
    const val ERROR_MESSAGE_DESCRIPTION = "${VALIDATION_ERROR}description should be string or array of Language Object"

    const val ERROR_MESSAGE_INVALID_SIGNED_MSO = "invalid validityInfo->signed in the MSO of the credential"
    const val ERROR_MESSAGE_INVALID_EXPECTED_UPDATE_MSO = "invalid validityInfo->expectedUpdate in the MSO of the credential"
    const val ERROR_CODE_INVALID_MSO = "${ERROR_CODE_INVALID}MSO"
    const val ERROR_CODE_INVALID_VALIDITY_INFO_MSO = "${ERROR_CODE_INVALID}VALIDITY_INFO_MSO"

    const val ERROR_MESSAGE_INVALID_VALID_FROM_MSO = "invalid validFrom in the MSO of the credential"
    const val ERROR_CODE_INVALID_VALID_FROM_MSO = "${ERROR_CODE_INVALID}VALID_FROM_MSO"
    const val ERROR_MESSAGE_VALID_FROM_BEFORE_SIGNED_MSO = "validFrom must not be earlier than signed"

    const val ERROR_MESSAGE_INVALID_VALID_UNTIL_MSO = "validUntil in the MSO is not a valid date"
    const val ERROR_CODE_INVALID_VALID_UNTIL_MSO = "${ERROR_CODE_INVALID}VALID_UNTIL_MSO"

    const val ERROR_MESSAGE_INVALID_DATE_MSO = "invalid validUntil / validFrom in the MSO of the credential"
    const val ERROR_CODE_INVALID_DATE_MSO = "${ERROR_CODE_INVALID}DATE_MSO"
    const val ERROR_CODE_INVALID_VALIDITY_INFO = "${ERROR_CODE_INVALID}VALIDITY_INFO"

    const val ERROR_CODE_INVALID_X5C_CERT_VALIDITY = "${ERROR_CODE_INVALID}X5C_CERT_VALIDITY"
    const val ERROR_MESSAGE_INVALID_DS_CERT_VALIDITY =
        "DS certificate is outside its validity period"

    const val ERROR_CODE_INVALID_DS_CERT_EKU = "${ERROR_CODE_INVALID}DS_CERT_EKU"
    const val ERROR_MESSAGE_INVALID_DS_CERT_EKU =
        "DS certificate is missing the required mDL extended key usage"
    const val ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU =
        "DS certificate is missing the required Photo ID extended key usage"

    const val ERROR_CODE_INVALID_DS_CERT_KEY_USAGE = "${ERROR_CODE_INVALID}DS_CERT_KEY_USAGE"
    const val ERROR_MESSAGE_INVALID_DS_CERT_KEY_USAGE =
        "DS certificate key usage must include digitalSignature"

    const val ERROR_CODE_INVALID_SIGNED_OUTSIDE_DS_CERT = "${ERROR_CODE_INVALID}SIGNED_OUTSIDE_DS_CERT"
    const val ERROR_MESSAGE_INVALID_SIGNED_OUTSIDE_DS_CERT =
        "MSO signed date is outside the DS certificate validity period"

    const val ERROR_CODE_INVALID_ISSUING_COUNTRY = "${ERROR_CODE_INVALID}ISSUING_COUNTRY"
    const val ERROR_MESSAGE_INVALID_ISSUING_COUNTRY =
        "issuing_country does not match the DS certificate countryName"

    const val ERROR_CODE_INVALID_ISSUING_JURISDICTION = "${ERROR_CODE_INVALID}ISSUING_JURISDICTION"
    const val ERROR_MESSAGE_INVALID_ISSUING_JURISDICTION =
        "issuing_jurisdiction does not match the DS certificate stateOrProvinceName"

    const val ERROR_CODE_INVALID_VALUE_DIGESTS = "${ERROR_CODE_INVALID}VALUE_DIGESTS"
    const val ERROR_MESSAGE_INVALID_VALUE_DIGESTS =
        "valueDigests verification failed - mismatch or missing digest for a received record"

    const val ERROR_CODE_LIKELY_TAMPERED = "ERR_LIKELY_TAMPERED"
    const val ERROR_MESSAGE_LIKELY_TAMPERED =
        "Credential data does not match the issuer-signed digests and is likely tampered"

    const val ERROR_CODE_INVALID_DS_CERT_SUBJECT = "${ERROR_CODE_INVALID}DS_CERT_SUBJECT"
    const val ERROR_MESSAGE_INVALID_DS_CERT_SUBJECT =
        "DS certificate subject could not be parsed"

    const val ERROR_CODE_INVALID_DIGEST_ID = "${ERROR_CODE_INVALID}DIGEST_ID"
    const val ERROR_MESSAGE_INVALID_DIGEST_ID =
        "Duplicate digestID found in a namespace"
    const val ERROR_MESSAGE_DIGEST_ID_OUT_OF_RANGE =
        "digestID must be an unsigned integer less than 2^31"
    const val ERROR_MESSAGE_MISSING_DIGEST_ID =
        "digestID is missing or not an unsigned integer"

    const val ERROR_CODE_INVALID_DIGEST_SALT = "${ERROR_CODE_INVALID}DIGEST_SALT"
    const val ERROR_MESSAGE_INVALID_DIGEST_SALT =
        "IssuerSignedItem random (salt) must be a byte string of at least 16 bytes"

    const val ERROR_CODE_INVALID_DIGEST_ALGORITHM = "${ERROR_CODE_INVALID}DIGEST_ALGORITHM"
    const val ERROR_MESSAGE_INVALID_DIGEST_ALGORITHM =
        "digestAlgorithm must be SHA-256, SHA-384 or SHA-512"

    const val ERROR_CODE_INVALID_MSO_VERSION = "${ERROR_CODE_INVALID}MSO_VERSION"
    const val ERROR_MESSAGE_INVALID_MSO_VERSION = "MSO version major number must be 1"

    const val ERROR_CODE_MISSING_ALG = "${ERROR_CODE_MISSING}ALG"
    const val ERROR_MESSAGE_MISSING_ALG = "alg is missing from the COSE protected header"
    const val ERROR_CODE_INVALID_PROTECTED_HEADER = "${ERROR_CODE_INVALID}PROTECTED_HEADER"
    const val ERROR_MESSAGE_MALFORMED_PROTECTED_HEADER = "COSE protected header is malformed"

    const val ERROR_CODE_INVALID_ALG = "${ERROR_CODE_INVALID}ALG"
    const val ERROR_MESSAGE_INVALID_MSO_ALG = "alg must be ES256 (-7)"
    const val ERROR_MESSAGE_INVALID_DS_CERT_KEY_FOR_ALG =
        "DS certificate key must be an EC P-256 key for ES256"

    const val ERROR_CODE_INVALID_MDL_ELEMENT = "${ERROR_CODE_INVALID}MDL_ELEMENT"
    const val ERROR_MESSAGE_INVALID_MDL_ELEMENT_TYPE =
        "mDL data element has an invalid type"
    const val ERROR_MESSAGE_INVALID_MDL_ELEMENT_TEXT =
        "mDL text element must be printable Latin-1 and at most 150 characters"
    const val ERROR_MESSAGE_INVALID_DRIVING_PRIVILEGES =
        "driving_privileges structure is invalid"
    const val ERROR_MESSAGE_MISSING_MDL_MANDATORY_ELEMENT =
        "Mandatory mDL data element is missing"
    const val ERROR_MESSAGE_INVALID_MDL_AGE =
        "age_over_NN / age_in_years is inconsistent with birth_date"

    const val ERROR_CODE_INVALID_PHOTO_ID_ELEMENT = "${ERROR_CODE_INVALID}PHOTO_ID_ELEMENT"
    const val ERROR_MESSAGE_INVALID_PHOTO_ID_ELEMENT_TYPE =
        "Photo ID data element has an invalid type"
    const val ERROR_MESSAGE_MISSING_PHOTO_ID_MANDATORY_ELEMENT =
        "Mandatory Photo ID data element is missing"

    const val ERROR_CODE_INVALID_DOC_TYPE = "${ERROR_CODE_INVALID}DOC_TYPE"
    const val ERROR_MESSAGE_MISSING_DOC_TYPE = "docType is missing from the credential"
    const val ERROR_MESSAGE_DOC_TYPE_MISMATCH = "docType does not match the docType in the MSO"

    const val ERROR_CODE_INVALID_ISSUE_DATE = "${ERROR_CODE_INVALID}ISSUE_DATE"
    const val ERROR_MESSAGE_INVALID_ISSUE_DATE =
        "issue_date must not be after validFrom"
    const val ERROR_MESSAGE_INVALID_ISSUE_DATE_FORMAT =
        "issue_date must be a valid full-date (YYYY-MM-DD) or tdate (YYYY-MM-DDThh:mm:ssZ)"

    const val ERROR_CODE_INVALID_ISSUER_SIGNED_ITEM = "${ERROR_CODE_INVALID}ISSUER_SIGNED_ITEM"
    const val ERROR_MESSAGE_INVALID_ISSUER_SIGNED_ITEM =
        "Each nameSpaces record must be a tag-24 byte string"
    const val ERROR_MESSAGE_INVALID_ISSUER_SIGNED_ITEM_CONTENT =
        "IssuerSignedItem must be a map with a text elementIdentifier and an elementValue"
    const val ERROR_MESSAGE_DUPLICATE_ELEMENT_IDENTIFIER =
        "Duplicate elementIdentifier found in a namespace"
    const val ERROR_MESSAGE_INVALID_NAME_SPACES_ENCODING =
        "Failed to capture as-received IssuerSignedItemBytes"

    const val ERROR_MESSAGE_INVALID_VALUE_DIGESTS_STRUCTURE =
        "valueDigests must map each namespace to a map of digestID (uint) to digest (bstr)"
    const val ERROR_MESSAGE_MSO_NOT_TAGGED =
        "MSO payload must be tag-24 encoded MobileSecurityObjectBytes"
    const val ERROR_MESSAGE_INVALID_MSO_DIGEST_ID =
        "valueDigests digestID keys must be less than 2^31"
    const val ERROR_MESSAGE_MISSING_SIGNED_MSO = "validityInfo->signed is missing in the MSO of the credential"

    const val ERROR_CODE_INVALID_MSO_DATE_FORMAT = "${ERROR_CODE_INVALID}MSO_DATE_FORMAT"
    const val ERROR_MESSAGE_INVALID_MSO_DATE_FORMAT =
        "validityInfo dates must have no fractional seconds and end in Z"

    const val ERROR_CODE_INVALID_JWT_FORMAT = "${ERROR_CODE_INVALID}JWT_FORMAT"
    const val ERROR_MESSAGE_INVALID_JWT_FORMAT = "${VALIDATION_ERROR}Invalid JWT format"

    const val ERROR_CODE_MISSING_VCT = "${ERROR_CODE_MISSING}VCT"
    const val ERROR_MESSAGE_MISSING_VCT = "${VALIDATION_ERROR}Missing or empty 'vct' in JWT payload"

    const val ERROR_CODE_INVALID_VCT_URI = "${ERROR_CODE_INVALID}VCT_URI"
    const val ERROR_MESSAGE_INVALID_VCT_URI = "${VALIDATION_ERROR}'vct' must be a valid URI when it contains ':'"

    const val ERROR_CODE_INVALID_DISCLOSURE_FORMAT = "${ERROR_CODE_INVALID}DISCLOSURE_FORMAT"
    const val ERROR_MESSAGE_INVALID_DISCLOSURE_FORMAT = "${VALIDATION_ERROR}Disclosure is not a valid base64url-encoded JSON array"

    const val ERROR_CODE_INVALID_DISCLOSURE_STRUCTURE = "${ERROR_CODE_INVALID}DISCLOSURE_STRUCTURE"
    const val ERROR_MESSAGE_INVALID_DISCLOSURE_STRUCTURE = "${VALIDATION_ERROR}Disclosure must be a 2- or 3-element JSON array"

    const val ERROR_CODE_INVALID_DISCLOSURE_CLAIM_NAME = "${ERROR_CODE_INVALID}DISCLOSURE_CLAIM_NAME"
    const val ERROR_MESSAGE_INVALID_DISCLOSURE_CLAIM_NAME = "${VALIDATION_ERROR}Disclosure has invalid or reserved claim name (starts with underscore)"

    const val ERROR_CODE_INVALID_KB_JWT_FORMAT = "${ERROR_CODE_INVALID}KB_JWT_FORMAT"
    const val ERROR_MESSAGE_INVALID_KB_JWT_FORMAT = "${VALIDATION_ERROR}Invalid Key Binding JWT format"

    const val ERROR_CODE_MISSING_KB_JWT = "${ERROR_CODE_MISSING}KB_JWT"
    const val ERROR_MESSAGE_MISSING_KB_JWT = "Missing Key Binding JWT"

    const val ERROR_MESSAGE_INVALID_X5C_CERT_VALIDITY =
        "x5c certificate is outside its validity period"

    // mso_mdoc presentation (ISO 18013-5 DeviceResponse over OpenID4VP 1.0)
    const val ERROR_CODE_INVALID_DEVICE_RESPONSE = "${ERROR_CODE_INVALID}DEVICE_RESPONSE"
    const val ERROR_MESSAGE_INVALID_DEVICE_RESPONSE =
        "DeviceResponse is not valid base64url-encoded CBOR of the ISO 18013-5 structure"
    const val ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION = "DeviceResponse version major must be 1"
    const val ERROR_MESSAGE_INVALID_DOCUMENT =
        "Document must have a text docType, an issuerSigned map and a deviceSigned map"

    const val ERROR_MESSAGE_INVALID_ISSUER_SIGNED =
        "issuerSigned must contain issuerAuth, optionally nameSpaces, and nothing else"

    const val ERROR_CODE_DEVICE_RESPONSE_STATUS = "ERR_DEVICE_RESPONSE_STATUS"
    const val ERROR_MESSAGE_DEVICE_RESPONSE_STATUS = "DeviceResponse status is not OK (0)"
    const val ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS = "DeviceResponse contains no documents"
    const val ERROR_MESSAGE_DEVICE_RESPONSE_MULTIPLE_DOCUMENTS = "DeviceResponse must contain exactly one document"

    const val ERROR_CODE_INVALID_DEVICE_KEY = "${ERROR_CODE_INVALID}DEVICE_KEY"
    const val ERROR_MESSAGE_INVALID_DEVICE_KEY =
        "MSO deviceKeyInfo.deviceKey must be an EC2 P-256 COSE_Key"

    const val ERROR_CODE_INVALID_DEVICE_SIGNATURE = "${ERROR_CODE_INVALID}DEVICE_SIGNATURE"
    const val ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE =
        "Holder proof failed: deviceSignature does not verify for this session"

    const val ERROR_CODE_INVALID_DEVICE_AUTH = "${ERROR_CODE_INVALID}DEVICE_AUTH"
    const val ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE =
        "deviceSignature must be a COSE_Sign1 with a detached (null) payload"
    const val ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG = "deviceSignature alg must be ES256 (-7)"
    const val ERROR_MESSAGE_UNSUPPORTED_DEVICE_SIGNATURE_CRIT =
        "deviceSignature lists a critical header that is not supported"
    const val ERROR_MESSAGE_INVALID_DEVICE_AUTH =
        "deviceAuth must contain exactly one of deviceSignature or deviceMac"
    const val ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES =
        "deviceSigned.nameSpaces must be tag-24 encoded DeviceNameSpaces, with no empty namespace or repeated key"

    const val ERROR_CODE_UNSUPPORTED_DEVICE_AUTH = "ERR_UNSUPPORTED_DEVICE_AUTH"
    const val ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC =
        "Holder proof with deviceMac is not supported; only deviceSignature is accepted"

    const val ERROR_CODE_HOLDER_PROOF_NOT_CHECKED = "ERR_HOLDER_PROOF_NOT_CHECKED"
    const val ERROR_MESSAGE_HOLDER_PROOF_NOT_CHECKED =
        "Holder proof not checked: the issuer proof of the document failed"

    const val ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT = "ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT"
    const val ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT =
        "A device-signed data element is not allowed by the MSO keyAuthorizations"


    val ALGORITHMS_SUPPORTED = listOf(
        "PS256",
        "RS256",
        "EdDSA",
        "ES256",
        "ES256K"
    )

    val PROOF_TYPES_SUPPORTED = listOf(
        "RsaSignature2018",
        "Ed25519Signature2018",
        "Ed25519Signature2020",
        "EcdsaSecp256k1Signature2019",
        "EcdsaSecp256r1Signature2019",
        "DataIntegrityProof",
    )
}
