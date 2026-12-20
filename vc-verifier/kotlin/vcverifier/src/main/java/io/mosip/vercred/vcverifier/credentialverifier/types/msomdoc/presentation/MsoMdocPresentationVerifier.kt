package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DOC_TYPE_MISMATCH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DOCUMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.COSE_ALG_HEADER_LABEL
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOC_TYPE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.SUPPORTED_COSE_ALGS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.decodeIssuerSignedItems
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentVerificationResult
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationVerificationResult
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.Base64Encoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.util.logging.Logger

private typealias Claims = kotlin.collections.Map<String, kotlin.collections.Map<String, Any?>>

/**
 * Verifies an ISO 18013-5 `DeviceResponse` received over OpenID4VP 1.0 (one `vp_token` entry for
 * an `mso_mdoc` DCQL query).
 *
 * For every document:
 * 1. Issuer proof: `issuerSigned` (as received) goes through the same validation and verification
 *    as an `mso_mdoc` credential, then `Document.docType` must equal the MSO `docType`.
 * 2. Holder proof: `deviceSignature` must verify, with the MSO `deviceKey`, over
 *    DeviceAuthenticationBytes built from the verifier's own OpenID4VP SessionTranscript; and every
 *    device-signed element must be allowed by the MSO `keyAuthorizations`. `deviceMac` is not
 *    supported yet.
 */
internal class MsoMdocPresentationVerifier(
    private val options: MsoMdocVerificationOptions = MsoMdocVerificationOptions(),
) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val credentialsVerifier = CredentialsVerifier()

    private class ParsedDeviceResponse(val documents: List<DataItem>, val rawDocuments: List<RawDocument>)

    fun verify(deviceResponse: String, handover: OpenID4VPHandoverInput): MsoMdocPresentationVerificationResult {
        val parsed = try {
            parseDeviceResponse(deviceResponse)
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return MsoMdocPresentationVerificationResult(exception.toResult(), emptyList())
        }

        val sessionTranscript = MdocSessionTranscript.build(handover)
        val documentResults = parsed.documents.mapIndexed { index, document ->
            verifyDocument(index, document, parsed.rawDocuments[index], sessionTranscript)
        }
        return MsoMdocPresentationVerificationResult(overallResult(documentResults), documentResults)
    }

    private fun parseDeviceResponse(deviceResponse: String): ParsedDeviceResponse {
        val bytes = try {
            Base64Decoder().decodeFromBase64Url(deviceResponse)
        } catch (exception: Exception) {
            throw invalidDeviceResponse("not base64url: ${exception.message}")
        }
        val response = try {
            BoundedCborDecoder.decode(bytes).singleOrNull() as? Map
        } catch (exception: Exception) {
            null
        } ?: throw invalidDeviceResponse("not a single CBOR map")

        val version = (response.getOrNull(DEVICE_RESPONSE_VERSION) as? UnicodeString)?.string
        if (version != DEVICE_RESPONSE_VERSION_1_0) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }

        val status = response.getOrNull(DEVICE_RESPONSE_STATUS) as? UnsignedInteger
            ?: throw invalidDeviceResponse("status is missing or not an unsigned integer")
        if (status.value != java.math.BigInteger.valueOf(DEVICE_RESPONSE_STATUS_OK)) {
            logger.warning("DeviceResponse status is ${status.value}")
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_STATUS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }

        val documents = when (val item = response.getOrNull(DEVICE_RESPONSE_DOCUMENTS)) {
            null -> emptyList()
            is Array -> item.dataItems
            else -> throw invalidDeviceResponse("documents is not an array")
        }
        if (documents.isEmpty()) {
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }

        val rawDocuments = try {
            DeviceResponseRawBytes.extract(bytes)
        } catch (exception: Exception) {
            throw invalidDeviceResponse("raw capture failed: ${exception.message}")
        }
        if (rawDocuments.size != documents.size) {
            throw invalidDeviceResponse("raw capture found ${rawDocuments.size} of ${documents.size} documents")
        }
        return ParsedDeviceResponse(documents, rawDocuments)
    }

    private fun verifyDocument(
        index: Int,
        document: DataItem,
        raw: RawDocument,
        sessionTranscript: Array,
    ): MsoMdocDocumentVerificationResult {
        val documentMap = document as? Map
        val docType = (documentMap?.getOrNull(DOC_TYPE) as? UnicodeString)?.string
        val deviceSigned = documentMap?.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map
        val hasIssuerSigned = documentMap?.getOrNull(DOCUMENT_ISSUER_SIGNED) is Map
        if (docType == null || deviceSigned == null || !hasIssuerSigned ||
            raw.docType == null || raw.issuerSigned == null
        ) {
            logger.warning("Document $index is malformed")
            val result = VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return MsoMdocDocumentVerificationResult(docType, result, null, null)
        }

        // 1. Issuer proof: the as-received IssuerSigned is an OpenID4VCI 1.0 mso_mdoc credential.
        val issuerSigned = Base64Encoder().encodeToBase64Url(raw.issuerSigned)
        val issuerCheck = credentialsVerifier.verifyWithMdocOptions(
            issuerSigned,
            CredentialFormat.MSO_MDOC,
            false,
            options,
        )
        if (!issuerCheck.verificationStatus) {
            logger.warning("Document $index issuer proof failed: ${issuerCheck.verificationErrorCode}")
            return MsoMdocDocumentVerificationResult(docType, issuerCheck, issuerCheck, null)
        }
        val (_, credentialData, _) = MsoMdocVerifiableCredential(options).parse(issuerSigned)
        val mso = credentialData.mso
        if ((mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string != docType) {
            logger.warning("Document $index docType does not match the MSO docType")
            val mismatch = VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            return MsoMdocDocumentVerificationResult(docType, mismatch, mismatch, null)
        }

        // 2. Holder proof, only once the issuer proof (and so the MSO deviceKey) is trusted.
        val deviceSignedClaims = try {
            verifyHolderProof(deviceSigned, raw, mso, sessionTranscript)
        } catch (exception: ValidationException) {
            logger.warning("Document $index holder proof failed: ${exception.errorCode}")
            val holderFailure = exception.toResult()
            return MsoMdocDocumentVerificationResult(docType, holderFailure, issuerCheck, holderFailure)
        }

        val issuerSignedClaims: Claims = decodeIssuerSignedItems(credentialData.issuerSigned.namespaces)
            .groupBy { it.namespace }
            .mapValues { (_, items) -> items.associate { it.elementIdentifier to it.elementValue.toKotlinValue() } }
        return MsoMdocDocumentVerificationResult(
            docType = docType,
            verificationResult = issuerCheck,
            issuerProofResult = issuerCheck,
            holderProofResult = VerificationResult(true, "", ""),
            issuerSignedClaims = issuerSignedClaims,
            deviceSignedClaims = deviceSignedClaims,
        )
    }

    /** ISO 18013-5 §9.1.3: mdoc authentication with deviceSignature. Returns the device-signed claims. */
    private fun verifyHolderProof(
        deviceSigned: Map,
        raw: RawDocument,
        mso: Map,
        sessionTranscript: Array,
    ): Claims {
        val deviceKey = MdocDeviceKey.toPublicKey(
            mso.getOrNull(MSO_DEVICE_KEY_INFO)?.getOrNull(MSO_DEVICE_KEY)
        )

        val deviceAuth = deviceSigned.getOrNull(DEVICE_SIGNED_DEVICE_AUTH) as? Map
            ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        val deviceSignature = deviceAuth.getOrNull(DEVICE_AUTH_SIGNATURE)
        val deviceMac = deviceAuth.getOrNull(DEVICE_AUTH_MAC)
        if (deviceSignature == null && deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC, ERROR_CODE_UNSUPPORTED_DEVICE_AUTH)
        }
        if (deviceSignature == null || deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        }

        val deviceNameSpaces = decodeDeviceNameSpaces(deviceSigned, raw)
        requireDeviceSignatureStructure(deviceSignature)

        val deviceAuthenticationBytes = MdocSessionTranscript.deviceAuthenticationBytes(
            sessionTranscript,
            raw.docType!!,
            raw.deviceNameSpaces!!,
        )
        if (!CoseSignatureVerifierImpl().verifyDetached(deviceKey, deviceSignature, deviceAuthenticationBytes)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        }

        requireAuthorized(deviceNameSpaces, mso)
        return deviceNameSpaces
    }

    /**
     * `deviceSigned.nameSpaces` = #6.24(bstr .cbor DeviceNameSpaces),
     * DeviceNameSpaces = { * NameSpace => { + DataElementIdentifier => DataElementValue } }.
     */
    private fun decodeDeviceNameSpaces(deviceSigned: Map, raw: RawDocument): Claims {
        val tagged = deviceSigned.getOrNull(DEVICE_SIGNED_NAME_SPACES) as? ByteString
        val rawBytes = raw.deviceNameSpaces
        if (tagged == null || tagged.tag?.value != TAG_ENCODED_CBOR || rawBytes == null) {
            throw invalidDeviceNameSpaces()
        }
        // Guard that the as-received bytes (signed over) are the item that was parsed (returned).
        val rawItem = try {
            BoundedCborDecoder.decode(rawBytes).singleOrNull() as? ByteString
        } catch (exception: Exception) {
            null
        }
        if (rawItem == null || !rawItem.bytes.contentEquals(tagged.bytes)) {
            throw invalidDeviceNameSpaces()
        }
        val nameSpaces = try {
            BoundedCborDecoder.decode(tagged.bytes).singleOrNull() as? Map
        } catch (exception: Exception) {
            null
        } ?: throw invalidDeviceNameSpaces()

        return nameSpaces.keys.associate { namespaceKey ->
            val namespace = (namespaceKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
            val elements = nameSpaces.get(namespaceKey) as? Map ?: throw invalidDeviceNameSpaces()
            namespace to elements.keys.associate { elementKey ->
                val identifier = (elementKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
                identifier to elements.get(elementKey).toKotlinValue()
            }
        }
    }

    /** COSE_Sign1 = [ protected: bstr, unprotected: map, payload: null (detached), signature: bstr ], alg ES256. */
    private fun requireDeviceSignatureStructure(deviceSignature: DataItem) {
        val parts = (deviceSignature as? Array)?.dataItems
        val protectedHeader = parts?.getOrNull(0) as? ByteString
        if (parts == null || parts.size != 4 || protectedHeader == null || parts[1] !is Map ||
            (parts[2] as? SimpleValue)?.simpleValueType != SimpleValueType.NULL || parts[3] !is ByteString
        ) {
            throw ValidationException(ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        }
        val alg = try {
            val header = BoundedCborDecoder.decode(protectedHeader.bytes).singleOrNull() as? Map
            (header?.get(UnsignedInteger(COSE_ALG_HEADER_LABEL)) as? co.nstant.`in`.cbor.model.Number)?.value
        } catch (exception: Exception) {
            null
        }
        if (alg == null || alg !in SUPPORTED_COSE_ALGS) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        }
    }

    /**
     * ISO 18013-5 §9.1.2.4: KeyAuthorizations = { ? "nameSpaces": [+ NameSpace],
     * ? "dataElements": { + NameSpace => [+ DataElementIdentifier] } }. A device-signed element is
     * allowed when its whole namespace is authorized, or the element itself is.
     */
    private fun requireAuthorized(deviceNameSpaces: Claims, mso: Map) {
        if (deviceNameSpaces.values.all { it.isEmpty() }) return
        val keyAuthorizations = mso.getOrNull(MSO_DEVICE_KEY_INFO)?.getOrNull(MSO_KEY_AUTHORIZATIONS) as? Map
        val authorizedNameSpaces = (keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_NAME_SPACES) as? Array)
            ?.dataItems?.mapNotNull { (it as? UnicodeString)?.string }?.toSet()
            .orEmpty()
        val authorizedElements = keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_DATA_ELEMENTS) as? Map

        deviceNameSpaces.forEach { (namespace, elements) ->
            if (namespace in authorizedNameSpaces) return@forEach
            val allowed = (authorizedElements?.getOrNull(namespace) as? Array)
                ?.dataItems?.mapNotNull { (it as? UnicodeString)?.string }?.toSet()
                .orEmpty()
            if (!allowed.containsAll(elements.keys)) {
                logger.warning("Device-signed element in namespace '$namespace' is not authorized")
                throw ValidationException(
                    ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT,
                    ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
                )
            }
        }
    }

    private fun overallResult(documentResults: List<MsoMdocDocumentVerificationResult>): VerificationResult {
        documentResults.firstOrNull { !it.verificationResult.verificationStatus }
            ?.let { return it.verificationResult }
        // All verified; surface a soft warning such as ERR_VC_EXPIRED if any document has one.
        return documentResults.firstOrNull { it.verificationResult.verificationErrorCode.isNotEmpty() }
            ?.verificationResult
            ?: VerificationResult(true, "", "")
    }

    private fun invalidDeviceResponse(detail: String): ValidationException {
        logger.warning("Invalid DeviceResponse: $detail")
        return ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
    }

    private fun invalidDeviceNameSpaces() =
        ValidationException(ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES, ERROR_CODE_INVALID_DEVICE_RESPONSE)

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
