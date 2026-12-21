package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.Number
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_AUTH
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
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.COSE_ALG_HEADER_LABEL
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOC_TYPE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MDOC_VERSION_PATTERN
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocCredentialData
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.SUPPORTED_COSE_ALGS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.credentialverifier.validator.MsoMdocValidator
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MsoMdocVerifier
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentError
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentVerificationResult
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationVerificationResult
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.math.BigInteger
import java.util.logging.Level
import java.util.logging.Logger

private typealias Claims = kotlin.collections.Map<String, kotlin.collections.Map<String, Any?>>
private typealias DataElements = kotlin.collections.Map<String, kotlin.collections.Map<String, DataItem>>

private val ISSUER_SIGNED_KEYS = setOf<DataItem>(
    UnicodeString(ISSUER_SIGNED_ISSUER_AUTH),
    UnicodeString(ISSUER_SIGNED_NAME_SPACES),
)

/**
 * Verifies an ISO 18013-5 `DeviceResponse` received over OpenID4VP 1.0 (one `vp_token` entry for
 * an `mso_mdoc` DCQL query).
 *
 * For every document:
 * 1. Issuer proof: `issuerSigned` goes through the same validation and verification as an `mso_mdoc`
 *    credential (digests over the bytes as received), then `Document.docType` must equal the MSO `docType`.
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
    private val mdocCredential = MsoMdocVerifiableCredential(options)

    private class ParsedDeviceResponse(
        val documents: List<DataItem>,
        val rawDocuments: List<RawDocument>,
        val documentErrors: List<MsoMdocDocumentError>,
    )

    /** @param items the issuer-signed items whose digests were checked; empty when [result] failed. */
    private class IssuerProof(
        val result: VerificationResult,
        val credentialData: MsoMdocCredentialData?,
        val items: List<DecodedIssuerSignedItem>,
    )

    /** @param credentialData the parsed credential, only when the document verified. */
    private class CheckedDocument(
        val result: MsoMdocDocumentVerificationResult,
        val credentialData: MsoMdocCredentialData? = null,
    )

    private class CheckedPresentation(
        val result: VerificationResult,
        val documents: List<CheckedDocument> = emptyList(),
        val documentErrors: List<MsoMdocDocumentError> = emptyList(),
    )

    fun verify(deviceResponse: String, handover: OpenID4VPHandoverInput): MsoMdocPresentationVerificationResult {
        val checked = check(deviceResponse, handover)
        return MsoMdocPresentationVerificationResult(
            checked.result,
            checked.documents.map { it.result },
            checked.documentErrors,
        )
    }

    /** [verify], plus the status list check of every document that verified. */
    fun verifyAndGetCredentialStatus(
        deviceResponse: String,
        handover: OpenID4VPHandoverInput,
        statusPurposes: List<String>,
    ): MsoMdocPresentationResultWithCredentialStatus {
        val checked = check(deviceResponse, handover)
        val documentResults = checked.documents.map { document ->
            val status: kotlin.collections.Map<String, CredentialStatusResult> = document.credentialData
                ?.let { mdocCredential.checkStatusOfVerified(it, statusPurposes) }
                .orEmpty()
            MsoMdocDocumentResultWithCredentialStatus(document.result, status)
        }
        return MsoMdocPresentationResultWithCredentialStatus(checked.result, documentResults, checked.documentErrors)
    }

    private fun check(deviceResponse: String, handover: OpenID4VPHandoverInput): CheckedPresentation {
        val parsed = try {
            parseDeviceResponse(deviceResponse)
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return CheckedPresentation(exception.toResult())
        }
        if (parsed.documents.isEmpty()) {
            logger.warning("DeviceResponse rejected: $ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS")
            val noDocuments = VerificationResult(
                false,
                ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS,
                ERROR_CODE_DEVICE_RESPONSE_STATUS
            )
            return CheckedPresentation(noDocuments, documentErrors = parsed.documentErrors)
        }

        val sessionTranscript = MdocSessionTranscript.build(handover)
        val documents = parsed.documents.mapIndexed { index, document ->
            checkDocument(index, document, parsed.rawDocuments[index], sessionTranscript)
        }
        return CheckedPresentation(overallResult(documents.map { it.result }), documents, parsed.documentErrors)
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
        if (version == null || !MDOC_VERSION_PATTERN.matches(version)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }

        val status = response.getOrNull(DEVICE_RESPONSE_STATUS) as? UnsignedInteger
            ?: throw invalidDeviceResponse("status is missing or not an unsigned integer")
        if (status.value != BigInteger.valueOf(DEVICE_RESPONSE_STATUS_OK)) {
            logger.warning("DeviceResponse status is ${status.value}")
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_STATUS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }

        val documents = when (val item = response.getOrNull(DEVICE_RESPONSE_DOCUMENTS)) {
            null -> emptyList()
            is Array -> item.dataItems
            else -> throw invalidDeviceResponse("documents is not an array")
        }

        val rawDocuments = try {
            DeviceResponseRawBytes.extract(bytes)
        } catch (exception: Exception) {
            throw invalidDeviceResponse("raw capture failed: ${exception.message}")
        }
        if (rawDocuments.size != documents.size) {
            throw invalidDeviceResponse("raw capture found ${rawDocuments.size} of ${documents.size} documents")
        }
        return ParsedDeviceResponse(documents, rawDocuments, documentErrors(response))
    }

    /** [verifyDocument], with any exception turned into a failure of this document only. */
    private fun checkDocument(
        index: Int,
        document: DataItem,
        raw: RawDocument,
        sessionTranscript: Array,
    ): CheckedDocument = try {
        verifyDocument(index, document, raw, sessionTranscript)
    } catch (exception: Exception) {
        logger.log(Level.WARNING, "Document $index could not be verified", exception)
        val docType = (document.getOrNull(DOC_TYPE) as? UnicodeString)?.string
        val failure = (exception as? ValidationException)?.toResult() ?: VerificationResult(
            false,
            "$EXCEPTION_DURING_VERIFICATION${exception.message}",
            ERROR_CODE_VERIFICATION_FAILED
        )
        val errors = runCatching { elementErrors(document) }.getOrDefault(emptyMap())
        CheckedDocument(MsoMdocDocumentVerificationResult(docType, failure, null, null, elementErrors = errors))
    }

    private fun verifyDocument(
        index: Int,
        document: DataItem,
        raw: RawDocument,
        sessionTranscript: Array,
    ): CheckedDocument {
        val docType = (document.getOrNull(DOC_TYPE) as? UnicodeString)?.string
        val elementErrors = elementErrors(document)
        fun failed(result: VerificationResult, issuerProof: VerificationResult?, holderProof: VerificationResult?) =
            CheckedDocument(MsoMdocDocumentVerificationResult(docType, result, issuerProof, holderProof, elementErrors = elementErrors))

        val issuerSigned = document.getOrNull(DOCUMENT_ISSUER_SIGNED) as? Map
        val deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map
        if (docType == null || issuerSigned == null || deviceSigned == null ||
            raw.docType == null || raw.issuerSigned == null
        ) {
            logger.warning("Document $index is malformed")
            val result = VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return failed(result, null, null)
        }

        // 1. Issuer proof
        val issuerProof = verifyIssuerProof(issuerSigned, raw.issuerSigned)
        val issuerCheck = issuerProof.result
        if (!issuerCheck.verificationStatus || issuerProof.credentialData == null) {
            logger.warning("Document $index issuer proof failed: ${issuerCheck.verificationErrorCode}")
            return failed(issuerCheck, issuerCheck, null)
        }
        val mso = issuerProof.credentialData.mso
        if ((mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string != docType) {
            logger.warning("Document $index docType does not match the MSO docType")
            val mismatch = VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            return failed(mismatch, mismatch, null)
        }

        // 2. Holder proof, only once the issuer proof (and so the MSO deviceKey) is trusted.
        val deviceSignedElements = try {
            verifyHolderProof(deviceSigned, raw.docType, raw.deviceNameSpaces, mso, sessionTranscript)
        } catch (exception: ValidationException) {
            logger.warning("Document $index holder proof failed: ${exception.errorCode}")
            val holderFailure = exception.toResult()
            return failed(holderFailure, issuerCheck, holderFailure)
        }
        val holderCheck = VerificationResult(true, "", "")

        // 3. Both proofs passed; a value that cannot be returned fails the document with its own code.
        val (issuerSignedClaims, deviceSignedClaims) = try {
            val issuerSignedElements = issuerProof.items.groupBy { it.namespace }
                .mapValues { (_, items) -> items.associate { it.elementIdentifier to it.elementValue } }
            issuerSignedElements.toClaims() to deviceSignedElements.toClaims()
        } catch (exception: ValidationException) {
            logger.warning("Document $index has an element value that cannot be returned")
            return failed(exception.toResult(), issuerCheck, holderCheck)
        }
        val result = MsoMdocDocumentVerificationResult(
            docType = docType,
            verificationResult = issuerCheck,
            issuerProofResult = issuerCheck,
            holderProofResult = holderCheck,
            issuerSignedClaims = issuerSignedClaims,
            deviceSignedClaims = deviceSignedClaims,
            elementErrors = elementErrors,
        )
        return CheckedDocument(result, issuerProof.credentialData)
    }

    private fun DataElements.toClaims(): Claims =
        mapValues { (_, elements) -> elements.mapValues { (_, value) -> value.toKotlinValue() } }

    /**
     * The mso_mdoc credential checks on `issuerSigned`. It is parsed strictly, once, before the checks:
     * a parse failure is the result; otherwise validation and verification both run on the parsed data.
     */
    private fun verifyIssuerProof(issuerSigned: Map, rawIssuerSigned: ByteArray): IssuerProof {
        val credentialData = try {
            parseIssuerSigned(issuerSigned, rawIssuerSigned)
        } catch (exception: Exception) {
            val status = mdocCredential.validationStatusOf { throw exception }
            val failure = VerificationResult(false, status.validationMessage, status.validationErrorCode)
            return IssuerProof(failure, null, emptyList())
        }
        var items = emptyList<DecodedIssuerSignedItem>()
        val result = credentialsVerifier.runChecks(
            CredentialFormat.MSO_MDOC,
            validate = { mdocCredential.validationStatusOf { MsoMdocValidator(options).validate { credentialData } } },
            verify = {
                items = MsoMdocVerifier(options).verify(credentialData)
                true
            },
        )
        return IssuerProof(result, credentialData, items)
    }

    /**
     * ISO 18013-5 `IssuerSigned = { ? nameSpaces, issuerAuth }` only: no wrapper shapes and no other
     * keys. A missing `nameSpaces` means no issuer-signed element was disclosed.
     */
    private fun parseIssuerSigned(issuerSigned: Map, rawIssuerSigned: ByteArray): MsoMdocCredentialData {
        val issuerAuth = issuerSigned.getOrNull(ISSUER_SIGNED_ISSUER_AUTH) as? Array
        val nameSpaces = issuerSigned.getOrNull(ISSUER_SIGNED_NAME_SPACES)
        val hasOnlyKnownKeys = issuerSigned.keys.all { it in ISSUER_SIGNED_KEYS }
        if (issuerAuth == null || (nameSpaces != null && nameSpaces !is Map) || !hasOnlyKnownKeys) {
            throw ValidationException(ERROR_MESSAGE_INVALID_ISSUER_SIGNED, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
        return mdocCredential.credentialDataOf(issuerAuth, nameSpaces as? Map ?: Map(), rawIssuerSigned)
    }

    /** ISO 18013-5 §9.1.3: mdoc authentication with deviceSignature. Returns the device-signed elements. */
    private fun verifyHolderProof(
        deviceSigned: Map,
        rawDocType: ByteArray,
        rawDeviceNameSpaces: ByteArray?,
        mso: Map,
        sessionTranscript: Array,
    ): DataElements {
        val deviceKey = MdocDeviceKey.toPublicKey(
            mso.getOrNull(MSO_DEVICE_KEY_INFO)?.getOrNull(MSO_DEVICE_KEY)
        )

        val deviceAuth = deviceSigned.getOrNull(DEVICE_SIGNED_DEVICE_AUTH) as? Map
            ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)
        val deviceSignature = deviceAuth.getOrNull(DEVICE_AUTH_SIGNATURE)
        val deviceMac = deviceAuth.getOrNull(DEVICE_AUTH_MAC)
        if (deviceSignature == null && deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC, ERROR_CODE_UNSUPPORTED_DEVICE_AUTH)
        }
        if (deviceSignature == null || deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)
        }

        if (rawDeviceNameSpaces == null) throw invalidDeviceNameSpaces()
        val deviceNameSpaces = decodeDeviceNameSpaces(deviceSigned, rawDeviceNameSpaces)
        requireDeviceSignatureStructure(deviceSignature)

        val deviceAuthenticationBytes = MdocSessionTranscript.deviceAuthenticationBytes(
            sessionTranscript,
            rawDocType,
            rawDeviceNameSpaces,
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
    private fun decodeDeviceNameSpaces(deviceSigned: Map, rawBytes: ByteArray): DataElements {
        val tagged = deviceSigned.getOrNull(DEVICE_SIGNED_NAME_SPACES) as? ByteString
        if (tagged == null || tagged.tag?.value != TAG_ENCODED_CBOR) {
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
            BoundedCborDecoder.decode(tagged.bytes, rejectDuplicateKeys = true).singleOrNull() as? Map
        } catch (exception: Exception) {
            null
        } ?: throw invalidDeviceNameSpaces()

        return nameSpaces.keys.associate { namespaceKey ->
            val namespace = (namespaceKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
            val elements = (nameSpaces.get(namespaceKey) as? Map)?.takeIf { it.keys.isNotEmpty() }
                ?: throw invalidDeviceNameSpaces()
            namespace to elements.keys.associate { elementKey ->
                val identifier = (elementKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
                identifier to elements.get(elementKey)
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
            throw ValidationException(ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
        val alg = try {
            val header = BoundedCborDecoder.decode(protectedHeader.bytes, rejectDuplicateKeys = true)
                .singleOrNull() as? Map
            (header?.get(UnsignedInteger(COSE_ALG_HEADER_LABEL)) as? Number)?.value
        } catch (exception: Exception) {
            null
        }
        if (alg == null || alg !in SUPPORTED_COSE_ALGS) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
    }

    /**
     * ISO 18013-5 §9.1.2.4: KeyAuthorizations = { ? "nameSpaces": [+ NameSpace],
     * ? "dataElements": { + NameSpace => [+ DataElementIdentifier] } }. A device-signed element is
     * allowed when its whole namespace is authorized, or the element itself is.
     */
    private fun requireAuthorized(deviceNameSpaces: DataElements, mso: Map) {
        if (deviceNameSpaces.isEmpty()) return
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

    /**
     * `documentErrors` = [+ { DocType => ErrorCode }]: the documents the wallet could not return.
     * Unsigned and informational, so malformed entries are skipped rather than failing the response.
     */
    private fun documentErrors(response: Map): List<MsoMdocDocumentError> =
        (response.getOrNull(DEVICE_RESPONSE_DOCUMENT_ERRORS) as? Array)?.dataItems.orEmpty()
            .filterIsInstance<Map>()
            .flatMap { entry -> errorCodes(entry).map { (docType, code) -> MsoMdocDocumentError(docType, code) } }

    /** `Document.errors` = { + NameSpace => { + DataElementIdentifier => ErrorCode } }; see [documentErrors]. */
    private fun elementErrors(document: DataItem): kotlin.collections.Map<String, kotlin.collections.Map<String, Long>> {
        val errors = document.getOrNull(DOCUMENT_ERRORS) as? Map ?: return emptyMap()
        return errors.keys.filterIsInstance<UnicodeString>()
            .associate { it.string to (errors.get(it) as? Map)?.let(::errorCodes).orEmpty() }
            .filterValues { it.isNotEmpty() }
    }

    private fun errorCodes(errors: Map): kotlin.collections.Map<String, Long> =
        errors.keys.filterIsInstance<UnicodeString>()
            .mapNotNull { key -> errors.get(key).toLongOrNull()?.let { key.string to it } }
            .toMap()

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
