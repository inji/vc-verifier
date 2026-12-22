package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DOC_TYPE_MISMATCH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DOCUMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MDOC_VERSION_PATTERN
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocCredentialData
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.validator.MsoMdocValidator
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MsoMdocVerifier
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentError
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentVerificationResult
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationVerificationResult
import io.mosip.vercred.vcverifier.data.ValidationStatus
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.math.BigInteger
import java.util.logging.Level
import java.util.logging.Logger

private typealias Claims = kotlin.collections.Map<String, kotlin.collections.Map<String, Any?>>
private typealias ElementErrors = kotlin.collections.Map<String, kotlin.collections.Map<String, Long>>

private val ISSUER_SIGNED_KEYS = setOf<DataItem>(
    UnicodeString(ISSUER_SIGNED_ISSUER_AUTH),
    UnicodeString(ISSUER_SIGNED_NAME_SPACES),
)

/**
 * Verifies an ISO 18013-5 `DeviceResponse` (for example one OpenID4VP 1.0 `vp_token` entry for an
 * `mso_mdoc` DCQL query) against a SessionTranscript built by the caller, so it does not depend
 * on the presentation flow.
 *
 * DeviceResponse:
 * 1. Parse: base64url, then CBOR.
 * 2. Validate `version` (1.x).
 * 3. Validate `status` (0) and that `documents` is a non-empty array.
 *
 * Then, for each document (a failed document does not stop the others):
 * 4. Verify `issuerSigned`, with the same checks as an `mso_mdoc` credential.
 * 5. Validate that the Document `docType` equals the MSO `docType`.
 * 6. Verify `deviceSigned` (the holder proof), see [DeviceSignedVerifier].
 * 7. Return the result and the claims of the document.
 */
internal class MsoMdocPresentationVerifier(
    private val options: MsoMdocVerificationOptions = MsoMdocVerificationOptions(),
) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val credentialsVerifier = CredentialsVerifier()
    private val mdocCredential = MsoMdocVerifiableCredential(options)
    private val deviceSignedVerifier = DeviceSignedVerifier()

    /**
     * @param documents the documents with their as-received bytes; empty when `documents` is missing,
     *   null when it is not an array or its bytes could not be captured.
     */
    private class ParsedDeviceResponse(
        val cbor: Map,
        val documents: List<ParsedDocument>?,
        val documentErrors: List<MsoMdocDocumentError>,
    )

    /** One `Document`, with the as-received bytes of its hashed and signed parts. */
    private class ParsedDocument(
        val raw: RawDocument,
        val docType: String?,
        val issuerSigned: Map?,
        val deviceSigned: Map?,
        val elementErrors: ElementErrors,
    )

    /** The issuer proof; when it passed, also the parsed credential and its digest-checked items. */
    private class IssuerSignedResult(
        val result: VerificationResult,
        val credentialData: MsoMdocCredentialData? = null,
        val items: List<DecodedIssuerSignedItem> = emptyList(),
    )

    /** The result of one document, with its parsed credential when it verified (for the status check). */
    private class DocumentOutcome(
        val result: MsoMdocDocumentVerificationResult,
        val credentialData: MsoMdocCredentialData? = null,
    )

    private class PresentationOutcome(
        val result: VerificationResult,
        val documents: List<DocumentOutcome> = emptyList(),
        val documentErrors: List<MsoMdocDocumentError> = emptyList(),
    )

    fun verify(deviceResponse: String, sessionTranscript: Array): MsoMdocPresentationVerificationResult {
        val outcome = verifyDeviceResponse(deviceResponse, sessionTranscript)
        return MsoMdocPresentationVerificationResult(
            outcome.result,
            outcome.documents.map { it.result },
            outcome.documentErrors,
        )
    }

    /** [verify], plus the status list check of every document that verified. */
    fun verifyAndGetCredentialStatus(
        deviceResponse: String,
        sessionTranscript: Array,
        statusPurposes: List<String>,
    ): MsoMdocPresentationResultWithCredentialStatus {
        val outcome = verifyDeviceResponse(deviceResponse, sessionTranscript)
        val documentResults = outcome.documents.map {
            MsoMdocDocumentResultWithCredentialStatus(it.result, checkCredentialStatus(it, statusPurposes))
        }
        return MsoMdocPresentationResultWithCredentialStatus(outcome.result, documentResults, outcome.documentErrors)
    }

    private fun checkCredentialStatus(
        document: DocumentOutcome,
        statusPurposes: List<String>,
    ): kotlin.collections.Map<String, CredentialStatusResult> {
        val credentialData = document.credentialData ?: return emptyMap()
        return mdocCredential.checkStatusOfVerified(credentialData, statusPurposes)
    }

    private fun verifyDeviceResponse(deviceResponse: String, sessionTranscript: Array): PresentationOutcome {
        val response: ParsedDeviceResponse
        try {
            response = parseDeviceResponse(deviceResponse)      // 1. base64url -> CBOR
            validateVersion(response)                           // 2. version = 1.x
            validateStatus(response)                            // 3a. status = 0
            validateDocumentsArray(response)                    // 3b. documents is an array
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return PresentationOutcome(exception.toResult())
        }
        val documents = response.documents.orEmpty()
        if (documents.isEmpty()) {                              // 3b. ... and not empty
            logger.warning("DeviceResponse rejected: $ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS")
            val noDocuments = VerificationResult(
                false,
                ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS,
                ERROR_CODE_DEVICE_RESPONSE_STATUS
            )
            // documentErrors says why the wallet returned no document.
            return PresentationOutcome(noDocuments, documentErrors = response.documentErrors)
        }

        // 4 - 7, for each document; one that fails, even unexpectedly, does not stop the others.
        val documentOutcomes = mutableListOf<DocumentOutcome>()
        for ((index, document) in documents.withIndex()) {
            val outcome = try {
                verifyDocument(index, document, sessionTranscript)
            } catch (exception: Exception) {
                unexpectedDocumentFailure(index, document, exception)
            }
            documentOutcomes.add(outcome)
        }
        return PresentationOutcome(overallResult(documentOutcomes), documentOutcomes, response.documentErrors)
    }

    // 1. Parsing: no validation rules beyond what is needed to read the bytes.

    private fun parseDeviceResponse(deviceResponse: String): ParsedDeviceResponse {
        val bytes = decodeBase64Url(deviceResponse)
        val cbor = decodeCbor(bytes)
        return ParsedDeviceResponse(cbor, parseDocuments(cbor, bytes), parseDocumentErrors(cbor))
    }

    private fun decodeBase64Url(deviceResponse: String): ByteArray = try {
        Base64Decoder().decodeFromBase64Url(deviceResponse)
    } catch (exception: Exception) {
        throw invalidDeviceResponse("not base64url: ${exception.message}")
    }

    private fun decodeCbor(bytes: ByteArray): Map {
        val decoded = try {
            BoundedCborDecoder.decode(bytes).singleOrNull()
        } catch (exception: Exception) {
            null
        }
        return decoded as? Map ?: throw invalidDeviceResponse("not a single CBOR map")
    }

    /** Pairs every decoded document with its own as-received bytes; see [ParsedDeviceResponse.documents]. */
    private fun parseDocuments(cbor: Map, bytes: ByteArray): List<ParsedDocument>? {
        val documents = when (val item = cbor.getOrNull(DEVICE_RESPONSE_DOCUMENTS)) {
            null -> emptyList()
            is Array -> item.dataItems
            else -> {
                logger.warning("Invalid DeviceResponse: documents is not an array")
                return null
            }
        }
        val rawDocuments = try {
            DeviceResponseRawBytes.extract(bytes)
        } catch (exception: Exception) {
            logger.warning("Invalid DeviceResponse: raw capture failed: ${exception.message}")
            return null
        }
        if (rawDocuments.size != documents.size) {
            logger.warning("Invalid DeviceResponse: raw capture found ${rawDocuments.size} of ${documents.size} documents")
            return null
        }
        return documents.zip(rawDocuments) { document, raw -> parseDocument(document, raw) }
    }

    private fun parseDocument(document: DataItem, raw: RawDocument) = ParsedDocument(
        raw = raw,
        docType = (document.getOrNull(DOCUMENT_DOC_TYPE) as? UnicodeString)?.string,
        issuerSigned = document.getOrNull(DOCUMENT_ISSUER_SIGNED) as? Map,
        deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map,
        elementErrors = parseElementErrors(document),
    )

    /**
     * `documentErrors` = [+ { DocType => ErrorCode }]: the documents the wallet could not return.
     * Unsigned and informational, so malformed entries are skipped rather than failing the response.
     */
    private fun parseDocumentErrors(cbor: Map): List<MsoMdocDocumentError> {
        val entries = (cbor.getOrNull(DEVICE_RESPONSE_DOCUMENT_ERRORS) as? Array)?.dataItems.orEmpty()
        val documentErrors = mutableListOf<MsoMdocDocumentError>()
        for (entry in entries.filterIsInstance<Map>()) {
            for ((docType, code) in parseErrorCodes(entry)) {
                documentErrors.add(MsoMdocDocumentError(docType, code))
            }
        }
        return documentErrors
    }

    /** `Document.errors` = { + NameSpace => { + DataElementIdentifier => ErrorCode } }; see [parseDocumentErrors]. */
    private fun parseElementErrors(document: DataItem): ElementErrors {
        val errors = document.getOrNull(DOCUMENT_ERRORS) as? Map ?: return emptyMap()
        val elementErrors = linkedMapOf<String, kotlin.collections.Map<String, Long>>()
        for (namespace in errors.keys.filterIsInstance<UnicodeString>()) {
            val namespaceErrors = errors.get(namespace) as? Map ?: continue
            val codes = parseErrorCodes(namespaceErrors)
            if (codes.isNotEmpty()) elementErrors[namespace.string] = codes
        }
        return elementErrors
    }

    private fun parseErrorCodes(errors: Map): kotlin.collections.Map<String, Long> {
        val codes = linkedMapOf<String, Long>()
        for (key in errors.keys.filterIsInstance<UnicodeString>()) {
            val code = errors.get(key).toLongOrNull() ?: continue
            codes[key.string] = code
        }
        return codes
    }

    // 2 - 3. DeviceResponse validation.

    private fun validateVersion(response: ParsedDeviceResponse) {
        val version = (response.cbor.getOrNull(DEVICE_RESPONSE_VERSION) as? UnicodeString)?.string
        if (version == null || !MDOC_VERSION_PATTERN.matches(version)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    private fun validateStatus(response: ParsedDeviceResponse) {
        val status = response.cbor.getOrNull(DEVICE_RESPONSE_STATUS) as? UnsignedInteger
            ?: throw invalidDeviceResponse("status is missing or not an unsigned integer")
        if (status.value != BigInteger.valueOf(DEVICE_RESPONSE_STATUS_OK)) {
            logger.warning("DeviceResponse status is ${status.value}")
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_STATUS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
    }

    private fun validateDocumentsArray(response: ParsedDeviceResponse) {
        if (response.documents == null) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    // 4 - 7. One document.

    private fun verifyDocument(index: Int, document: ParsedDocument, sessionTranscript: Array): DocumentOutcome {
        // docType, issuerSigned and deviceSigned are present
        val docType = document.docType
        val issuerSigned = document.issuerSigned
        val deviceSigned = document.deviceSigned
        val rawDocType = document.raw.docType
        val rawIssuerSigned = document.raw.issuerSigned
        if (docType == null || issuerSigned == null || deviceSigned == null || rawDocType == null || rawIssuerSigned == null) {
            logger.warning("Document $index is malformed")
            val malformed = VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return failedDocument(document, malformed, issuerProof = null, holderProof = null)
        }

        // 4. issuerSigned: the same checks as an mso_mdoc credential
        val issuer = verifyIssuerSigned(issuerSigned, rawIssuerSigned)
        val credentialData = issuer.credentialData
        if (!issuer.result.verificationStatus || credentialData == null) {
            logger.warning("Document $index issuer proof failed: ${issuer.result.verificationErrorCode}")
            return failedDocument(document, issuer.result, issuer.result, holderProof = null)
        }

        // 5. Document docType = MSO docType
        if (!docTypeMatchesMso(docType, credentialData.mso)) {
            logger.warning("Document $index docType does not match the MSO docType")
            val mismatch = VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            return failedDocument(document, mismatch, mismatch, holderProof = null)
        }

        // 6. deviceSigned: the holder proof, now that the MSO (and so its deviceKey) is trusted
        val holder = deviceSignedVerifier.verify(
            deviceSigned,
            rawDocType,
            document.raw.deviceNameSpaces,
            credentialData.mso,
            sessionTranscript
        )
        if (!holder.result.verificationStatus) {
            logger.warning("Document $index holder proof failed: ${holder.result.verificationErrorCode}")
            return failedDocument(document, holder.result, issuer.result, holder.result)
        }

        // 7. The result and the claims
        return toDocumentResult(index, document, docType, issuer, holder, credentialData)
    }

    /**
     * Step 4. `issuerSigned` is parsed strictly, once; a parse failure is the result. Otherwise it is
     * validated and verified as an mso_mdoc credential, with the same result codes as
     * [CredentialsVerifier.verify].
     */
    private fun verifyIssuerSigned(issuerSigned: Map, rawIssuerSigned: ByteArray): IssuerSignedResult {
        val credentialData = try {
            parseIssuerSigned(issuerSigned, rawIssuerSigned)
        } catch (exception: Exception) {
            return IssuerSignedResult(validationStatusToResult(mdocCredential.validationStatusOf(exception)))
        }

        val validationStatus = validateIssuerSigned(credentialData)
        val validationFailure = credentialsVerifier.validationFailure(validationStatus)
        if (validationFailure != null) return IssuerSignedResult(validationFailure)

        val items = try {
            MsoMdocVerifier(options).verify(credentialData)
        } catch (exception: Exception) {
            val failure = credentialsVerifier.verificationFailure(exception, validationStatus, CredentialFormat.MSO_MDOC)
            return IssuerSignedResult(failure)
        }
        return IssuerSignedResult(credentialsVerifier.verificationSuccess(validationStatus), credentialData, items)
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

    private fun validateIssuerSigned(credentialData: MsoMdocCredentialData): ValidationStatus = try {
        MsoMdocValidator(options).validate(credentialData)
        ValidationStatus("", "")
    } catch (exception: Exception) {
        mdocCredential.validationStatusOf(exception)
    }

    private fun docTypeMatchesMso(docType: String, mso: Map): Boolean =
        (mso.getOrNull(DOCUMENT_DOC_TYPE) as? UnicodeString)?.string == docType

    /** Step 7. A claim value that cannot be returned fails the document with its own code. */
    private fun toDocumentResult(
        index: Int,
        document: ParsedDocument,
        docType: String,
        issuer: IssuerSignedResult,
        holder: DeviceSignedResult,
        credentialData: MsoMdocCredentialData,
    ): DocumentOutcome {
        val issuerSignedClaims: Claims
        val deviceSignedClaims: Claims
        try {
            issuerSignedClaims = issuerSignedClaims(issuer.items)
            deviceSignedClaims = deviceSignedClaims(holder.elements)
        } catch (exception: ValidationException) {
            logger.warning("Document $index has an element value that cannot be returned")
            return failedDocument(document, exception.toResult(), issuer.result, holder.result)
        }
        val result = MsoMdocDocumentVerificationResult(
            docType = docType,
            verificationResult = issuer.result,
            issuerProofResult = issuer.result,
            holderProofResult = holder.result,
            issuerSignedClaims = issuerSignedClaims,
            deviceSignedClaims = deviceSignedClaims,
            elementErrors = document.elementErrors,
        )
        return DocumentOutcome(result, credentialData)
    }

    private fun issuerSignedClaims(items: List<DecodedIssuerSignedItem>): Claims {
        val claims = linkedMapOf<String, MutableMap<String, Any?>>()
        for (item in items) {
            val namespaceClaims = claims.getOrPut(item.namespace) { linkedMapOf() }
            namespaceClaims[item.elementIdentifier] = item.elementValue.toKotlinValue()
        }
        return claims
    }

    private fun deviceSignedClaims(elements: DataElements): Claims {
        val claims = linkedMapOf<String, kotlin.collections.Map<String, Any?>>()
        for ((namespace, namespaceElements) in elements) {
            val namespaceClaims = linkedMapOf<String, Any?>()
            for ((identifier, value) in namespaceElements) {
                namespaceClaims[identifier] = value.toKotlinValue()
            }
            claims[namespace] = namespaceClaims
        }
        return claims
    }

    private fun failedDocument(
        document: ParsedDocument,
        result: VerificationResult,
        issuerProof: VerificationResult?,
        holderProof: VerificationResult?,
    ) = DocumentOutcome(
        MsoMdocDocumentVerificationResult(
            document.docType,
            result,
            issuerProof,
            holderProof,
            elementErrors = document.elementErrors
        )
    )

    private fun unexpectedDocumentFailure(index: Int, document: ParsedDocument, exception: Exception): DocumentOutcome {
        logger.log(Level.WARNING, "Document $index could not be verified", exception)
        val failure = (exception as? ValidationException)?.toResult() ?: VerificationResult(
            false,
            "$EXCEPTION_DURING_VERIFICATION${exception.message}",
            ERROR_CODE_VERIFICATION_FAILED
        )
        return failedDocument(document, failure, issuerProof = null, holderProof = null)
    }

    private fun overallResult(documents: List<DocumentOutcome>): VerificationResult {
        val results = documents.map { it.result.verificationResult }
        val firstFailure = results.firstOrNull { !it.verificationStatus }
        if (firstFailure != null) return firstFailure
        // All verified; surface a soft warning such as ERR_VC_EXPIRED if any document has one.
        return results.firstOrNull { it.verificationErrorCode.isNotEmpty() } ?: VerificationResult(true, "", "")
    }

    private fun invalidDeviceResponse(detail: String): ValidationException {
        logger.warning("Invalid DeviceResponse: $detail")
        return ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
    }

    private fun validationStatusToResult(status: ValidationStatus) =
        VerificationResult(false, status.validationMessage, status.validationErrorCode)

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
