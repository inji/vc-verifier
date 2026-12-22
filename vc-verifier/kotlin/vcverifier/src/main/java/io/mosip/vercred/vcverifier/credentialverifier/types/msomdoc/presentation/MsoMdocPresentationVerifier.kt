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
 * Verifies an ISO 18013-5 `DeviceResponse` received over OpenID4VP 1.0 (one `vp_token` entry for
 * an `mso_mdoc` DCQL query), against the verifier's own SessionTranscript.
 *
 * DeviceResponse:
 * 1. Decode base64url, then CBOR.
 * 2. Validate `version`.
 * 3. Validate `status`.
 * 4. Validate that `documents` is present and not empty.
 *
 * Then, for each document (a failed document does not stop the others):
 * 5. Validate `issuerSigned`, with the same checks as an `mso_mdoc` credential.
 * 6. Validate that `docType` equals the MSO `docType`.
 * 7. Validate `deviceSigned` (the holder proof), see [DeviceSignedVerifier].
 * 8. Return the result of the document, with its claims.
 */
internal class MsoMdocPresentationVerifier(
    private val options: MsoMdocVerificationOptions = MsoMdocVerificationOptions(),
) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val credentialsVerifier = CredentialsVerifier()
    private val mdocCredential = MsoMdocVerifiableCredential(options)
    private val deviceSignedVerifier = DeviceSignedVerifier()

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

    /** The issuer proof; when it passed, also the parsed credential and its digest-checked items. */
    private class IssuerSignedOutcome(
        val result: VerificationResult,
        val credentialData: MsoMdocCredentialData? = null,
        val items: List<DecodedIssuerSignedItem> = emptyList(),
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
        val response: Map
        val documents: List<DataItem>
        val rawDocuments: List<RawDocument>
        try {
            // 1. Decode base64url -> CBOR
            val bytes = decodeBase64Url(deviceResponse)
            response = decodeCbor(bytes)
            // 2. version
            validateVersion(response)
            // 3. status
            validateStatus(response)
            // 4. documents: parsed, and their as-received bytes captured for the digest and signature checks
            documents = parseDocuments(response)
            rawDocuments = parseRawDocuments(bytes)
            validateRawDocumentCount(rawDocuments, documents)
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return PresentationOutcome(exception.toResult())
        }
        val documentErrors = parseDocumentErrors(response)
        if (documents.isEmpty()) {
            logger.warning("DeviceResponse rejected: $ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS")
            val noDocuments = VerificationResult(
                false,
                ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS,
                ERROR_CODE_DEVICE_RESPONSE_STATUS
            )
            return PresentationOutcome(noDocuments, documentErrors = documentErrors)
        }

        // 5 - 8. Each document; one that fails, even unexpectedly, does not stop the others.
        val documentOutcomes = mutableListOf<DocumentOutcome>()
        for (index in documents.indices) {
            val outcome = try {
                verifyDocument(index, documents[index], rawDocuments[index], sessionTranscript)
            } catch (exception: Exception) {
                unexpectedDocumentFailure(index, documents[index], exception)
            }
            documentOutcomes.add(outcome)
        }
        return PresentationOutcome(overallResult(documentOutcomes), documentOutcomes, documentErrors)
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

    private fun validateVersion(response: Map) {
        val version = (response.getOrNull(DEVICE_RESPONSE_VERSION) as? UnicodeString)?.string
        if (version == null || !MDOC_VERSION_PATTERN.matches(version)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    private fun validateStatus(response: Map) {
        val status = response.getOrNull(DEVICE_RESPONSE_STATUS) as? UnsignedInteger
            ?: throw invalidDeviceResponse("status is missing or not an unsigned integer")
        if (status.value != BigInteger.valueOf(DEVICE_RESPONSE_STATUS_OK)) {
            logger.warning("DeviceResponse status is ${status.value}")
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_STATUS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
    }

    /** A missing `documents` is an empty list here; it is rejected after `documentErrors` is read. */
    private fun parseDocuments(response: Map): List<DataItem> =
        when (val documents = response.getOrNull(DEVICE_RESPONSE_DOCUMENTS)) {
            null -> emptyList()
            is Array -> documents.dataItems
            else -> throw invalidDeviceResponse("documents is not an array")
        }

    private fun parseRawDocuments(deviceResponseBytes: ByteArray): List<RawDocument> = try {
        DeviceResponseRawBytes.extract(deviceResponseBytes)
    } catch (exception: Exception) {
        throw invalidDeviceResponse("raw capture failed: ${exception.message}")
    }

    private fun validateRawDocumentCount(rawDocuments: List<RawDocument>, documents: List<DataItem>) {
        if (rawDocuments.size != documents.size) {
            throw invalidDeviceResponse("raw capture found ${rawDocuments.size} of ${documents.size} documents")
        }
    }

    /** Steps 5 to 8 for one document. */
    private fun verifyDocument(
        index: Int,
        document: DataItem,
        raw: RawDocument,
        sessionTranscript: Array,
    ): DocumentOutcome {
        val docType = parseDocType(document)
        val elementErrors = parseElementErrors(document)
        val issuerSigned = document.getOrNull(DOCUMENT_ISSUER_SIGNED) as? Map
        val deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map
        if (docType == null || issuerSigned == null || deviceSigned == null ||
            raw.docType == null || raw.issuerSigned == null
        ) {
            logger.warning("Document $index is malformed")
            val malformed = VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return failedDocument(docType, elementErrors, malformed, issuerProof = null, holderProof = null)
        }

        // 5. issuerSigned: the same checks as an mso_mdoc credential
        val issuer = verifyIssuerSigned(issuerSigned, raw.issuerSigned)
        val issuerProof = issuer.result
        val credentialData = issuer.credentialData
        if (!issuerProof.verificationStatus || credentialData == null) {
            logger.warning("Document $index issuer proof failed: ${issuerProof.verificationErrorCode}")
            return failedDocument(docType, elementErrors, issuerProof, issuerProof, holderProof = null)
        }

        // 6. docType = MSO docType
        if (!docTypeMatchesMso(docType, credentialData.mso)) {
            logger.warning("Document $index docType does not match the MSO docType")
            val mismatch = VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            return failedDocument(docType, elementErrors, mismatch, mismatch, holderProof = null)
        }

        // 7. deviceSigned: the holder proof, now that the MSO (and so its deviceKey) is trusted
        val deviceSignedElements = try {
            deviceSignedVerifier.verify(
                deviceSigned,
                raw.docType,
                raw.deviceNameSpaces,
                credentialData.mso,
                sessionTranscript
            )
        } catch (exception: ValidationException) {
            logger.warning("Document $index holder proof failed: ${exception.errorCode}")
            val holderFailure = exception.toResult()
            return failedDocument(docType, elementErrors, holderFailure, issuerProof, holderFailure)
        }
        val holderProof = VerificationResult(true, "", "")

        // 8. The result, with the claims; a value that cannot be returned fails the document with its own code.
        val issuerSignedClaims: Claims
        val deviceSignedClaims: Claims
        try {
            issuerSignedClaims = issuerSignedClaims(issuer.items)
            deviceSignedClaims = deviceSignedClaims(deviceSignedElements)
        } catch (exception: ValidationException) {
            logger.warning("Document $index has an element value that cannot be returned")
            return failedDocument(docType, elementErrors, exception.toResult(), issuerProof, holderProof)
        }
        val result = MsoMdocDocumentVerificationResult(
            docType = docType,
            verificationResult = issuerProof,
            issuerProofResult = issuerProof,
            holderProofResult = holderProof,
            issuerSignedClaims = issuerSignedClaims,
            deviceSignedClaims = deviceSignedClaims,
            elementErrors = elementErrors,
        )
        return DocumentOutcome(result, credentialData)
    }

    /**
     * The mso_mdoc credential checks on `issuerSigned`. It is parsed strictly, once, before the checks:
     * a parse failure is the result; otherwise validation and verification both run on the parsed data.
     */
    private fun verifyIssuerSigned(issuerSigned: Map, rawIssuerSigned: ByteArray): IssuerSignedOutcome {
        val credentialData = try {
            parseIssuerSigned(issuerSigned, rawIssuerSigned)
        } catch (exception: Exception) {
            val status = mdocCredential.validationStatusOf(exception)
            return IssuerSignedOutcome(VerificationResult(false, status.validationMessage, status.validationErrorCode))
        }
        var items = emptyList<DecodedIssuerSignedItem>()
        val result = credentialsVerifier.runChecks(
            CredentialFormat.MSO_MDOC,
            validate = { validateIssuerSigned(credentialData) },
            verify = {
                items = MsoMdocVerifier(options).verify(credentialData)
                true
            },
        )
        return IssuerSignedOutcome(result, credentialData, items)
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

    private fun parseDocType(document: DataItem): String? =
        (document.getOrNull(DOCUMENT_DOC_TYPE) as? UnicodeString)?.string

    /**
     * `documentErrors` = [+ { DocType => ErrorCode }]: the documents the wallet could not return.
     * Unsigned and informational, so malformed entries are skipped rather than failing the response.
     */
    private fun parseDocumentErrors(response: Map): List<MsoMdocDocumentError> {
        val entries = (response.getOrNull(DEVICE_RESPONSE_DOCUMENT_ERRORS) as? Array)?.dataItems.orEmpty()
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
            val codes = (errors.get(namespace) as? Map)?.let(::parseErrorCodes).orEmpty()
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

    private fun failedDocument(
        docType: String?,
        elementErrors: ElementErrors,
        result: VerificationResult,
        issuerProof: VerificationResult?,
        holderProof: VerificationResult?,
    ) = DocumentOutcome(
        MsoMdocDocumentVerificationResult(docType, result, issuerProof, holderProof, elementErrors = elementErrors)
    )

    private fun unexpectedDocumentFailure(index: Int, document: DataItem, exception: Exception): DocumentOutcome {
        logger.log(Level.WARNING, "Document $index could not be verified", exception)
        val failure = (exception as? ValidationException)?.toResult() ?: VerificationResult(
            false,
            "$EXCEPTION_DURING_VERIFICATION${exception.message}",
            ERROR_CODE_VERIFICATION_FAILED
        )
        val elementErrors = runCatching { parseElementErrors(document) }.getOrDefault(emptyMap())
        return failedDocument(parseDocType(document), elementErrors, failure, issuerProof = null, holderProof = null)
    }

    private fun overallResult(documents: List<DocumentOutcome>): VerificationResult {
        val results = documents.map { it.result.verificationResult }
        results.firstOrNull { !it.verificationStatus }?.let { return it }
        // All verified; surface a soft warning such as ERR_VC_EXPIRED if any document has one.
        return results.firstOrNull { it.verificationErrorCode.isNotEmpty() } ?: VerificationResult(true, "", "")
    }

    private fun invalidDeviceResponse(detail: String): ValidationException {
        logger.warning("Invalid DeviceResponse: $detail")
        return ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
    }

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
