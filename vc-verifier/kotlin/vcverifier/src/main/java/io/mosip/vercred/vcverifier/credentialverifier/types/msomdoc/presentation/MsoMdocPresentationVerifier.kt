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
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MDOC_VERSION_PATTERN
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocCredentialData
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.decodeIssuerSignedItems
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentError
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentVerificationResult
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationResultWithCredentialStatus
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationVerificationResult
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Encoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.math.BigInteger
import java.util.logging.Level
import java.util.logging.Logger

private typealias Claims = kotlin.collections.Map<String, kotlin.collections.Map<String, Any?>>

private val ISSUER_SIGNED_KEYS = setOf<DataItem>(
    UnicodeString(ISSUER_SIGNED_ISSUER_AUTH),
    UnicodeString(ISSUER_SIGNED_NAME_SPACES),
)

/**
 * Verifies an ISO 18013-5 `DeviceResponse` (for example one OpenID4VP 1.0 `vp_token` entry for an
 * `mso_mdoc` DCQL query) against a SessionTranscript built by the caller, so it does not depend
 * on the presentation flow. [verifyDeviceResponse] and [verifyDocument] are the whole flow; each
 * failed step returns the failed result. One failed document does not stop the others.
 *
 * @param mdocStrictProfile as for [CredentialsVerifier.verify].
 */
internal class MsoMdocPresentationVerifier(private val mdocStrictProfile: Boolean = false) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val parser = DeviceResponseParser()
    private val credentialsVerifier = CredentialsVerifier()
    private val deviceSignedVerifier = DeviceSignedVerifier()

    /** @param credential the document's `issuerSigned` as an mso_mdoc credential, when it verified. */
    private class DocumentOutcome(
        val result: MsoMdocDocumentVerificationResult,
        val credential: String? = null,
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
            MsoMdocDocumentResultWithCredentialStatus(it.result, credentialStatus(it, statusPurposes))
        }
        return MsoMdocPresentationResultWithCredentialStatus(outcome.result, documentResults, outcome.documentErrors)
    }

    private fun credentialStatus(
        document: DocumentOutcome,
        statusPurposes: List<String>,
    ): kotlin.collections.Map<String, CredentialStatusResult> {
        val credential = document.credential ?: return emptyMap()
        return credentialsVerifier.getCredentialStatus(credential, CredentialFormat.MSO_MDOC, statusPurposes)
    }

    private fun verifyDeviceResponse(deviceResponse: String, sessionTranscript: Array): PresentationOutcome {
        val response = try {
            parser.parse(deviceResponse)                        // 1. base64url -> CBOR
        } catch (exception: ValidationException) {
            return rejected(exception)
        }
        val documents = try {
            validateVersion(response)                           // 2. version = 1.x
            validateStatus(response)                            // 3a. status = 0
            validateDocumentsPresent(response)                  // 3b. documents is a non-empty array
            parser.readDocuments(response)
        } catch (exception: ValidationException) {
            // documentErrors says why the wallet returned no document.
            val noDocuments = exception.errorMessage == ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS
            return rejected(exception, if (noDocuments) response.documentErrors else emptyList())
        }

        val documentOutcomes = mutableListOf<DocumentOutcome>()
        for ((index, document) in documents.withIndex()) {
            val outcome = try {
                verifyDocument(index, document, sessionTranscript)
            } catch (exception: Exception) {
                unexpectedFailure(index, document, exception)
            }
            documentOutcomes.add(outcome)
        }
        return PresentationOutcome(overallResult(documentOutcomes), documentOutcomes, response.documentErrors)
    }

    private fun verifyDocument(index: Int, document: ReceivedDocument, sessionTranscript: Array): DocumentOutcome {
        // docType, issuerSigned and deviceSigned are present
        val docType = document.docType
        val issuerSigned = document.issuerSigned
        val issuerSignedBytes = document.issuerSignedBytes
        val deviceSigned = document.deviceSigned
        if (docType == null || issuerSigned == null || issuerSignedBytes == null || deviceSigned == null) {
            logger.warning("Document $index is malformed")
            val malformed = VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return failed(document, malformed, issuerProof = null, holderProof = null)
        }
        if (!hasOnlyIssuerSignedKeys(issuerSigned)) {
            logger.warning("Document $index issuerSigned is not { ? nameSpaces, issuerAuth }")
            val invalid = VerificationResult(false, ERROR_MESSAGE_INVALID_ISSUER_SIGNED, ERROR_CODE_INVALID_DEVICE_RESPONSE)
            return failed(document, invalid, invalid, holderProof = null)
        }

        // 4. issuerSigned: the same checks as an mso_mdoc credential, on the bytes as received
        val credential = Base64Encoder().encodeToBase64Url(issuerSignedBytes)
        val issuerProof = credentialsVerifier.verify(credential, CredentialFormat.MSO_MDOC, mdocStrictProfile = mdocStrictProfile)
        if (!issuerProof.verificationStatus) {
            logger.warning("Document $index issuer proof failed: ${issuerProof.verificationErrorCode}")
            return failed(document, issuerProof, issuerProof, holderProof = null)
        }
        val credentialData = MsoMdocVerifiableCredential().parse(credential, captureRawNameSpaces = false).second

        // 5. docType = MSO docType
        if ((credentialData.mso.getOrNull(DOCUMENT_DOC_TYPE) as? UnicodeString)?.string != docType) {
            logger.warning("Document $index docType does not match the MSO docType")
            val mismatch = VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            return failed(document, mismatch, mismatch, holderProof = null)
        }

        // 6. deviceSigned: the holder proof, now that the MSO (and so its deviceKey) is trusted
        val holder = deviceSignedVerifier.verify(
            deviceSigned,
            docType,
            document.deviceNameSpacesBytes,
            credentialData.mso,
            sessionTranscript
        )
        if (!holder.result.verificationStatus) {
            logger.warning("Document $index holder proof failed: ${holder.result.verificationErrorCode}")
            return failed(document, holder.result, issuerProof, holder.result)
        }

        // 7. The result, with the claims; a value that cannot be returned fails the document with its own code
        val issuerSignedClaims: Claims
        val deviceSignedClaims: Claims
        try {
            issuerSignedClaims = issuerSignedClaims(credentialData)
            deviceSignedClaims = deviceSignedClaims(holder.elements)
        } catch (exception: ValidationException) {
            logger.warning("Document $index has an element value that cannot be returned")
            return failed(document, exception.toResult(), issuerProof, holder.result)
        }
        val result = MsoMdocDocumentVerificationResult(
            docType = docType,
            verificationResult = issuerProof,
            issuerProofResult = issuerProof,
            holderProofResult = holder.result,
            issuerSignedClaims = issuerSignedClaims,
            deviceSignedClaims = deviceSignedClaims,
            elementErrors = document.elementErrors,
        )
        return DocumentOutcome(result, credential)
    }

    private fun validateVersion(response: ReceivedDeviceResponse) {
        val version = (response.cbor.getOrNull(DEVICE_RESPONSE_VERSION) as? UnicodeString)?.string
        if (version == null || !MDOC_VERSION_PATTERN.matches(version)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    private fun validateStatus(response: ReceivedDeviceResponse) {
        val status = response.cbor.getOrNull(DEVICE_RESPONSE_STATUS) as? UnsignedInteger
            ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        if (status.value != BigInteger.valueOf(DEVICE_RESPONSE_STATUS_OK)) {
            logger.warning("DeviceResponse status is ${status.value}")
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_STATUS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
    }

    /** A missing `documents` is treated as empty. */
    private fun validateDocumentsPresent(response: ReceivedDeviceResponse) {
        val documents = response.cbor.getOrNull(DEVICE_RESPONSE_DOCUMENTS)
        if (documents != null && documents !is Array) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
        if (documents == null || (documents as Array).dataItems.isEmpty()) {
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
    }

    /** ISO 18013-5 `IssuerSigned = { ? nameSpaces, issuerAuth }` only: no wrapper shapes and no other keys. */
    private fun hasOnlyIssuerSignedKeys(issuerSigned: Map): Boolean {
        val nameSpaces = issuerSigned.getOrNull(ISSUER_SIGNED_NAME_SPACES)
        return issuerSigned.getOrNull(ISSUER_SIGNED_ISSUER_AUTH) is Array &&
            (nameSpaces == null || nameSpaces is Map) &&
            issuerSigned.keys.all { it in ISSUER_SIGNED_KEYS }
    }

    /** The issuer-signed elements; the issuer proof has checked their digests. */
    private fun issuerSignedClaims(credentialData: MsoMdocCredentialData): Claims {
        val claims = linkedMapOf<String, MutableMap<String, Any?>>()
        for (item in decodeIssuerSignedItems(credentialData.issuerSigned.namespaces)) {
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

    private fun failed(
        document: ReceivedDocument,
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

    private fun unexpectedFailure(index: Int, document: ReceivedDocument, exception: Exception): DocumentOutcome {
        logger.log(Level.WARNING, "Document $index could not be verified", exception)
        val failure = (exception as? ValidationException)?.toResult() ?: VerificationResult(
            false,
            "$EXCEPTION_DURING_VERIFICATION${exception.message}",
            ERROR_CODE_VERIFICATION_FAILED
        )
        return failed(document, failure, issuerProof = null, holderProof = null)
    }

    private fun rejected(
        exception: ValidationException,
        documentErrors: List<MsoMdocDocumentError> = emptyList(),
    ): PresentationOutcome {
        logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
        return PresentationOutcome(exception.toResult(), documentErrors = documentErrors)
    }

    private fun overallResult(documents: List<DocumentOutcome>): VerificationResult {
        val results = documents.map { it.result.verificationResult }
        val firstFailure = results.firstOrNull { !it.verificationStatus }
        if (firstFailure != null) return firstFailure
        // All verified; surface a soft warning such as ERR_VC_EXPIRED if any document has one.
        return results.firstOrNull { it.verificationErrorCode.isNotEmpty() } ?: VerificationResult(true, "", "")
    }

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
