package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_HOLDER_PROOF_NOT_CHECKED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DOC_TYPE_MISMATCH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_HOLDER_PROOF_NOT_CHECKED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE_VERSION
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DOCUMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOCUMENTS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOC_TYPE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.ISSUER_AUTH
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MDOC_VERSION_PATTERN
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.NAME_SPACES
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.VERSION
import io.mosip.vercred.vcverifier.data.PresentationResultWithCredentialStatusV2
import io.mosip.vercred.vcverifier.data.PresentationVerificationResultV2
import io.mosip.vercred.vcverifier.data.VCResultV2
import io.mosip.vercred.vcverifier.data.VCResultWithCredentialStatusV2
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Encoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.math.BigInteger
import java.util.logging.Level
import java.util.logging.Logger

private val ISSUER_SIGNED_KEYS = setOf<DataItem>(
    UnicodeString(ISSUER_AUTH),
    UnicodeString(NAME_SPACES),
)

private val HOLDER_PROOF_NOT_CHECKED = VerificationResult(
    false,
    ERROR_MESSAGE_HOLDER_PROOF_NOT_CHECKED,
    ERROR_CODE_HOLDER_PROOF_NOT_CHECKED
)

/**
 * Verifies an ISO 18013-5 `DeviceResponse` (for example one OpenID4VP 1.0 `vp_token` entry for an
 * `mso_mdoc` DCQL query) against a SessionTranscript built by the caller, so it does not depend
 * on the presentation flow. [verifyDeviceResponse] and [verifyDocument] are the whole flow.
 *
 * The result has the shape of an `ldp_vc` presentation result: one `vcResults` entry per document,
 * with its `issuerSigned` as the `vc` and the issuer proof as its result, and the holder proofs of
 * all documents in `proofVerificationResult`. One failed document does not stop the others.
 *
 * @param mdocStrictProfile as for [CredentialsVerifier.verify].
 */
internal class MsoMdocPresentationVerifier(private val mdocStrictProfile: Boolean = false) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val parser = DeviceResponseParser()
    private val credentialsVerifier = CredentialsVerifier()
    private val holderProof = MdocHolderProof()

    /**
     * @param credential the document's `issuerSigned` as a base64url mso_mdoc credential; empty when
     *   the document has no readable `issuerSigned`.
     * @param issuerProof the issuer proof, including the docType check.
     * @param holderProof the holder proof; [HOLDER_PROOF_NOT_CHECKED] when the issuer proof failed.
     */
    private class DocumentOutcome(
        val credential: String,
        val issuerProof: VerificationResult,
        val holderProof: VerificationResult,
    )

    /** @param holderProof the holder proof of all documents, or why the DeviceResponse was rejected. */
    private class PresentationOutcome(
        val holderProof: VerificationResult,
        val documents: List<DocumentOutcome> = emptyList(),
    )

    fun verify(deviceResponse: String, sessionTranscript: Array): PresentationVerificationResultV2 {
        val outcome = verifyDeviceResponse(deviceResponse, sessionTranscript)
        return PresentationVerificationResultV2(
            outcome.holderProof,
            outcome.documents.map { VCResultV2(it.credential, it.issuerProof) },
        )
    }

    /** [verify], plus the status list check of every document whose issuer proof verified. */
    fun verifyAndGetCredentialStatus(
        deviceResponse: String,
        sessionTranscript: Array,
        statusPurposes: List<String>,
    ): PresentationResultWithCredentialStatusV2 {
        val outcome = verifyDeviceResponse(deviceResponse, sessionTranscript)
        val vcResults = outcome.documents.map { document ->
            val status = if (document.issuerProof.verificationStatus) {
                credentialsVerifier.getCredentialStatus(document.credential, CredentialFormat.MSO_MDOC, statusPurposes)
            } else {
                emptyMap()
            }
            VCResultWithCredentialStatusV2(document.credential, document.issuerProof, status)
        }
        return PresentationResultWithCredentialStatusV2(outcome.holderProof, vcResults)
    }

    private fun verifyDeviceResponse(deviceResponse: String, sessionTranscript: Array): PresentationOutcome {
        val documents = try {
            val response = parser.parse(deviceResponse)         // 1. base64url -> CBOR
            validateVersion(response)                           // 2. version = 1.x
            validateStatus(response)                            // 3a. status = 0
            validateDocumentsPresent(response)                  // 3b. documents is a non-empty array
            parser.readDocuments(response)
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return PresentationOutcome(exception.toResult())
        }

        val documentOutcomes = documents.mapIndexed { index, document ->
            verifyDocument(index, document, sessionTranscript)
        }
        return PresentationOutcome(holderProofOfAll(documentOutcomes), documentOutcomes)
    }

    private fun verifyDocument(index: Int, document: ReceivedDocument, sessionTranscript: Array): DocumentOutcome {
        val credential = document.issuerSignedBytes?.let { Base64Encoder().encodeToBase64Url(it) } ?: ""

        // 4-5. the issuer proof
        val issuer = try {
            verifyIssuerProof(index, document, credential)
        } catch (exception: Exception) {
            logger.log(Level.WARNING, "Document $index issuer proof could not be checked", exception)
            return DocumentOutcome(credential, unexpected(exception), HOLDER_PROOF_NOT_CHECKED)
        }
        // A verified MSO means docType and deviceSigned were present.
        val mso = issuer.mso
        val docType = document.docType
        val deviceSigned = document.deviceSigned
        if (mso == null || docType == null || deviceSigned == null) {
            return DocumentOutcome(credential, issuer.result, HOLDER_PROOF_NOT_CHECKED)
        }

        // 6. deviceSigned: the holder proof, now that the MSO (and so its deviceKey) is trusted
        val holder = try {
            holderProof.verify(
                deviceSigned,
                docType,
                document.deviceNameSpacesBytes,
                mso,
                sessionTranscript
            )
        } catch (exception: Exception) {
            logger.log(Level.WARNING, "Document $index holder proof could not be checked", exception)
            unexpected(exception)
        }
        if (!holder.verificationStatus) {
            logger.warning("Document $index holder proof failed: ${holder.verificationErrorCode}")
        }
        return DocumentOutcome(credential, issuer.result, holder)
    }

    /** @param mso the verified MSO; null when [result] failed. */
    private class IssuerProof(val result: VerificationResult, val mso: Map? = null)

    private fun verifyIssuerProof(index: Int, document: ReceivedDocument, credential: String): IssuerProof {
        // docType, issuerSigned and deviceSigned are present
        val docType = document.docType
        val issuerSigned = document.issuerSigned
        if (docType == null || issuerSigned == null || credential.isEmpty() || document.deviceSigned == null) {
            logger.warning("Document $index is malformed")
            return IssuerProof(VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE))
        }
        if (!hasOnlyIssuerSignedKeys(issuerSigned)) {
            logger.warning("Document $index issuerSigned is not { ? nameSpaces, issuerAuth }")
            return IssuerProof(VerificationResult(false, ERROR_MESSAGE_INVALID_ISSUER_SIGNED, ERROR_CODE_INVALID_DEVICE_RESPONSE))
        }

        // 4. issuerSigned: the same checks as an mso_mdoc credential, on the bytes as received
        val issuerProof = credentialsVerifier.verify(credential, CredentialFormat.MSO_MDOC, mdocStrictProfile = mdocStrictProfile)
        if (!issuerProof.verificationStatus) {
            logger.warning("Document $index issuer proof failed: ${issuerProof.verificationErrorCode}")
            return IssuerProof(issuerProof)
        }
        val mso = MsoMdocVerifiableCredential().parse(credential, captureRawNameSpaces = false).second.mso

        // 5. docType = MSO docType
        if ((mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string != docType) {
            logger.warning("Document $index docType does not match the MSO docType")
            return IssuerProof(VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE))
        }
        return IssuerProof(issuerProof, mso)
    }

    private fun validateVersion(response: ReceivedDeviceResponse) {
        val version = (response.cbor.getOrNull(VERSION) as? UnicodeString)?.string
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
        val documents = response.cbor.getOrNull(DOCUMENTS)
        if (documents != null && documents !is Array) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
        if (documents == null || (documents as Array).dataItems.isEmpty()) {
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
    }

    /** ISO 18013-5 `IssuerSigned = { ? nameSpaces, issuerAuth }` only: no wrapper shapes and no other keys. */
    private fun hasOnlyIssuerSignedKeys(issuerSigned: Map): Boolean {
        val nameSpaces = issuerSigned.getOrNull(NAME_SPACES)
        return issuerSigned.getOrNull(ISSUER_AUTH) is Array &&
            (nameSpaces == null || nameSpaces is Map) &&
            issuerSigned.keys.all { it in ISSUER_SIGNED_KEYS }
    }

    /** The first failed holder proof, in document order, or success when every document passed. */
    private fun holderProofOfAll(documents: List<DocumentOutcome>): VerificationResult =
        documents.map { it.holderProof }.firstOrNull { !it.verificationStatus } ?: VerificationResult(true, "", "")

    private fun unexpected(exception: Exception) = (exception as? ValidationException)?.toResult() ?: VerificationResult(
        false,
        "$EXCEPTION_DURING_VERIFICATION${exception.message}",
        ERROR_CODE_VERIFICATION_FAILED
    )

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
