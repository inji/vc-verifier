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
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_MULTIPLE_DOCUMENTS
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

/**
 * Verifies an ISO 18013-5 `DeviceResponse` (one OpenID4VP 1.0 `vp_token` entry for an `mso_mdoc`
 * DCQL query) against a SessionTranscript built by the caller, so it does not depend on the
 * presentation flow. [verify] is the whole flow.
 *
 * In OpenID4VP each mdoc comes in its own DeviceResponse (also with DCQL `multiple: true`), so the
 * DeviceResponse must hold exactly one document. The result has the shape of an `ldp_vc`
 * presentation result: one `vcResults` entry, with the `issuerSigned` as the `vc` and the issuer
 * proof as its result, and the holder proof in `proofVerificationResult`.
 *
 * @param mdocStrictProfile as for [CredentialsVerifier.verify].
 */
internal class MsoMdocPresentationVerifier(private val mdocStrictProfile: Boolean = false) {
    private val logger = Logger.getLogger(MsoMdocPresentationVerifier::class.java.name)
    private val parser = DeviceResponseParser()
    private val credentialsVerifier = CredentialsVerifier()
    private val holderProof = MdocHolderProof()

    /** The issuer proof, and the verified MSO when it passed. */
    private class IssuerSignedResult(val result: VerificationResult, val mso: Map? = null)

    fun verify(deviceResponse: String, sessionTranscript: Array): PresentationVerificationResultV2 {
        // Any failure here: proofVerificationResult is the error and vcResults is empty.
        val document = try {
            val response = parser.parse(deviceResponse)         // 1. base64url -> CBOR
            validateVersion(response)                           // 2. version = 1.x
            validateStatus(response)                            // 3. status = 0
            validateSingleDocument(response)                    // 4. documents has exactly one entry
            parser.readDocument(response)
        } catch (exception: ValidationException) {
            logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
            return PresentationVerificationResultV2(exception.toResult(), emptyList())
        }
        val vc = document.issuerSignedBytes?.let { Base64Encoder().encodeToBase64Url(it) } ?: ""

        // 5. issuerSigned, and docType = MSO docType
        val issuerSigned = try {
            verifyIssuerSigned(document, vc)
        } catch (exception: Exception) {
            logger.log(Level.WARNING, "Issuer proof could not be checked", exception)
            IssuerSignedResult(unexpected(exception))
        }

        // 6. deviceSigned: the holder proof, only once the MSO (and so its deviceKey) is trusted.
        // A verified MSO means docType and deviceSigned were present.
        val mso = issuerSigned.mso
        val docType = document.docType
        val deviceSigned = document.deviceSigned
        val holder = if (mso == null || docType == null || deviceSigned == null) {
            holderProofNotChecked()
        } else {
            try {
                holderProof.verify(deviceSigned, docType, document.deviceNameSpacesBytes, mso, sessionTranscript)
            } catch (exception: Exception) {
                logger.log(Level.WARNING, "Holder proof could not be checked", exception)
                unexpected(exception)
            }
        }
        if (!holder.verificationStatus) {
            logger.warning("Holder proof failed: ${holder.verificationErrorCode}")
        }
        return PresentationVerificationResultV2(holder, listOf(VCResultV2(vc, issuerSigned.result)))
    }

    /** [verify], plus the status list check when the issuer proof verified. */
    fun verifyAndGetCredentialStatus(
        deviceResponse: String,
        sessionTranscript: Array,
        statusPurposes: List<String>,
    ): PresentationResultWithCredentialStatusV2 {
        val result = verify(deviceResponse, sessionTranscript)
        val vcResults = result.vcResults.map { vcResult ->
            val status = if (vcResult.verificationResult.verificationStatus) {
                credentialsVerifier.getCredentialStatus(vcResult.vc, CredentialFormat.MSO_MDOC, statusPurposes)
            } else {
                emptyMap()
            }
            VCResultWithCredentialStatusV2(vcResult.vc, vcResult.verificationResult, status)
        }
        return PresentationResultWithCredentialStatusV2(result.proofVerificationResult, vcResults)
    }

    /** @param vc the encoded `issuerSigned` as a base64url mso_mdoc credential; empty when it cannot be read. */
    private fun verifyIssuerSigned(document: ReceivedDocument, vc: String): IssuerSignedResult {
        // docType, issuerSigned and deviceSigned are present
        val docType = document.docType
        val issuerSigned = document.issuerSigned
        if (docType == null || issuerSigned == null || vc.isEmpty() || document.deviceSigned == null) {
            logger.warning("Document is malformed")
            return IssuerSignedResult(VerificationResult(false, ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE))
        }
        if (!hasOnlyIssuerSignedKeys(issuerSigned)) {
            logger.warning("issuerSigned is not { ? nameSpaces, issuerAuth }")
            return IssuerSignedResult(VerificationResult(false, ERROR_MESSAGE_INVALID_ISSUER_SIGNED, ERROR_CODE_INVALID_DEVICE_RESPONSE))
        }

        // The same checks as an mso_mdoc credential, on the bytes as received
        val issuerProof = credentialsVerifier.verify(vc, CredentialFormat.MSO_MDOC, mdocStrictProfile = mdocStrictProfile)
        if (!issuerProof.verificationStatus) {
            logger.warning("Issuer proof failed: ${issuerProof.verificationErrorCode}")
            return IssuerSignedResult(issuerProof)
        }
        val mso = MsoMdocVerifiableCredential().parse(vc, captureRawNameSpaces = false).second.mso

        if ((mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string != docType) {
            logger.warning("docType does not match the MSO docType")
            return IssuerSignedResult(VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE))
        }
        return IssuerSignedResult(issuerProof, mso)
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

    /** A missing `documents` is treated as empty. More than one document is rejected, never partly checked. */
    private fun validateSingleDocument(response: ReceivedDeviceResponse) {
        val documents = response.cbor.getOrNull(DOCUMENTS)
        if (documents != null && documents !is Array) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
        val count = (documents as Array?)?.dataItems?.size ?: 0
        if (count == 0) {
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_NO_DOCUMENTS, ERROR_CODE_DEVICE_RESPONSE_STATUS)
        }
        if (count > 1) {
            throw ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_MULTIPLE_DOCUMENTS, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    /** ISO 18013-5 `IssuerSigned = { ? nameSpaces, issuerAuth }` only: no wrapper shapes and no other keys. */
    private fun hasOnlyIssuerSignedKeys(issuerSigned: Map): Boolean {
        val nameSpaces = issuerSigned.getOrNull(NAME_SPACES)
        return issuerSigned.getOrNull(ISSUER_AUTH) is Array &&
            (nameSpaces == null || nameSpaces is Map) &&
            issuerSigned.keys.all { it in ISSUER_SIGNED_KEYS }
    }

    /** A new result each time: [VerificationResult] is mutable, so it is never shared between calls. */
    private fun holderProofNotChecked() =
        VerificationResult(false, ERROR_MESSAGE_HOLDER_PROOF_NOT_CHECKED, ERROR_CODE_HOLDER_PROOF_NOT_CHECKED)

    private fun unexpected(exception: Exception) = (exception as? ValidationException)?.toResult() ?: VerificationResult(
        false,
        "$EXCEPTION_DURING_VERIFICATION${exception.message}",
        ERROR_CODE_VERIFICATION_FAILED
    )

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
