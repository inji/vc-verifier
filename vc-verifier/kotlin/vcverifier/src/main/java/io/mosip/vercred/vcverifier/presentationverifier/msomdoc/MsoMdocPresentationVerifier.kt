package io.mosip.vercred.vcverifier.presentationverifier.msomdoc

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
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_RESPONSE_STATUS_OK
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOCUMENTS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOC_TYPE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUER_AUTH
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.MDOC_VERSION_PATTERN
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.MSO_DEVICE_KEY_INFO
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.NAME_SPACES
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.VERSION
import io.mosip.vercred.vcverifier.credentialverifier.types.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.data.PresentationResultWithCredentialStatusV2
import io.mosip.vercred.vcverifier.data.PresentationVerificationResultV2
import io.mosip.vercred.vcverifier.data.VCResultV2
import io.mosip.vercred.vcverifier.data.VCResultWithCredentialStatusV2
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Encoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.get
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import io.mosip.vercred.vcverifier.utils.DeviceResponseParser
import io.mosip.vercred.vcverifier.utils.ReceivedDeviceResponse
import io.mosip.vercred.vcverifier.utils.ReceivedDocument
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
    private val holderProofVerifier = MsoMdocHolderProofVerifier()

    fun verify(deviceResponse: String, sessionTranscript: Array): PresentationVerificationResultV2 {
        // 1-5. the DeviceResponse and its one document
        val document = readDocument(deviceResponse).getOrElse { exception ->
            return invalidDeviceResponseResult(exception)
        }
        val vc = Base64Encoder().encodeToBase64Url(document.issuerSignedBytes)

        // 6. issuerSigned: the same checks as an mso_mdoc credential
        val credentialVerificationResult = verifyIssuerSigned(vc)
        if (!credentialVerificationResult.verificationStatus) {
            return invalidCredentialResult(vc, credentialVerificationResult)
        }

        // 7. docType = MSO docType
        val mso = extractMso(vc).getOrElse { exception ->
            return invalidCredentialResult(vc, unexpected(exception))
        }
        if (!isSameDocType(document, mso)) {
            logger.warning("docType does not match the MSO docType")
            return invalidCredentialResult(
                vc,
                VerificationResult(false, ERROR_MESSAGE_DOC_TYPE_MISMATCH, ERROR_CODE_INVALID_DOC_TYPE)
            )
        }

        // 8. deviceSigned: the holder proof
        val holderProofResult = holderProofVerifier.verifyDeviceSigned(
            document.deviceSigned,
            document.docType,
            mso[MSO_DEVICE_KEY_INFO],
            sessionTranscript,
        )
        return PresentationVerificationResultV2(holderProofResult, listOf(VCResultV2(vc, credentialVerificationResult)))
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

    /** Steps 1-5; a [ValidationException] is returned as the failure, any other exception is thrown. */
    private fun readDocument(deviceResponse: String): Result<ReceivedDocument> = try {
        val response = parser.parse(deviceResponse)         // 1. base64url -> CBOR
        validateVersion(response)                           // 2. version = 1.x
        validateStatus(response)                            // 3. status = 0
        validateSingleDocument(response)                    // 4. documents has exactly one entry
        val document = parser.readDocument(response)        //    docType, issuerSigned, deviceSigned
        validateIssuerSignedKeys(document)                  // 5. issuerSigned = { ? nameSpaces, issuerAuth }
        Result.success(document)
    } catch (exception: ValidationException) {
        logger.warning("DeviceResponse rejected: ${exception.errorMessage}")
        Result.failure(exception)
    }

    /**
     * The same checks as an mso_mdoc credential, on the bytes as received. An expired mDL is
     * `true` with ERR_VC_EXPIRED, so it still goes on to the holder proof.
     *
     * @param vc the encoded `issuerSigned` as a base64url mso_mdoc credential.
     */
    private fun verifyIssuerSigned(vc: String): VerificationResult {
        val result = try {
            credentialsVerifier.verify(vc, CredentialFormat.MSO_MDOC, mdocStrictProfile = mdocStrictProfile)
        } catch (exception: Exception) {
            logger.log(Level.WARNING, "Issuer proof could not be checked", exception)
            unexpected(exception)
        }
        if (!result.verificationStatus) {
            logger.warning("Issuer proof failed: ${result.verificationErrorCode}")
        }
        return result
    }

    /** The MSO of an `issuerSigned` that already verified. */
    private fun extractMso(vc: String): Result<Map> = try {
        Result.success(MsoMdocVerifiableCredential().parse(vc, captureRawNameSpaces = false).second.mso)
    } catch (exception: Exception) {
        logger.log(Level.WARNING, "MSO could not be read", exception)
        Result.failure(exception)
    }

    private fun isSameDocType(document: ReceivedDocument, mso: Map): Boolean =
        (mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string == document.docType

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
    private fun validateIssuerSignedKeys(document: ReceivedDocument) {
        val issuerSigned = document.issuerSigned
        val nameSpaces = issuerSigned.getOrNull(NAME_SPACES)
        if (issuerSigned.getOrNull(ISSUER_AUTH) !is Array ||
            (nameSpaces != null && nameSpaces !is Map) ||
            !issuerSigned.keys.all { it in ISSUER_SIGNED_KEYS }
        ) {
            throw ValidationException(ERROR_MESSAGE_INVALID_ISSUER_SIGNED, ERROR_CODE_INVALID_DEVICE_RESPONSE)
        }
    }

    /** The DeviceResponse or its document is invalid, so nothing in it is checked. */
    private fun invalidDeviceResponseResult(exception: Throwable) =
        PresentationVerificationResultV2(unexpected(exception), emptyList())

    /** The credential is invalid, so its deviceKey can't be trusted and the holder proof is not checked. */
    private fun invalidCredentialResult(vc: String, credentialVerificationResult: VerificationResult) =
        PresentationVerificationResultV2(
            VerificationResult(false, ERROR_MESSAGE_HOLDER_PROOF_NOT_CHECKED, ERROR_CODE_HOLDER_PROOF_NOT_CHECKED),
            listOf(VCResultV2(vc, credentialVerificationResult)),
        )

    private fun unexpected(exception: Throwable) = (exception as? ValidationException)?.toResult() ?: VerificationResult(
        false,
        "$EXCEPTION_DURING_VERIFICATION${exception.message}",
        ERROR_CODE_VERIFICATION_FAILED
    )

    private fun ValidationException.toResult() = VerificationResult(false, errorMessage, errorCode)
}
