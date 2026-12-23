package io.mosip.vercred.vcverifier.credentialverifier.types

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.MajorType
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.Tag
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_MSO
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_GENERIC
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUER_SIGNED_ITEM
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_NAME_SPACES_ENCODING
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MSO_NOT_TAGGED
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOCUMENTS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOC_TYPE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUER_AUTH
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.NAME_SPACES
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_UNTRUSTED_ISSUER
import io.mosip.vercred.vcverifier.credentialverifier.VerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc.MsoMdocStatusListChecker
import io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc.MsoMdocStatusResults
import io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc.MsoStatusListParseResult
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.IssuerAuth
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocCredentialData
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocNameSpacesRawBytes
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.extractDocumentSignerCertificate
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.extractMso
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.get
import io.mosip.vercred.vcverifier.credentialverifier.validator.MsoMdocValidator
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MsoMdocVerifier
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.ValidationStatus
import io.mosip.vercred.vcverifier.exception.StatusCheckErrorCode
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.util.logging.Logger

class MsoMdocVerifiableCredential(
    private val options: MsoMdocVerificationOptions = MsoMdocVerificationOptions(),
) : VerifiableCredential {

    private val logger = Logger.getLogger(MsoMdocVerifiableCredential::class.java.name)

    override fun validate(credential: String): ValidationStatus {
        try {
            MsoMdocValidator(options).validate(credential)
            return ValidationStatus("", "")
        } catch (exception: Exception) {
            return when (exception) {
                is ValidationException -> {
                    ValidationStatus(exception.errorMessage, exception.errorCode)
                }

                else -> {
                    ValidationStatus(
                        "${CredentialValidatorConstants.EXCEPTION_DURING_VALIDATION}${exception.message}",
                        ERROR_CODE_GENERIC
                    )
                }
            }

        }
    }

    override fun verify(credential: String): Boolean {
        return MsoMdocVerifier(options).verify(credential)
    }

    override fun checkStatus(
        credential: String,
        statusPurposes: List<String>?
    ): kotlin.collections.Map<String, CredentialStatusResult> {
        return try {
            val (_, credentialData, _) = parse(credential)
            val checker = MsoMdocStatusListChecker()
            when (val parsed = checker.parseStatusPointer(credentialData.mso)) {
                is MsoStatusListParseResult.Absent -> emptyMap()
                is MsoStatusListParseResult.Malformed -> MsoMdocStatusResults.filterByRequestedPurposes(
                    MsoMdocStatusResults.failure(parsed.errorCode, parsed.errorMessage),
                    statusPurposes
                )
                is MsoStatusListParseResult.Found -> {
                    if (!issuerAuthSignatureBindsCertificate(credentialData)) {
                        logger.warning("mDoc issuerAuth is not verified; skipping status fetch")
                        return MsoMdocStatusResults.filterByRequestedPurposes(
                            MsoMdocStatusResults.failure(
                                STATUS_LIST_UNTRUSTED_ISSUER,
                                "mDoc issuerAuth signature is not verified; cannot authorize status signer"
                            ),
                            statusPurposes
                        )
                    }
                    checker.getStatuses(
                        credentialData.mso,
                        statusPurposes,
                        credentialData.issuerCertificate
                    )
                }
            }
        } catch (exception: Exception) {
            logger.warning("mDoc status check failed")
            MsoMdocStatusResults.filterByRequestedPurposes(
                MsoMdocStatusResults.failure(
                    StatusCheckErrorCode.STATUS_REFERENCE_MALFORMED.name,
                    "Failed to read MSO status pointer: ${exception.message}"
                ),
                statusPurposes
            )
        }
    }

    private fun issuerAuthSignatureBindsCertificate(credentialData: MsoMdocCredentialData): Boolean {
        val issuerAuth = credentialData.issuerSigned.issuerAuth ?: return false
        val certificate = credentialData.issuerCertificate ?: return false
        return try {
            CoseSignatureVerifierImpl().verify(
                certificate.publicKey,
                CborDataItemUtils.toByteArray(issuerAuth),
                null
            )
        } catch (_: Exception) {
            false
        }
    }

    /**
     * returns MsoMdocCredentialData and a boolean flag indicating isLatest
     * isLatest flag indicates whether the VC is as per OpenID4VCI V1.0 spec or not
     * For backward compatibility purposes, the isLatest flag is used to validate against the OpenID4VCI 1.0 spec structure
     *
     * 1. Legacy
     *     - structure has the following
     *
     * ```json
     * {
     *   "docType": {...}
     *   "issuerSigned": {
     *     "issuerAuth": {..},
     *     "nameSpaces": {...}
     *   }
     * }
     * ```
     *
     * OR
     *
     * ```
     * {
     *      documents: [
     *        {
     *         "docType": {...}
     *         "issuerSigned": {
     *           "issuerAuth": {..},
     *           "nameSpaces": {...}
     *         }
     *       }
     *      ]
     * }
     * ```
     *
     * 2. Latest
     * - structure is as follows
     * ```json
     * {
     *     "issuerAuth": {..},
     *     "nameSpaces": {...}
     *   }
     * ```
     *
     * @param captureRawNameSpaces when true (verification), also captures the as-received
     * IssuerSignedItemBytes used for digest checks. Validation does not need them, so it skips
     * the extra byte scan.
     */
    fun parse(
        credential: String,
        captureRawNameSpaces: Boolean = true,
    ): Triple<Map, MsoMdocCredentialData, Boolean> {
        val decodedData: ByteArray = try {
            Base64Decoder().decodeFromBase64Url(credential)
        } catch (exception: Exception) {
            logger.severe("Error occurred while base64Url decoding the credential " + exception.message)
            throw RuntimeException("Error on decoding base64Url encoded data " + exception.message)
        }

        val cbors: List<DataItem>
        try {
            cbors = BoundedCborDecoder.decode(decodedData)
        } catch (exception: Exception) {
            logger.severe("Error occurred while CBOR decoding the credential " + exception.message)
            throw RuntimeException("Error on decoding CBOR encoded data " + exception.message)

        }
        val decodedCredential = cbors[0] as Map
        val (issuerAuth, issuerSignedNamespaces, isLatest) = getIssuerSignedData(decodedCredential)
        validateMsoPayload(issuerAuth)
        val mso = issuerAuth.extractMso()
        val issuerCertificate = extractDocumentSignerCertificate(issuerAuth)
        val docType = mso.get(UnicodeString(DOC_TYPE))
        val encodedNameSpaceItems = if (!captureRawNameSpaces) emptyMap() else try {
            MsoMdocNameSpacesRawBytes.extract(decodedData)
        } catch (exception: Exception) {
            logger.severe("Failed to capture as-received nameSpaces item bytes: ${exception.message}")
            throw ValidationException(
                ERROR_MESSAGE_INVALID_NAME_SPACES_ENCODING,
                ERROR_CODE_INVALID_ISSUER_SIGNED_ITEM
            )
        }

        return Triple(
            decodedCredential,
            MsoMdocCredentialData(
                docType,
                issuerSigned = MsoMdocCredentialData.IssuerSigned(
                    issuerAuth,
                    issuerSignedNamespaces,
                    encodedNameSpaceItems,
                ),
                mso,
                issuerCertificate,
            ),
            isLatest
        )
    }

    private fun getIssuerAuth(issuerSigned: DataItem): Array {
        val issuerAuth: DataItem = (issuerSigned[ISSUER_AUTH])
        if (issuerAuth.majorType == MajorType.ARRAY) {
            return issuerAuth as Array
        }

        throw RuntimeException("Invalid IssuerAuth structure in mDoc")
    }

    /**
     * ISO 18013-5 `IssuerSigned = { ? nameSpaces, issuerAuth }`: a missing `nameSpaces` means no
     * issuer-signed element was disclosed.
     */
    private fun getNameSpaces(issuerSigned: DataItem): Map =
        when (val nameSpaces = (issuerSigned as Map).getOrNull(NAME_SPACES)) {
            null -> Map()
            is Map -> nameSpaces
            else -> throw RuntimeException("Invalid nameSpaces structure in mDoc")
        }

    private fun getIssuerSignedData(decodedCredential: Map): Triple<Array, Map, Boolean> {
        if (decodedCredential.keys.contains(UnicodeString(DOCUMENTS))) {
            val documentElement = decodedCredential[DOCUMENTS][0] as Map
            val issuerSigned: DataItem = documentElement[ISSUER_SIGNED]
            val issuerAuth: Array = getIssuerAuth(issuerSigned)
            return Triple(issuerAuth, getNameSpaces(issuerSigned), false)
        }

        if (decodedCredential.keys.contains(UnicodeString(ISSUER_SIGNED))) {
            val issuerSigned: DataItem = decodedCredential[ISSUER_SIGNED]
            val issuerAuth: Array = getIssuerAuth(issuerSigned)
            return Triple(issuerAuth, getNameSpaces(issuerSigned), false)
        }

        if (decodedCredential.keys.contains(UnicodeString(ISSUER_AUTH))) {
            val issuerAuth: Array = getIssuerAuth(decodedCredential)
            return Triple(issuerAuth, getNameSpaces(decodedCredential), true)
        }

        throw RuntimeException("Invalid issuerSigned structure in mDoc")
    }

    /** ISO 18013-5 §9.1.2.4: the payload is #6.24(bstr .cbor MobileSecurityObject) for every shape. */
    private fun validateMsoPayload(issuerAuth: Array) {
        try {
            val payload = BoundedCborDecoder.decode((issuerAuth[2] as ByteString).bytes)[0]
            if (payload.majorType != MajorType.BYTE_STRING || payload.tag != Tag(TAG_ENCODED_CBOR)) {
                throw ValidationException(ERROR_MESSAGE_MSO_NOT_TAGGED, ERROR_CODE_INVALID_MSO)
            }

        } catch (exception: ValidationException) {
            throw exception
        } catch (exception: Exception) {
            logger.severe("Error while validating MSO - ${exception.message}")
            throw ValidationException("Invalid issuerAuth payload", ERROR_CODE_INVALID_MSO)
        }
    }
}
