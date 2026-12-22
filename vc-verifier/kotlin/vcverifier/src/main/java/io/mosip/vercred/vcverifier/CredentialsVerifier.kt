package io.mosip.vercred.vcverifier

import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialFormat.LDP_VC
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_MESSAGE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.credentialverifier.CredentialVerifierFactory
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.CredentialVerificationSummary
import io.mosip.vercred.vcverifier.data.ValidationStatus
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.LikelyTamperedException
import io.mosip.vercred.vcverifier.exception.SignatureVerificationException
import io.mosip.vercred.vcverifier.exception.ValidationException
import java.util.logging.Logger


class CredentialsVerifier {
    private val logger = Logger.getLogger(CredentialsVerifier::class.java.name)
    private val credentialVerifierFactory = CredentialVerifierFactory()

    /**
     * @deprecated This method has been deprecated because it is not extensible for future use cases of supporting different VC format's verification
     * Please use verify(credentials: String, format: CredentialFormat) instead, which is designed for supporting different VC formats.
     * This method only supports LDP VC format
     */
    @Deprecated("This method has been deprecated because it is not extensible for future use cases of supporting different VC format's verification")
    fun verifyCredentials(credentials: String?): Boolean {
        if (credentials == null) {
            logger.severe("Error - Input credential is null")
            throw RuntimeException("Input credential is null")
        }
        val credentialVerifier = credentialVerifierFactory.get(LDP_VC)
        val isVerified = credentialVerifier.verify(credentials)

        if (!isVerified) {
            logger.warning("Credential verification failed")
            return false
        }
        return true
    }

    /**
     * @param mdocStrictProfile when [credentialFormat] is mso_mdoc, relaxes only the mDL DS
     * KeyUsage/EKU check and the mDL element type checks when false; all other mDL checks always run.
     * Defaults to false. Temporary, for issuers whose mDLs don't yet meet these requirements.
     */
    @JvmOverloads
    fun verify(
        credential: String,
        credentialFormat: CredentialFormat,
        validateKeyBindingJwt: Boolean = false,
        mdocStrictProfile: Boolean = false,
    ): VerificationResult {
        val credentialVerifier = credentialVerifierFactory.get(
            credentialFormat,
            MsoMdocVerificationOptions(strictMdlProfile = mdocStrictProfile),
        )
        return runChecks(
            credentialFormat,
            validate = { credentialVerifier.validate(credential, validateKeyBindingJwt) },
            verify = { credentialVerifier.verify(credential) },
        )
    }

    /**
     * Runs [validate], then [verify], and maps their outcome to a [VerificationResult]. The same
     * mapping is used for the issuer proof of an mdoc presentation, so both report the same codes.
     */
    private fun runChecks(
        credentialFormat: CredentialFormat,
        validate: () -> ValidationStatus,
        verify: () -> Boolean,
    ): VerificationResult {
        val validationStatus = validate()
        validationFailure(validationStatus)?.let { return it }
        return try {
            if (verify()) {
                verificationSuccess(validationStatus)
            } else {
                logger.warning("Credential verification failed")
                VerificationResult(false, ERROR_MESSAGE_VERIFICATION_FAILED, ERROR_CODE_VERIFICATION_FAILED)
            }
        } catch (e: Exception) {
            verificationFailure(e, validationStatus, credentialFormat)
        }
    }

    /** The failure for [validationStatus], or null when validation passed or only reported an expiry. */
    internal fun validationFailure(validationStatus: ValidationStatus): VerificationResult? {
        if (validationStatus.validationMessage.isEmpty() ||
            validationStatus.validationErrorCode.contentEquals(ERROR_CODE_VC_EXPIRED)
        ) {
            return null
        }
        logger.warning("Credential validation failed")
        return VerificationResult(false, validationStatus.validationMessage, validationStatus.validationErrorCode)
    }

    /** The result once verification passed; it keeps a soft validation warning such as ERR_VC_EXPIRED. */
    internal fun verificationSuccess(validationStatus: ValidationStatus) =
        VerificationResult(true, validationStatus.validationMessage, validationStatus.validationErrorCode)

    /** The failure for an [exception] thrown by verification, after validation produced [validationStatus]. */
    internal fun verificationFailure(
        exception: Exception,
        validationStatus: ValidationStatus,
        credentialFormat: CredentialFormat,
    ): VerificationResult = when (exception) {
        is ValidationException -> VerificationResult(false, exception.errorMessage, exception.errorCode)
        // Must not fall into the generic branch, which would reuse the validation code
        // (e.g. an expired + tampered mDL would otherwise report ERR_VC_EXPIRED).
        is LikelyTamperedException -> VerificationResult(false, exception.errorMessage, exception.errorCode)
        // An expired credential with a bad signature must not report ERR_VC_EXPIRED
        is SignatureVerificationException -> VerificationResult(
            false,
            "$EXCEPTION_DURING_VERIFICATION${exception.message}",
            ERROR_CODE_VERIFICATION_FAILED
        )
        else -> {
            // mso_mdoc: an expired mDL that fails verification must not report ERR_VC_EXPIRED.
            logger.warning("Credential verification failed")
            val errorCode = validationStatus.validationErrorCode
                .takeIf { !it.isNullOrEmpty() && credentialFormat != CredentialFormat.MSO_MDOC }
                ?: ERROR_CODE_VERIFICATION_FAILED
            VerificationResult(false, "$EXCEPTION_DURING_VERIFICATION${exception.message}", errorCode)
        }
    }

    fun getCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: List<String> = emptyList()
    ): Map<String, CredentialStatusResult> {
        try {
            return credentialVerifierFactory.get(credentialFormat)
                .checkStatus(credential, statusPurposeList)
        } catch (unsupportedException: UnsupportedOperationException) {
            logger.warning("Error occurred while checking credential status of format ${credentialFormat}: ${unsupportedException.message}. Returning empty status list.")
            return emptyMap()
        } catch (e: Exception) {
            logger.severe("Error occurred while checking credential status: ${e.message}")
            throw e
        }
    }

    @JvmOverloads
    fun verifyAndGetCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: List<String> = emptyList(),
        validateKeyBindingJwt: Boolean = false,
        mdocStrictProfile: Boolean = false,
    ): CredentialVerificationSummary {
        val verificationResult = verify(
            credential,
            credentialFormat,
            validateKeyBindingJwt,
            mdocStrictProfile,
        )
        if (verificationResult.verificationStatus) {
            val statusResults = getCredentialStatus(credential, credentialFormat, statusPurposeList)
            return CredentialVerificationSummary(verificationResult, statusResults)
        }
        return CredentialVerificationSummary(verificationResult, emptyMap())
    }
}