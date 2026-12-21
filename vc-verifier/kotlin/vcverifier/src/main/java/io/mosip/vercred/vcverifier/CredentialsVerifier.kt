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
     * Runs [validate], then [verify], and maps their outcome to a [VerificationResult]. Also used for
     * the issuer proof of an mdoc presentation, so both report the same codes.
     */
    internal fun runChecks(
        credentialFormat: CredentialFormat,
        validate: () -> ValidationStatus,
        verify: () -> Boolean,
    ): VerificationResult {
        val validationStatus = validate()
        if (validationStatus.validationMessage.isNotEmpty() && !validationStatus.validationErrorCode.contentEquals(
                ERROR_CODE_VC_EXPIRED
            )
        ) {
            logger.warning("Credential validation failed")
            return VerificationResult(
                false,
                validationStatus.validationMessage,
                validationStatus.validationErrorCode
            )
        }
        return try {
            val verifySignatureStatus = verify()
            if (verifySignatureStatus) {
                return VerificationResult(
                    true,
                    validationStatus.validationMessage,
                    validationStatus.validationErrorCode
                )
            }
            logger.warning("Credential verification failed")
            return VerificationResult(
                false,
                ERROR_MESSAGE_VERIFICATION_FAILED,
                ERROR_CODE_VERIFICATION_FAILED
            )

        } catch (e: ValidationException) {
            VerificationResult(false, e.errorMessage, e.errorCode)
        } catch (e: LikelyTamperedException) {
            // Must not fall into the generic catch, which would reuse the validation code
            // (e.g. an expired + tampered mDL would otherwise report ERR_VC_EXPIRED).
            VerificationResult(false, e.errorMessage, e.errorCode)
        } catch (e: SignatureVerificationException) {
            // An expired credential with a bad signature must not report ERR_VC_EXPIRED
            VerificationResult(false, "$EXCEPTION_DURING_VERIFICATION${e.message}", ERROR_CODE_VERIFICATION_FAILED)
        } catch (e: Exception) {
            // mso_mdoc: an expired mDL that fails verification must not report ERR_VC_EXPIRED.
            logger.warning("Credential verification failed")
            val errorCode = validationStatus.validationErrorCode
                .takeIf { !it.isNullOrEmpty() && credentialFormat != CredentialFormat.MSO_MDOC }
                ?: ERROR_CODE_VERIFICATION_FAILED
            VerificationResult(false, "$EXCEPTION_DURING_VERIFICATION${e.message}", errorCode)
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