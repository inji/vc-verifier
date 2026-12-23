package io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc

import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.IETF_BITS_1
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_PURPOSE_REVOCATION
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_PURPOSE_SUSPENSION
import io.mosip.vercred.vcverifier.data.CredentialStatusResult
import io.mosip.vercred.vcverifier.data.MsoMdocCredentialStatus
import io.mosip.vercred.vcverifier.exception.StatusCheckErrorCode
import io.mosip.vercred.vcverifier.exception.StatusCheckException

internal object MsoMdocStatusResults {

    fun statusResult(status: MsoMdocCredentialStatus, bits: Int): Map<String, CredentialStatusResult> {
        return when (status) {
            MsoMdocCredentialStatus.VALID -> if (bits == IETF_BITS_1) {
                mapOf(STATUS_PURPOSE_REVOCATION to CredentialStatusResult(true, null))
            } else {
                mapOf(
                    STATUS_PURPOSE_REVOCATION to CredentialStatusResult(true, null),
                    STATUS_PURPOSE_SUSPENSION to CredentialStatusResult(true, null)
                )
            }
            MsoMdocCredentialStatus.INVALID ->
                mapOf(STATUS_PURPOSE_REVOCATION to CredentialStatusResult(false, null))
            MsoMdocCredentialStatus.SUSPENDED ->
                mapOf(STATUS_PURPOSE_SUSPENSION to CredentialStatusResult(false, null))
        }
    }

    fun filterByRequestedPurposes(
        results: Map<String, CredentialStatusResult>,
        statusPurposes: List<String>?
    ): Map<String, CredentialStatusResult> {
        if (statusPurposes.isNullOrEmpty()) {
            return results
        }
        val requestedPurposes = statusPurposes.map { it.lowercase() }.toSet()
        return results.filterKeys { it.lowercase() in requestedPurposes }
    }

    fun failure(errorCode: String, errorMessage: String?): Map<String, CredentialStatusResult> {
        val result = CredentialStatusResult(
            false,
            StatusCheckException(errorMessage ?: errorCode, toErrorCode(errorCode))
        )
        return mapOf(
            STATUS_PURPOSE_REVOCATION to result,
            STATUS_PURPOSE_SUSPENSION to result
        )
    }

    private fun toErrorCode(code: String): StatusCheckErrorCode {
        return runCatching { StatusCheckErrorCode.valueOf(code) }
            .getOrDefault(StatusCheckErrorCode.UNKNOWN_ERROR)
    }
}
