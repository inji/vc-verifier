package io.mosip.vercred.vcverifier.utils

import com.upokecenter.cbor.CBORObject
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5BAG
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5CHAIN
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5T
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5U

/**
 * Single owner of the COSE key-header rules for CWT credentials, shared by the validator and the verifier.
 * Only x5u pinned by a protected x5t is supported; any other way of carrying the signer key is rejected up front.
 */
object CwtKeyHeaders {
    const val EMBEDDED_CERTIFICATE_UNSUPPORTED = "x5chain/x5bag are not supported"
    const val X5T_WITHOUT_X5U_UNSUPPORTED = "x5t without x5u is not supported"
    const val X5U_REQUIRES_PROTECTED_X5T = "x5u requires a protected x5t header"

    // Presence checks only; the shape of x5t and x5u is validated where they are read.
    fun findViolation(protectedHeader: CBORObject?, unprotectedHeader: CBORObject?): String? {
        val headers = listOfNotNull(protectedHeader, unprotectedHeader)
        fun anyHas(label: Int) = headers.any { it.ContainsKey(label) }

        if (anyHas(COSE_HEADER_X5CHAIN) || anyHas(COSE_HEADER_X5BAG)) return EMBEDDED_CERTIFICATE_UNSUPPORTED
        val hasProtectedX5t = protectedHeader?.ContainsKey(COSE_HEADER_X5T) == true
        val hasX5u = anyHas(COSE_HEADER_X5U)
        if (hasX5u && !hasProtectedX5t) return X5U_REQUIRES_PROTECTED_X5T
        if (anyHas(COSE_HEADER_X5T) && !hasX5u) return X5T_WITHOUT_X5U_UNSUPPORTED
        return null
    }
}