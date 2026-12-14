package io.mosip.vercred.vcverifier.credentialverifier.validator

import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import com.upokecenter.cbor.CBORType
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_CURRENT_DATE_BEFORE_PROCESSING_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_GENERIC
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_MISSING
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CURRENT_DATE_BEFORE_PROCESSING_DATE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_INVALID_FIELD
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_EMPTY_VC_CWT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_VC_EXPIRED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.EXCEPTION_DURING_VALIDATION
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_HEX_VC_CWT
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_ALG
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_CRIT
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_KID
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5T
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5U
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_SIGN1_ELEMENT_COUNT
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_CLAIM_EXP
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_CLAIM_IAT
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_CLAIM_ISS
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_CLAIM_NBF
import io.mosip.vercred.vcverifier.data.ValidationStatus

import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.CwtKeyHeaders
import io.mosip.vercred.vcverifier.utils.Util.hexToBytes
import io.mosip.vercred.vcverifier.utils.Util.parseFullyQualifiedIssuer
import io.mosip.vercred.vcverifier.utils.Util.validateNumericDate

class CwtValidator {

    fun validate(credential: String): ValidationStatus {
        try {
            if (credential.isEmpty()) {
                throw ValidationException(
                    ERROR_MESSAGE_EMPTY_VC_CWT,
                    ERROR_CODE_INVALID + "EMPTY"
                )
            }

            if (!isValidHex(credential)) {
                throw ValidationException(
                    ERROR_MESSAGE_INVALID_HEX_VC_CWT,
                    ERROR_CODE_INVALID + "HEX"
                )
            }

            val coseObj = decodeCose(credential)

            validateCoseStructure(coseObj)

            val protectedHeader = decodeProtectedHeader(coseObj)
            validateProtectedHeader(protectedHeader)
            validateKeyHeaders(protectedHeader, coseObj[1])
            validateCriticalHeaders(protectedHeader, coseObj[1])

            val claims = decodeCwtClaims(coseObj)
            validateCwtStructure(claims)
            validateIssuer(claims)
            validateNumericDates(claims)
            return ValidationStatus("", "")
        } catch (e: ValidationException) {
            return ValidationStatus(e.errorMessage, e.errorCode)
        } catch (e: Exception) {
            return ValidationStatus(
                "${EXCEPTION_DURING_VALIDATION}${e.message}",
                ERROR_CODE_GENERIC
            )
        }
    }


    private fun validateCoseStructure(coseObj: CBORObject) {

        if (coseObj.type != CBORType.Array) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "COSE_Sign1 must be a CBOR array",
                ERROR_CODE_INVALID + "COSE_STRUCTURE"
            )
        }

        if (coseObj.size() != COSE_SIGN1_ELEMENT_COUNT) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "COSE_Sign1 must have exactly 4 elements",
                ERROR_CODE_INVALID + "COSE_STRUCTURE"
            )
        }

        // Index 0: Protected header
        if (coseObj[0].type != CBORType.ByteString) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Protected header must be a CBOR byte string (bstr)",
                ERROR_CODE_INVALID + "PROTECTED_HEADER"
            )
        }

        // Index 1: Unprotected header
        if (coseObj[1].type != CBORType.Map) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Unprotected header must be a CBOR map",
                ERROR_CODE_INVALID + "UNPROTECTED_HEADER"
            )
        }

        // Index 2: Payload (The CWT Claims)
        if (coseObj[2].type != CBORType.ByteString) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Payload must be a CBOR byte string (bstr)",
                ERROR_CODE_INVALID + "PAYLOAD"
            )
        }

        // Index 3: Signature
        if (coseObj[3].type != CBORType.ByteString) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Signature must be a CBOR byte string (bstr)",
                ERROR_CODE_INVALID + "SIGNATURE"
            )
        }
    }


    private fun validateProtectedHeader(protectedHeader: CBORObject) {

        if (protectedHeader.type != CBORType.Map) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Protected header must decode to a CBOR map",
                ERROR_CODE_INVALID + "PROTECTED_HEADER"
            )
        }

        val ALG = CBORObject.FromObject(COSE_HEADER_ALG)

        if (!protectedHeader.ContainsKey(ALG)) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Missing alg in protected header",
                ERROR_CODE_MISSING + "ALG"
            )
        }

        if (!protectedHeader[ALG].isNumber) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "alg must be an integer",
                ERROR_CODE_INVALID + "ALG"
            )
        }
    }

    private fun validateKeyHeaders(protectedHeader: CBORObject, unprotectedHeader: CBORObject) {
        val violation = CwtKeyHeaders.findViolation(protectedHeader, unprotectedHeader) ?: return
        throw ValidationException(ERROR_INVALID_FIELD + violation, ERROR_CODE_INVALID + "KEY_HEADERS")
    }


    // RFC 9052 section 3.1: a crit label must be understood and present in the protected header, or the message is rejected
    private fun validateCriticalHeaders(protectedHeader: CBORObject, unprotectedHeader: CBORObject) {
        val CRIT = CBORObject.FromObject(COSE_HEADER_CRIT)

        if (unprotectedHeader.ContainsKey(CRIT)) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "crit must be in the protected header",
                ERROR_CODE_INVALID + "CRIT"
            )
        }
        val crit = protectedHeader[CRIT] ?: return
        if (crit.type != CBORType.Array || crit.size() == 0) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "crit must be a non-empty array",
                ERROR_CODE_INVALID + "CRIT"
            )
        }
        for (label in crit.values) {
            if (!protectedHeader.ContainsKey(label)) {
                throw ValidationException(
                    ERROR_INVALID_FIELD + "crit label $label is not in the protected header",
                    ERROR_CODE_INVALID + "CRIT"
                )
            }
            if (label !in SUPPORTED_HEADER_LABELS) {
                throw ValidationException(
                    ERROR_INVALID_FIELD + "crit label $label is not supported",
                    ERROR_CODE_INVALID + "CRIT"
                )
            }
        }
    }

    private fun validateCwtStructure(claims: CBORObject) {

        if (claims.type != CBORType.Map) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "CWT payload must be a CBOR map",
                ERROR_CODE_INVALID + "CWT_STRUCTURE"
            )
        }
    }


    private fun validateIssuer(claims: CBORObject) {
        val ISS = CBORObject.FromObject(CWT_CLAIM_ISS)

        if (!claims.ContainsKey(ISS)) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "Missing issuer (iss) claim",
                ERROR_CODE_MISSING + "ISS"
            )
        }

        val iss = claims[ISS]
        if (iss.type != CBORType.TextString) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "iss must be a text string",
                ERROR_CODE_INVALID + "ISS"
            )
        }

        try {
            parseFullyQualifiedIssuer(iss.AsString())
        } catch (e: IllegalArgumentException) {
            throw ValidationException(
                ERROR_INVALID_FIELD + (e.message ?: "Invalid issuer (iss)"),
                ERROR_CODE_INVALID + "ISS"
            )
        }
    }

    private fun validateNumericDates(claims: CBORObject) {

        val EXP = CBORObject.FromObject(CWT_CLAIM_EXP)
        val NBF = CBORObject.FromObject(CWT_CLAIM_NBF)
        val IAT = CBORObject.FromObject(CWT_CLAIM_IAT)

        val now = System.currentTimeMillis() / 1000

        val exp = validateNumericDate(claims, EXP, "exp")
        val nbf = validateNumericDate(claims, NBF, "nbf")
        val iat = validateNumericDate(claims, IAT, "iat")

        // Expired Check
        if (exp != null && exp <= now) {
            throw ValidationException(
                ERROR_MESSAGE_VC_EXPIRED + " (exp=$exp, now=$now)",
                ERROR_CODE_VC_EXPIRED
            )
        }

        // Not Before Check
        if (nbf != null && nbf > now) {
            throw ValidationException(
                ERROR_CURRENT_DATE_BEFORE_PROCESSING_DATE + " (nbf=$nbf, now=$now)",
                ERROR_CODE_CURRENT_DATE_BEFORE_PROCESSING_DATE
            )
        }

        // Issued At Check
        if (iat != null && iat > now) {
            throw ValidationException(
                ERROR_INVALID_FIELD + "CWT issued in the future (iat=$iat, now=$now)",
                ERROR_CODE_INVALID + "IAT"
            )
        }
    }



    private fun decodeCose(credential: String): CBORObject {
        val bytes = hexToBytes(credential)
        return CBORObject.DecodeFromBytes(bytes)
    }

    private fun decodeProtectedHeader(coseObj: CBORObject): CBORObject {
        val bytes = coseObj[0].GetByteString()
        return CBORObject.DecodeFromBytes(bytes)
    }

    private fun decodeCwtClaims(coseObj: CBORObject): CBORObject {
        val payloadBytes = coseObj[2].GetByteString()
        return CBORObject.DecodeFromBytes(payloadBytes, CBOREncodeOptions("allowduplicatekeys=false"))
    }

    private fun isValidHex(credential: String): Boolean {
        return credential.length % 2 == 0 &&
                credential.matches(Regex("^[0-9a-fA-F]+$"))
    }

    private companion object {
        val SUPPORTED_HEADER_LABELS =
            setOf(COSE_HEADER_ALG, COSE_HEADER_KID, COSE_HEADER_X5T, COSE_HEADER_X5U).map { CBORObject.FromObject(it) }.toSet()
    }
}