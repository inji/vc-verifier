package io.mosip.vercred.vcverifier.credentialverifier.validator

import com.upokecenter.cbor.CBORObject
import io.ipfs.multibase.Base16.bytesToHex
import io.mosip.vercred.vcverifier.CredentialsVerifier
import io.mosip.vercred.vcverifier.constants.CredentialFormat.CWT_VC
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_SIGN1_TAG
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_TAG
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants
import io.mosip.vercred.vcverifier.utils.CwtKeyHeaders
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*


class CwtValidatorTest {

    @BeforeEach
    fun setup() {
    }

    private val validator = CwtValidator()

    private fun createCoseHex(
        protected: CBORObject = CBORObject.NewMap().apply { Add(1, -7) },
        unprotected: CBORObject = CBORObject.NewMap(),
        payload: CBORObject = CBORObject.NewMap(),
        signature: ByteArray = ByteArray(32)
    ): String {
        val coseArray = CBORObject.NewArray().apply {
            Add(protected.EncodeToBytes())
            Add(unprotected)
            Add(payload.EncodeToBytes())
            Add(signature)
        }
        return bytesToHex(coseArray.EncodeToBytes())
    }

    private fun cborMapWithDuplicateKey(
        key: Int,
        firstValue: CBORObject,
        secondValue: CBORObject
    ): ByteArray {
        // CBOR map with 2 pairs, same key repeated
        val map = CBORObject.NewArray().apply {
            Add(key)
            Add(firstValue)
            Add(key)
            Add(secondValue)
        }

        // Encode as a CBOR map manually
        return CBORObject.NewMap().apply {
            // placeholder, replaced below
        }.let {
            // Major type 5 (map), length 2
            byteArrayOf(0xA2.toByte()) +
                    map[0].EncodeToBytes() +
                    map[1].EncodeToBytes() +
                    map[2].EncodeToBytes() +
                    map[3].EncodeToBytes()
        }
    }


    @Test
    fun `test - duplicate CWT claim keys should fail`() {

        val duplicateClaimsBytes = cborMapWithDuplicateKey(
            key = 4, // exp
            firstValue = CBORObject.FromObject(9999999999L),
            secondValue = CBORObject.FromObject(8888888888L)
        )

        val coseArray = CBORObject.NewArray().apply {
            Add(CBORObject.NewMap().apply { Add(1, -7) }.EncodeToBytes())
            Add(CBORObject.NewMap())
            Add(duplicateClaimsBytes)
            Add(ByteArray(32))
        }

        val hex = coseArray.EncodeToBytes().joinToString("") { "%02x".format(it) }

        val result = validator.validate(hex)

        assertEquals(
            CredentialValidatorConstants.ERROR_CODE_GENERIC,
            result.validationErrorCode
        )
        assertTrue(
            result.validationMessage.contains("Duplicate"),
            "Expected duplicate key decoding failure"
        )

        val signedCwt = CBORObject.FromObjectAndTag(CBORObject.FromObjectAndTag(coseArray, COSE_SIGN1_TAG), CWT_TAG)
        val verification = CredentialsVerifier().verify(bytesToHex(signedCwt.EncodeToBytes()), CWT_VC)
        assertFalse(verification.verificationStatus)
        assertEquals(result.validationErrorCode, verification.verificationErrorCode)
        assertTrue(verification.verificationMessage.contains("Duplicate"))
    }


    @Test
    fun `validate - empty string should fail`() {
        val result = validator.validate("")
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "EMPTY", result.validationErrorCode)
        assertEquals(CredentialValidatorConstants.ERROR_MESSAGE_EMPTY_VC_CWT, result.validationMessage)
    }

    @Test
    fun `test - invalid hex string characters`() {
        val result = validator.validate("NOT_HEX_123")
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "HEX", result.validationErrorCode)
        assertEquals(CredentialValidatorConstants.ERROR_MESSAGE_INVALID_HEX_VC_CWT, result.validationMessage)
    }

    @Test
    fun `test - COSE not an array`() {
        val invalidCose = CBORObject.FromObject("This is just a string").EncodeToBytes()
        val result = validator.validate(invalidCose.joinToString("") { "%02x".format(it) })
        assertTrue(result.validationErrorCode.contains("COSE_STRUCTURE"))
    }

    @Test
    fun `test - alg is not an integer`() {
        val badHeader = CBORObject.NewMap().apply { Add(1, "ES256") }
        val hex = createCoseHex(protected = badHeader)
        val result = validator.validate(hex)
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "ALG", result.validationErrorCode)
    }

    @Test
    fun `test - payload index is not a byte string`() {
        val coseArray = CBORObject.NewArray().apply {
            Add(CBORObject.NewMap().EncodeToBytes())
            Add(CBORObject.NewMap())
            Add(CBORObject.NewMap())
            Add(ByteArray(32))
        }
        val hex = coseArray.EncodeToBytes().joinToString("") { "%02x".format(it) }
        val result = validator.validate(hex)
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "PAYLOAD", result.validationErrorCode)
    }

    @Test
    fun `test - protected header missing alg`() {
        val hex = createCoseHex(protected = CBORObject.NewMap())
        val result = validator.validate(hex)
        assertEquals(CredentialValidatorConstants.ERROR_CODE_MISSING + "ALG", result.validationErrorCode)
        assertTrue(result.validationMessage.contains("Missing alg"))
    }

    @Test
    fun `test - COSE array size is not 4`() {
        val badArray = CBORObject.NewArray().apply { Add(1); Add(2); Add(3) }
        val hex = badArray.EncodeToBytes().joinToString("") { "%02x".format(it) }
        val result = validator.validate(hex)
        assertTrue(result.validationMessage.contains("exactly 4 elements"))
    }

    @Test
    fun `test - VC is expired`() {
        val past = (System.currentTimeMillis() / 1000) - 500
        val claims = CBORObject.NewMap().apply { Add(1, "https://mosip.io"); Add(4, past) } // 1: iss, 4: exp
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals(CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED, result.validationErrorCode)
    }

    @Test
    fun `test - nbf is in future`() {
        val future = (System.currentTimeMillis() / 1000) + 1000
        val claims = CBORObject.NewMap().apply { Add(1, "https://mosip.io"); Add(5, future) } // 1: iss, 5: nbf
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals(CredentialValidatorConstants.ERROR_CODE_CURRENT_DATE_BEFORE_PROCESSING_DATE, result.validationErrorCode)
    }

    @Test
    fun `test - iat is in future`() {
        val future = (System.currentTimeMillis() / 1000) + 1000
        val claims = CBORObject.NewMap().apply { Add(1, "https://mosip.io"); Add(6, future) } // 1: iss, 6: iat
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "IAT", result.validationErrorCode)
    }

    @Test
    fun `test - missing iss claim`() {
        val claims = CBORObject.NewMap().apply { Add(4, (System.currentTimeMillis() / 1000) + 3600) }
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals(CredentialValidatorConstants.ERROR_CODE_MISSING + "ISS", result.validationErrorCode)
    }

    @Test
    fun `test - bare non-URI iss is rejected`() {
        val claims = CBORObject.NewMap().apply {
            Add(1, "mosip-issuer")
            Add(4, (System.currentTimeMillis() / 1000) + 3600)
        }
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "ISS", result.validationErrorCode)
    }

    @Test
    fun `test - did iss is accepted`() {
        val claims = CBORObject.NewMap().apply {
            Add(1, "did:web:mosip.io")
            Add(4, (System.currentTimeMillis() / 1000) + 3600)
        }
        val result = validator.validate(createCoseHex(payload = claims))
        assertEquals("", result.validationErrorCode)
    }

    @Test
    fun `validate - should return success when all structure headers and dates are valid`() {

        val now = System.currentTimeMillis() / 1000
        val expiration = now + 3600
        val notBefore = now - 60
        val issuedAt = now - 120


        val claimsMap = CBORObject.NewMap().apply {
            Add(4, expiration)
            Add(5, notBefore)
            Add(6, issuedAt)
            Add(1, "https://mosip-issuer.mosip.io")
        }


        val protectedHeaderMap = CBORObject.NewMap().apply {
            Add(1, -7)
        }


        val coseArray = CBORObject.NewArray().apply {
            Add(protectedHeaderMap.EncodeToBytes())
            Add(CBORObject.NewMap())
            Add(claimsMap.EncodeToBytes())
            Add(byteArrayOf(1, 2, 3, 4))
        }

        val validHex = coseArray.EncodeToBytes().joinToString("") { "%02x".format(it) }

        val result = validator.validate(validHex)

        assertEquals("", result.validationErrorCode, "Error code should be empty on success")
        assertEquals("", result.validationMessage, "Message should be empty on success")
    }

    private val issuerOnlyPayload = CBORObject.NewMap().apply { Add(1, "https://mosip.io") }

    @Test
    fun `rejects malformed issuer values and accepts uppercase HTTPS`() {
        for (issuer in listOf(123, "mosip.io", "https://", "did:")) {
            val payload = CBORObject.NewMap().apply { Add(1, issuer) }
            val result = validator.validate(createCoseHex(payload = payload))
            assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "ISS", result.validationErrorCode)
        }
        val uppercaseHttps = CBORObject.NewMap().apply { Add(1, "HTTPS://mosip.io") }
        assertEquals("", validator.validate(createCoseHex(payload = uppercaseHttps)).validationErrorCode)
    }

    @Test
    fun `rejects expiration at the current second and a five minute clock skew`() {
        val now = System.currentTimeMillis() / 1000
        val cases = listOf(
            Triple(4, now, CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED),
            Triple(4, now - 300, CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED),
            Triple(5, now + 300, CredentialValidatorConstants.ERROR_CODE_CURRENT_DATE_BEFORE_PROCESSING_DATE),
            Triple(6, now + 300, CredentialValidatorConstants.ERROR_CODE_INVALID + "IAT"),
        )
        for ((claim, time, code) in cases) {
            val payload = CBORObject.NewMap().apply { Add(1, "https://mosip.io"); Add(claim, time) }
            assertEquals(code, validator.validate(createCoseHex(payload = payload)).validationErrorCode)
        }
    }

    private fun protectedWithX5t(): CBORObject = CBORObject.NewMap().apply {
        Add(1, -7)
        Add(34, CBORObject.NewArray().apply { Add(-16); Add(ByteArray(32)) })
    }

    private fun unprotectedWithX5u(): CBORObject = CBORObject.NewMap().apply { Add(35, "https://mosip.io/cert.der") }

    private fun assertKeyHeaderRejected(message: String, protected: CBORObject, unprotected: CBORObject = CBORObject.NewMap()) {
        val result = validator.validate(createCoseHex(protected = protected, unprotected = unprotected, payload = issuerOnlyPayload))

        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "KEY_HEADERS", result.validationErrorCode)
        assertTrue(result.validationMessage.contains(message), result.validationMessage)
    }

    @Test
    fun `x5chain in the protected header should fail`() {
        assertKeyHeaderRejected(
            CwtKeyHeaders.EMBEDDED_CERTIFICATE_UNSUPPORTED,
            CBORObject.NewMap().apply { Add(1, -7); Add(33, ByteArray(8)) }
        )
    }

    @Test
    fun `x5chain in the unprotected header should fail`() {
        assertKeyHeaderRejected(
            CwtKeyHeaders.EMBEDDED_CERTIFICATE_UNSUPPORTED,
            CBORObject.NewMap().apply { Add(1, -7) },
            CBORObject.NewMap().apply { Add(33, ByteArray(8)) }
        )
    }

    @Test
    fun `x5bag in the protected header should fail`() {
        assertKeyHeaderRejected(
            CwtKeyHeaders.EMBEDDED_CERTIFICATE_UNSUPPORTED,
            CBORObject.NewMap().apply { Add(1, -7); Add(32, ByteArray(8)) }
        )
    }

    @Test
    fun `x5bag in the unprotected header should fail`() {
        assertKeyHeaderRejected(
            CwtKeyHeaders.EMBEDDED_CERTIFICATE_UNSUPPORTED,
            CBORObject.NewMap().apply { Add(1, -7) },
            CBORObject.NewMap().apply { Add(32, ByteArray(8)) }
        )
    }

    @Test
    fun `x5t without x5u should fail`() {
        assertKeyHeaderRejected(CwtKeyHeaders.X5T_WITHOUT_X5U_UNSUPPORTED, protectedWithX5t())
    }

    @Test
    fun `x5u without a protected x5t should fail`() {
        assertKeyHeaderRejected(
            CwtKeyHeaders.X5U_REQUIRES_PROTECTED_X5T,
            CBORObject.NewMap().apply { Add(1, -7) },
            unprotectedWithX5u()
        )
    }

    @Test
    fun `x5u with an x5t only in the unprotected header should fail`() {
        val unprotected = unprotectedWithX5u().apply { Add(34, CBORObject.NewArray().apply { Add(-16); Add(ByteArray(32)) }) }

        assertKeyHeaderRejected(CwtKeyHeaders.X5U_REQUIRES_PROTECTED_X5T, CBORObject.NewMap().apply { Add(1, -7) }, unprotected)
    }

    @Test
    fun `x5u in either header with a protected x5t should pass`() {
        val protectedWithBoth = protectedWithX5t().apply { Add(35, "https://mosip.io/cert.der") }

        assertEquals("", validator.validate(createCoseHex(protected = protectedWithBoth, payload = issuerOnlyPayload)).validationErrorCode)
        assertEquals("", validator.validate(createCoseHex(protected = protectedWithX5t(), unprotected = unprotectedWithX5u(), payload = issuerOnlyPayload)).validationErrorCode)
    }

    @Test
    fun `crit naming a header label the verifier does not process should fail`() {
        val protected = protectedWithX5t().apply { Add(2, CBORObject.NewArray().apply { Add(-70000) }); Add(-70000, 1) }

        val result = validator.validate(createCoseHex(protected = protected, unprotected = unprotectedWithX5u(), payload = issuerOnlyPayload))

        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "CRIT", result.validationErrorCode)
    }

    @Test
    fun `crit naming a label missing from the protected header should fail`() {
        val protected = protectedWithX5t().apply { Add(2, CBORObject.NewArray().apply { Add(35) }) }

        val result = validator.validate(createCoseHex(protected = protected, unprotected = unprotectedWithX5u(), payload = issuerOnlyPayload))

        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "CRIT", result.validationErrorCode)
    }

    @Test
    fun `crit in the unprotected header should fail`() {
        val unprotected = unprotectedWithX5u().apply { Add(2, CBORObject.NewArray().apply { Add(34) }) }

        val result = validator.validate(createCoseHex(protected = protectedWithX5t(), unprotected = unprotected, payload = issuerOnlyPayload))

        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "CRIT", result.validationErrorCode)
    }

    @Test
    fun `empty crit should fail`() {
        val protected = protectedWithX5t().apply { Add(2, CBORObject.NewArray()) }

        val result = validator.validate(createCoseHex(protected = protected, unprotected = unprotectedWithX5u(), payload = issuerOnlyPayload))

        assertEquals(CredentialValidatorConstants.ERROR_CODE_INVALID + "CRIT", result.validationErrorCode)
    }

    @Test
    fun `crit naming x5t that is present in the protected header should pass`() {
        val protected = protectedWithX5t().apply { Add(2, CBORObject.NewArray().apply { Add(34) }) }

        val result = validator.validate(createCoseHex(protected = protected, unprotected = unprotectedWithX5u(), payload = issuerOnlyPayload))

        assertEquals("", result.validationErrorCode)
    }
}