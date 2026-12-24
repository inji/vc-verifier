package io.mosip.vercred.vcverifier.presentationverifier.msomdoc

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.interfaces.ECPublicKey
import co.nstant.`in`.cbor.model.Map as CborMap

/** The device key checks; the rest of the holder proof is tested through PresentationVerifierMsoMdocTest. */
class MsoMdocHolderProofVerifierTest {

    @Test
    fun `P-256 COSE_Key decodes to the same public key`() {
        val keyPair = MsoMdocDeviceResponseTestDataGenerator.newDeviceKeyPair()
        val publicKey = keyPair.public as ECPublicKey

        val decoded = MsoMdocHolderProofVerifier().toPublicKey(MsoMdocDeviceResponseTestDataGenerator.coseKey(publicKey)) as ECPublicKey

        assertEquals(publicKey.w, decoded.w)
    }

    @Test
    fun `COSE_Key off the curve, of another curve or key type is rejected`() {
        val valid = MsoMdocDeviceResponseTestDataGenerator.coseKey(
            MsoMdocDeviceResponseTestDataGenerator.newDeviceKeyPair().public as ECPublicKey
        )
        val offCurve = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(NegativeInteger(-3), ByteString(ByteArray(32) { 1 }))
        }
        val p384 = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(NegativeInteger(-1), UnsignedInteger(2))
        }
        val okp = CborMap().apply {
            valid.keys.forEach { put(it, valid.get(it)) }
            put(UnsignedInteger(1), UnsignedInteger(1))
        }

        listOf(offCurve, p384, okp, null, CborMap()).forEach { key ->
            val exception = assertThrows<ValidationException> { MsoMdocHolderProofVerifier().toPublicKey(key) }
            assertEquals(ERROR_CODE_INVALID_DEVICE_KEY, exception.errorCode)
        }
    }
}
