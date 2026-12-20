package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.AbstractFloat
import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.DoublePrecisionFloat
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.Number
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.spec.ECNamedCurveSpec
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

// RFC 9052 / RFC 9053 COSE_Key labels and values.
private const val COSE_KEY_KTY = 1L
private const val COSE_KEY_EC2_CRV = -1L
private const val COSE_KEY_EC2_X = -2L
private const val COSE_KEY_EC2_Y = -3L
private const val COSE_KTY_EC2 = 2L
private const val COSE_CRV_P256 = 1L
private const val P256_COORDINATE_BYTES = 32
private const val SECP256R1 = "secp256r1"
private const val UNCOMPRESSED_POINT_PREFIX: Byte = 0x04

/**
 * Decodes the MSO `deviceKeyInfo.deviceKey` (a COSE_Key) into a [PublicKey].
 *
 * Only EC2 P-256 with explicit x and y coordinates is accepted: the holder proof is checked with
 * ES256 only, matching the issuer-side algorithm support. The point must lie on the curve.
 */
internal object MdocDeviceKey {

    fun toPublicKey(coseKey: DataItem?): PublicKey {
        try {
            val key = coseKey as? Map ?: throw invalidDeviceKey()
            if (key.intValue(COSE_KEY_KTY) != COSE_KTY_EC2 || key.intValue(COSE_KEY_EC2_CRV) != COSE_CRV_P256) {
                throw invalidDeviceKey()
            }
            val x = (key.get(cborInt(COSE_KEY_EC2_X)) as? ByteString)?.bytes
            val y = (key.get(cborInt(COSE_KEY_EC2_Y)) as? ByteString)?.bytes
            if (x == null || y == null || x.size != P256_COORDINATE_BYTES || y.size != P256_COORDINATE_BYTES) {
                throw invalidDeviceKey()
            }
            val params = ECNamedCurveTable.getParameterSpec(SECP256R1)
            // decodePoint rejects a point that is not on the curve.
            val point = params.curve.decodePoint(byteArrayOf(UNCOMPRESSED_POINT_PREFIX) + x + y)
            val spec = ECNamedCurveSpec(SECP256R1, params.curve, params.g, params.n, params.h)
            val ecPoint = ECPoint(point.affineXCoord.toBigInteger(), point.affineYCoord.toBigInteger())
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ecPoint, spec))
        } catch (exception: ValidationException) {
            throw exception
        } catch (exception: Exception) {
            throw invalidDeviceKey()
        }
    }

    private fun Map.intValue(label: Long): Long? =
        (get(cborInt(label)) as? Number)?.value?.takeIf { it.bitLength() < Long.SIZE_BITS }?.toLong()

    private fun invalidDeviceKey() =
        ValidationException(ERROR_MESSAGE_INVALID_DEVICE_KEY, ERROR_CODE_INVALID_DEVICE_KEY)
}

internal fun cborInt(value: Long): DataItem =
    if (value < 0) NegativeInteger(value) else UnsignedInteger(value)

/**
 * Converts a CBOR data element value to plain Kotlin types for the verification result:
 * text (including tag-0 / tag-1004 dates) → String, integers → Long (or BigInteger when larger),
 * bstr → ByteArray, true/false → Boolean, null/undefined → null, floats → Double,
 * arrays → List, maps → Map keyed by the key's text.
 */
internal fun DataItem.toKotlinValue(): Any? = when (this) {
    is UnicodeString -> string
    is ByteString -> bytes
    is Number -> value.takeIf { it.bitLength() < Long.SIZE_BITS }?.toLong() ?: value
    is SimpleValue -> when (simpleValueType) {
        SimpleValueType.TRUE -> true
        SimpleValueType.FALSE -> false
        else -> null
    }
    is DoublePrecisionFloat -> value
    is AbstractFloat -> value.toDouble()
    is Array -> dataItems.map { it.toKotlinValue() }
    is Map -> keys.associate { key -> keyText(key) to get(key).toKotlinValue() }
    else -> toString()
}

private fun keyText(key: DataItem): String = when (key) {
    is UnicodeString -> key.string
    is Number -> key.value.toString()
    else -> key.toString()
}
