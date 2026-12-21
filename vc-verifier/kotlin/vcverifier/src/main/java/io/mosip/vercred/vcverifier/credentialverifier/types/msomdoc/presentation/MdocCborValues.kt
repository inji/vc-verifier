package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.AbstractFloat
import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.DoublePrecisionFloat
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.Number
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_ELEMENT_VALUE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_ELEMENT_VALUE
import io.mosip.vercred.vcverifier.exception.ValidationException

/** The value of a CBOR integer, or null for any other type or when it does not fit a Long. */
internal fun DataItem?.toLongOrNull(): Long? =
    (this as? Number)?.value?.takeIf { it.bitLength() < Long.SIZE_BITS }?.toLong()

/**
 * Converts a CBOR data element value to plain Kotlin types for the verification result:
 * text (including tag-0 / tag-1004 dates) → String, integers → Long (or BigInteger when larger),
 * bstr → ByteArray, true/false → Boolean, null/undefined → null, floats → Double,
 * arrays → List, maps → Map whose keys are converted the same way (so 1 and "1" stay apart).
 * Any other CBOR type (e.g. an unassigned simple value), or two map keys that convert to the same
 * value, throws [ValidationException].
 */
internal fun DataItem.toKotlinValue(): Any? = when (this) {
    is UnicodeString -> string
    is ByteString -> bytes
    is Number -> toLongOrNull() ?: value
    is SimpleValue -> when (simpleValueType) {
        SimpleValueType.TRUE -> true
        SimpleValueType.FALSE -> false
        SimpleValueType.NULL, SimpleValueType.UNDEFINED -> null
        else -> throw unsupportedElementValue()
    }
    is DoublePrecisionFloat -> value
    is AbstractFloat -> value.toDouble()
    is Array -> dataItems.map { it.toKotlinValue() }
    is Map -> linkedMapOf<Any?, Any?>().also { result ->
        keys.forEach { key ->
            val convertedKey = key.toKotlinValue()
            // Two keys that convert alike (e.g. null and undefined) would otherwise lose an entry.
            if (result.containsKey(convertedKey)) throw unsupportedElementValue()
            result[convertedKey] = get(key).toKotlinValue()
        }
    }
    else -> throw unsupportedElementValue()
}

private fun unsupportedElementValue() =
    ValidationException(ERROR_MESSAGE_UNSUPPORTED_ELEMENT_VALUE, ERROR_CODE_UNSUPPORTED_ELEMENT_VALUE)
