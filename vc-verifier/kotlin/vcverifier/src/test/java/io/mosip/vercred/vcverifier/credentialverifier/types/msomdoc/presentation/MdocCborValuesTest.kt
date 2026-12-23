package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import co.nstant.`in`.cbor.model.Map as CborMap

class MdocCborValuesTest {

    @Test
    fun `map values keep number and text keys apart`() {
        val map = CborMap().apply {
            put(UnsignedInteger(1), UnicodeString("number"))
            put(UnicodeString("1"), UnicodeString("text"))
        }

        assertEquals(mapOf(1L to "number", "1" to "text"), map.toKotlinValue())
    }

    @Test
    fun `map keys that convert to the same value are rejected`() {
        val map = CborMap().apply {
            put(SimpleValue(SimpleValueType.NULL), UnicodeString("A"))
            put(SimpleValue(SimpleValueType.UNDEFINED), UnicodeString("B"))
        }

        assertThrows<ValidationException> { map.toKotlinValue() }
    }

    @Test
    fun `null and undefined become null but an unassigned simple value is rejected`() {
        assertEquals(null, SimpleValue(SimpleValueType.NULL).toKotlinValue())
        assertEquals(null, SimpleValue(SimpleValueType.UNDEFINED).toKotlinValue())
        assertThrows<ValidationException> { SimpleValue(5).toKotlinValue() }
    }
}
