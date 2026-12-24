package io.mosip.vercred.vcverifier.utils

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborException
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder.MAX_NESTING_DEPTH
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import co.nstant.`in`.cbor.model.Array as CborArray

internal class BoundedCborDecoderTest {

    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun nestedArrays(depth: Int) = ByteArray(depth) { 0x81.toByte() } + 0x00

    @ParameterizedTest
    @ValueSource(
        strings = [
            "", // no items
            "00", "1903e8", "3863", // integers
            "43010203", "6161", // strings
            "80", "83010203", "a0", "a2616101616202", // arrays and maps
            "9f0102ff", "bf616101ff", "5f41014102ff", "7f61616162ff", // indefinite length
            "c074323032362d31312d31365430303a30303a30305a", // tagged date
            "f5", "f6", "f93c00", "fb3ff199999999999a", // simple values and floats
            "0001", // two items
        ]
    )
    fun `well-formed CBOR decodes exactly as cbor-java decodes it`(value: String) {
        assertEquals(CborDecoder.decode(hex(value)), BoundedCborDecoder.decode(hex(value)))
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "9a7fffffff", // array(2^31 - 1)
            "9bffffffffffffffff", // array(2^64 - 1)
            "ba7fffffff", // map(2^31 - 1)
            "bb7fffffffffffffff", // map(2^63 - 1)
            "5a7fffffff", "7bffffffffffffffff", // byte and text strings
            "820181", // inner array has no content
            "a161", // truncated key
            "19", // truncated argument
            "9f01", // indefinite array without break
            "ff", "81ff", // stray break
            "1c", "1f", "df", // reserved
        ]
    )
    fun `a length beyond the data or malformed structure is rejected`(value: String) {
        assertThrows(CborException::class.java) { BoundedCborDecoder.decode(hex(value)) }
    }

    @Test
    fun `nesting is accepted up to the limit and rejected above it`() {
        assertEquals(1, BoundedCborDecoder.decode(nestedArrays(MAX_NESTING_DEPTH)).size)

        assertThrows(CborException::class.java) { BoundedCborDecoder.decode(nestedArrays(MAX_NESTING_DEPTH + 1)) }
    }

    @ParameterizedTest
    @ValueSource(ints = [0x81, 0x9f, 0xbf, 0xc1, 0x5f])
    fun `deep nesting of any container or tag is rejected`(initialByte: Int) {
        assertThrows(CborException::class.java) {
            BoundedCborDecoder.decode(ByteArray(200_000) { initialByte.toByte() })
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["f4", "f5", "f6", "f7"])
    fun `a tagged simple value keeps its tag without changing later ones`(simpleValue: String) {
        val tagged = BoundedCborDecoder.decode(hex("81c0$simpleValue")).single() as CborArray

        assertEquals(0L, tagged.dataItems.single().tag.value)
        assertFalse(BoundedCborDecoder.decode(hex(simpleValue)).single().hasTag())
        assertFalse(CborDecoder.decode(hex(simpleValue)).single().hasTag())
    }

    @Test
    fun `siblings do not count as nesting`() {
        val manyEmptyArrays = hex("9901f4") + ByteArray(500) { 0x80.toByte() }

        assertEquals(1, BoundedCborDecoder.decode(manyEmptyArrays).size)
    }
}
