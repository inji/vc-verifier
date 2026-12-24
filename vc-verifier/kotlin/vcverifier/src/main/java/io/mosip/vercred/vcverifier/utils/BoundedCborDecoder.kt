package io.mosip.vercred.vcverifier.utils

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborException
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.SimpleValue
import java.io.ByteArrayInputStream

/**
 * Decodes untrusted CBOR with cbor-java, after checking that doing so is safe.
 *
 * cbor-java allocates arrays from the declared length and recurses once per nesting level, so a few
 * hostile bytes end in an OutOfMemoryError or StackOverflowError, which `catch (Exception)` does not
 * stop. The check walks the bytes without recursion and throws [CborException] instead.
 *
 * Use this in place of [CborDecoder] for anything received from a wallet, holder or issuer. A byte
 * string that holds more CBOR (tag 24) is checked when it is itself decoded.
 */
internal object BoundedCborDecoder {

    /** Arrays, maps, tags and indefinite-length strings each count as one level. */
    const val MAX_NESTING_DEPTH = 64

    private const val INDEFINITE = -1L
    private const val BREAK = 0xff

    /** @param rejectDuplicateKeys fails on a repeated map key instead of keeping the last value. */
    @Throws(CborException::class)
    fun decode(bytes: ByteArray, rejectDuplicateKeys: Boolean = false): List<DataItem> {
        requireSafeStructure(bytes)
        return IsolatingDecoder(bytes).apply { isRejectDuplicateKeys = rejectDuplicateKeys }.decode()
    }

    /**
     * cbor-java returns the shared [SimpleValue] constants and sets a decoded tag on them, so a tagged
     * null would change every later null in the process. Copies are tagged instead.
     */
    private class IsolatingDecoder(bytes: ByteArray) : CborDecoder(ByteArrayInputStream(bytes)) {
        override fun decodeNext(): DataItem? {
            val item = super.decodeNext()
            val isShared = item === SimpleValue.NULL || item === SimpleValue.UNDEFINED ||
                item === SimpleValue.TRUE || item === SimpleValue.FALSE
            return if (isShared) SimpleValue((item as SimpleValue).simpleValueType) else item
        }
    }

    private fun requireSafeStructure(bytes: ByteArray) {
        // Items still expected in each open container, or INDEFINITE.
        val expected = LongArray(MAX_NESTING_DEPTH)
        var depth = 0
        var position = 0

        while (true) {
            while (depth > 0 && expected[depth - 1] == 0L) depth--
            if (position >= bytes.size) {
                if (depth > 0) throw CborException("Unexpected end of CBOR data")
                return
            }

            val initial = bytes[position++].toInt() and 0xff
            if (initial == BREAK) {
                if (depth == 0 || expected[depth - 1] != INDEFINITE) throw CborException("Unexpected CBOR break")
                depth--
                continue
            }
            if (depth > 0 && expected[depth - 1] != INDEFINITE) expected[depth - 1]--

            val major = initial ushr 5
            val additional = initial and 0x1f
            val children: Long
            if (additional == 31) {
                if (major !in 2..5) throw CborException("Invalid CBOR indefinite length")
                children = INDEFINITE
            } else {
                val argumentBytes = when (additional) {
                    in 0..23 -> 0
                    in 24..27 -> 1 shl (additional - 24)
                    else -> throw CborException("Reserved CBOR additional information")
                }
                if (argumentBytes > bytes.size - position) throw CborException("Unexpected end of CBOR data")
                var argument = if (argumentBytes == 0) additional.toLong() else 0L
                repeat(argumentBytes) {
                    argument = (argument shl 8) or (bytes[position++].toLong() and 0xff)
                }

                val remaining = (bytes.size - position).toLong()
                children = when (major) {
                    2, 3 -> {
                        requireLength(argument, remaining)
                        position += argument.toInt()
                        0
                    }
                    // Every item takes at least one byte, and a map entry is two items.
                    4 -> argument.also { requireLength(it, remaining) }
                    5 -> argument.also { requireLength(it, remaining / 2) } * 2
                    6 -> 1
                    else -> 0
                }
            }

            if (children != 0L) {
                if (depth == MAX_NESTING_DEPTH) throw CborException("CBOR nested structure too deep")
                expected[depth++] = children
            }
        }
    }

    /** A negative [length] is an unsigned 64-bit value above Long.MAX_VALUE. */
    private fun requireLength(length: Long, available: Long) {
        if (length < 0 || length > available) throw CborException("CBOR length exceeds the available data")
    }
}
