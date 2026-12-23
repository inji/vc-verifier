package io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc

import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.IETF_BITS_1
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.IETF_BITS_2
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.MAX_STATUS_LIST_BYTES
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_DECOMPRESSION_FAILED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_INDEX_OUT_OF_BOUNDS
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_MALFORMED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_PROFILE_UNSUPPORTED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_VALUE_INVALID
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_VALUE_SUSPENDED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_VALUE_UNUSED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_VALUE_VALID
import io.mosip.vercred.vcverifier.data.MsoMdocCredentialStatus
import io.mosip.vercred.vcverifier.exception.MsoMdocStatusCheckException
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Inflates a Token Status List `lst` (ZLIB+DEFLATE) and reads [bitSize] bits at [idx], LSB first.
 *
 * Decompression is bounded: only the bytes needed for [idx] are kept, and never more than
 * [maxInflatedBytes], so a small zlib bomb cannot expand to an unbounded heap allocation.
 */
class MsoMdocStatusBitReader(
    private val maxInflatedBytes: Int = MAX_STATUS_LIST_BYTES
) {

    fun readStatus(compressedLst: ByteArray, bitSize: Int, idx: Long): MsoMdocCredentialStatus {
        if (bitSize != IETF_BITS_1 && bitSize != IETF_BITS_2) {
            throw MsoMdocStatusCheckException(
                STATUS_PROFILE_UNSUPPORTED,
                "Status list bits=$bitSize is not supported; IETF profile allows 1 or 2"
            )
        }
        if (idx < 0) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_INDEX_OUT_OF_BOUNDS,
                "Status list index $idx is out of bounds"
            )
        }
        val neededBytes = bytesRequiredForIndex(bitSize, idx)
        val inflated = inflate(compressedLst, neededBytes)
        val value = readBits(inflated, bitSize, idx)
        return mapValue(bitSize, value)
    }

    fun inflate(
        compressedLst: ByteArray,
        maxOutputBytes: Int = maxInflatedBytes
    ): ByteArray {
        require(maxOutputBytes > 0) { "maxOutputBytes must be positive" }
        val inflater = Inflater()
        try {
            inflater.setInput(compressedLst)
            val output = ByteArray(maxOutputBytes)
            val buffer = ByteArray(1024)
            var offset = 0
            while (!inflater.finished() && offset < maxOutputBytes) {
                val count = inflater.inflate(buffer)
                if (count > 0) {
                    val toWrite = minOf(count, maxOutputBytes - offset)
                    System.arraycopy(buffer, 0, output, offset, toWrite)
                    offset += toWrite
                } else if (!inflater.finished()) {
                    throw MsoMdocStatusCheckException(
                        STATUS_LIST_DECOMPRESSION_FAILED,
                        "ZLIB inflate of status list lst failed"
                    )
                }
            }
            return if (offset == maxOutputBytes) output else output.copyOf(offset)
        } catch (exception: MsoMdocStatusCheckException) {
            throw exception
        } catch (exception: DataFormatException) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_DECOMPRESSION_FAILED,
                "ZLIB inflate of status list lst failed: ${exception.message}"
            )
        } catch (exception: OutOfMemoryError) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_DECOMPRESSION_FAILED,
                "ZLIB inflate of status list lst exceeded available memory"
            )
        } catch (exception: Exception) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_DECOMPRESSION_FAILED,
                "ZLIB inflate of status list lst failed: ${exception.message}"
            )
        } finally {
            inflater.end()
        }
    }

    fun readBits(inflated: ByteArray, bitSize: Int, idx: Long): Int {
        val bitIndex = idx * bitSize
        val lastBitIndex = bitIndex + bitSize - 1
        if (lastBitIndex < 0 || lastBitIndex / 8 >= inflated.size) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_INDEX_OUT_OF_BOUNDS,
                "Status list index $idx is out of bounds"
            )
        }
        var value = 0
        for (i in 0 until bitSize) {
            val absoluteBit = bitIndex + i
            val byteIndex = (absoluteBit / 8).toInt()
            val bitOffset = (absoluteBit % 8).toInt()
            val bit = (inflated[byteIndex].toInt() shr bitOffset) and 1
            value = value or (bit shl i)
        }
        return value
    }

    private fun bytesRequiredForIndex(bitSize: Int, idx: Long): Int {
        val lastBitIndex = try {
            Math.addExact(Math.multiplyExact(idx, bitSize.toLong()), (bitSize - 1).toLong())
        } catch (_: ArithmeticException) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_INDEX_OUT_OF_BOUNDS,
                "Status list index $idx is out of bounds"
            )
        }
        val neededBytes = lastBitIndex / 8 + 1
        if (neededBytes > maxInflatedBytes) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_INDEX_OUT_OF_BOUNDS,
                "Status list index $idx is out of bounds"
            )
        }
        return neededBytes.toInt()
    }

    private fun mapValue(bitSize: Int, value: Int): MsoMdocCredentialStatus {
        if (bitSize == IETF_BITS_2 && value == STATUS_VALUE_UNUSED) {
            throw MsoMdocStatusCheckException(
                STATUS_LIST_MALFORMED,
                "Unused status list value 3 is not a valid IETF status"
            )
        }
        return when (value) {
            STATUS_VALUE_VALID -> MsoMdocCredentialStatus.VALID
            STATUS_VALUE_INVALID -> MsoMdocCredentialStatus.INVALID
            STATUS_VALUE_SUSPENDED -> {
                if (bitSize == IETF_BITS_1) {
                    throw MsoMdocStatusCheckException(
                        STATUS_LIST_MALFORMED,
                        "Status value $value is not valid for bits=1"
                    )
                }
                MsoMdocCredentialStatus.SUSPENDED
            }
            else -> throw MsoMdocStatusCheckException(
                STATUS_LIST_MALFORMED,
                "Unsupported status list value $value for bits=$bitSize"
            )
        }
    }
}
