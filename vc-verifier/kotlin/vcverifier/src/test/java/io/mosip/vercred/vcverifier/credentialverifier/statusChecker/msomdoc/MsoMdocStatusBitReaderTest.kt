package io.mosip.vercred.vcverifier.credentialverifier.statusChecker.msomdoc

import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_DECOMPRESSION_FAILED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_INDEX_OUT_OF_BOUNDS
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_LIST_MALFORMED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_PROFILE_UNSUPPORTED
import io.mosip.vercred.vcverifier.data.MsoMdocCredentialStatus
import io.mosip.vercred.vcverifier.exception.MsoMdocStatusCheckException
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocStatusListFixtures
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class MsoMdocStatusBitReaderTest {

    private val reader = MsoMdocStatusBitReader()

    @Test
    fun `bits 1 value 0 is VALID`() {
        assertEquals(MsoMdocCredentialStatus.VALID, read(1, intArrayOf(0)))
    }

    @Test
    fun `bits 1 value 1 is INVALID`() {
        assertEquals(MsoMdocCredentialStatus.INVALID, read(1, intArrayOf(1)))
    }

    @Test
    fun `bits 2 value 0 is VALID`() {
        assertEquals(MsoMdocCredentialStatus.VALID, read(2, intArrayOf(0)))
    }

    @Test
    fun `bits 2 value 1 is INVALID`() {
        assertEquals(MsoMdocCredentialStatus.INVALID, read(2, intArrayOf(1)))
    }

    @Test
    fun `bits 2 value 2 is SUSPENDED`() {
        assertEquals(MsoMdocCredentialStatus.SUSPENDED, read(2, intArrayOf(2)))
    }

    @Test
    fun `bits 2 value 3 is malformed and not VALID`() {
        val exception = assertThrows(MsoMdocStatusCheckException::class.java) {
            read(2, intArrayOf(3))
        }
        assertEquals(STATUS_LIST_MALFORMED, exception.errorCode)
    }

    @Test
    fun `bits 4 is unsupported`() {
        val exception = assertThrows(MsoMdocStatusCheckException::class.java) {
            read(4, intArrayOf(0))
        }
        assertEquals(STATUS_PROFILE_UNSUPPORTED, exception.errorCode)
    }

    @Test
    fun `bits 1 index 4 within a byte is INVALID`() {
        // 0xF0 = 11110000b; LSB-first so idx 0-3 are 0, idx 4-7 are 1.
        assertEquals(MsoMdocCredentialStatus.INVALID, readLiteral(1, 4, 0xF0.toByte()))
    }

    @Test
    fun `bits 1 index 8 across a byte is INVALID`() {
        // Byte 0 all 0; byte 1 = 00000001b so idx 8 is 1.
        assertEquals(MsoMdocCredentialStatus.INVALID, readLiteral(1, 8, 0x00, 0x01))
    }

    @Test
    fun `bits 2 index 2 within a byte is SUSPENDED`() {
        // 0x24 = 00100100b: idx 0=0, idx 1=1, idx 2=2, idx 3=0.
        assertEquals(MsoMdocCredentialStatus.SUSPENDED, readLiteral(2, 2, 0x24))
    }

    @Test
    fun `bits 2 index 4 across a byte is INVALID`() {
        // Byte 0 all 0 (idx 0-3); byte 1 = 00000001b so idx 4 is 1.
        assertEquals(MsoMdocCredentialStatus.INVALID, readLiteral(2, 4, 0x00, 0x01))
    }

    @Test
    fun `index past inflated bits is out of bounds`() {
        val exception = assertThrows(MsoMdocStatusCheckException::class.java) {
            reader.readStatus(MsoMdocStatusListFixtures.zlibCompress(ByteArray(0)), 1, 0)
        }
        assertEquals(STATUS_LIST_INDEX_OUT_OF_BOUNDS, exception.errorCode)
    }

    @Test
    fun `garbage lst fails decompression`() {
        val exception = assertThrows(MsoMdocStatusCheckException::class.java) {
            reader.readStatus(byteArrayOf(0x00, 0x01, 0x02), 1, 0)
        }
        assertEquals(STATUS_LIST_DECOMPRESSION_FAILED, exception.errorCode)
    }

    @Test
    fun `inflate stops at maxOutputBytes and does not retain the full stream`() {
        val compressed = MsoMdocStatusListFixtures.zlibCompress(ByteArray(100) { 0xFF.toByte() })
        val inflated = reader.inflate(compressed, maxOutputBytes = 8)
        assertEquals(8, inflated.size)
        assertEquals(0xFF.toByte(), inflated[0])
    }

    @Test
    fun `index zero does not require inflating the entire list`() {
        val compressed = MsoMdocStatusListFixtures.zlibCompress(ByteArray(64) { 0 })
        val limitedReader = MsoMdocStatusBitReader(maxInflatedBytes = 16)
        assertEquals(MsoMdocCredentialStatus.VALID, limitedReader.readStatus(compressed, 1, 0))
    }

    @Test
    fun `index that would require more than max inflated bytes is out of bounds`() {
        val limitedReader = MsoMdocStatusBitReader(maxInflatedBytes = 8)
        val exception = assertThrows(MsoMdocStatusCheckException::class.java) {
            limitedReader.readStatus(MsoMdocStatusListFixtures.zlibCompress(ByteArray(8)), 1, 64)
        }
        assertEquals(STATUS_LIST_INDEX_OUT_OF_BOUNDS, exception.errorCode)
    }

    private fun read(bits: Int, values: IntArray): MsoMdocCredentialStatus {
        val compressed = MsoMdocStatusListFixtures.zlibCompress(MsoMdocStatusListFixtures.packBits(bits, values))
        return reader.readStatus(compressed, bits, 0)
    }

    private fun readLiteral(bitSize: Int, idx: Long, vararg bytes: Byte): MsoMdocCredentialStatus {
        return reader.readStatus(MsoMdocStatusListFixtures.zlibCompress(bytes), bitSize, idx)
    }
}
