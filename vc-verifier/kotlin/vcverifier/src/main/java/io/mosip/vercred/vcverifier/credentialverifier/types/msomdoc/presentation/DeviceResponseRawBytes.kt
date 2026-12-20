package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import io.mosip.vercred.vcverifier.utils.CborByteScanner

/**
 * The exact on-the-wire bytes of the parts of one DeviceResponse `Document` that are hashed or
 * signed, so nothing is re-encoded before a digest or signature check.
 *
 * @param docType the encoded `docType` text string (used in DeviceAuthentication).
 * @param issuerSigned the encoded `IssuerSigned` map. It is the OpenID4VCI 1.0 credential shape
 *   (`{ issuerAuth, nameSpaces }`), so it is verified with the existing mso_mdoc credential checks,
 *   which hash each IssuerSignedItemBytes as received.
 * @param deviceNameSpaces the encoded `DeviceNameSpacesBytes` (#6.24(bstr)), used as received in
 *   DeviceAuthentication.
 */
internal class RawDocument(
    val docType: ByteArray?,
    val issuerSigned: ByteArray?,
    val deviceNameSpaces: ByteArray?,
)

/**
 * Captures [RawDocument] for every element of `DeviceResponse.documents`, in order. A document that
 * is not a map keeps its slot with nothing captured, so it fails on its own.
 * Indefinite-length encoding is rejected by [CborByteScanner].
 */
internal object DeviceResponseRawBytes {

    fun extract(deviceResponseCbor: ByteArray): List<RawDocument> {
        val scanner = CborByteScanner(deviceResponseCbor)
        var documents: List<RawDocument>? = null
        forEachTextKey(scanner) { key ->
            if (key == DEVICE_RESPONSE_DOCUMENTS) {
                documents = readDocuments(scanner)
                true
            } else false
        }
        require(scanner.remaining() == 0) { "Trailing data after the DeviceResponse" }
        return documents.orEmpty()
    }

    private fun readDocuments(scanner: CborByteScanner): List<RawDocument> {
        val size = scanner.readArraySize()
        // Never size from untrusted input alone: each document takes at least one byte.
        val documents = ArrayList<RawDocument>(minOf(size, scanner.remaining()))
        repeat(size) { documents.add(readDocument(scanner)) }
        return documents
    }

    private fun readDocument(scanner: CborByteScanner): RawDocument {
        var docType: ByteArray? = null
        var issuerSigned: ByteArray? = null
        var deviceNameSpaces: ByteArray? = null
        forEachTextKeyIfMap(scanner) { key ->
            when (key) {
                DOCUMENT_DOC_TYPE -> { docType = scanner.takeItemBytes(); true }
                DOCUMENT_ISSUER_SIGNED -> { issuerSigned = scanner.takeItemBytes(); true }
                DOCUMENT_DEVICE_SIGNED -> {
                    forEachTextKeyIfMap(scanner) { deviceSignedKey ->
                        if (deviceSignedKey == DEVICE_SIGNED_NAME_SPACES) {
                            deviceNameSpaces = scanner.takeItemBytes()
                            true
                        } else false
                    }
                    true
                }
                else -> false
            }
        }
        return RawDocument(docType, issuerSigned, deviceNameSpaces)
    }

    /** [forEachTextKey] for a map; any other item is skipped. */
    private fun forEachTextKeyIfMap(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        if (scanner.peekMajor() == MAJOR_MAP) forEachTextKey(scanner, onKey) else scanner.skipItem()
    }

    /**
     * Walks a map. For each text key, [onKey] either consumes the value and returns true, or
     * returns false so the value is skipped. Non-text keys and their values are skipped.
     * A repeated text key is rejected, so the captured bytes cannot differ from the decoded value.
     */
    private fun forEachTextKey(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        val size = scanner.readMapSize()
        val seen = mutableSetOf<String>()
        repeat(size) {
            if (scanner.peekMajor() != MAJOR_TEXT_STRING) {
                scanner.skipItem()
                scanner.skipItem()
                return@repeat
            }
            val key = scanner.readTextString()
            require(seen.add(key)) { "Duplicate map key '$key' in DeviceResponse" }
            if (!onKey(key)) scanner.skipItem()
        }
    }

    private const val MAJOR_TEXT_STRING = 3
    private const val MAJOR_MAP = 5
}
