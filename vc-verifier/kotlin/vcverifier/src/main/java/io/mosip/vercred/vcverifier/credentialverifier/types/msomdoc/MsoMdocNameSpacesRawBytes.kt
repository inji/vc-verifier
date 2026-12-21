package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc

import io.mosip.vercred.vcverifier.utils.CborByteScanner

/**
 * Extracts the exact on-the-wire CBOR bytes of each `nameSpaces` array element
 * (`IssuerSignedItemBytes`, including the tag-24 wrapper) from a decoded mdoc credential.
 *
 * Detection order matches [MsoMdocVerifiableCredential.getIssuerSignedData]: C → B → A.
 */
internal object MsoMdocNameSpacesRawBytes {

    fun extract(credentialCbor: ByteArray): Map<String, List<ByteArray>> {
        val scanner = CborByteScanner(credentialCbor)
        val mapSize = scanner.readMapSize()
        var documentsRaw: Map<String, List<ByteArray>>? = null
        var issuerSignedRaw: Map<String, List<ByteArray>>? = null
        var latestRaw: Map<String, List<ByteArray>>? = null

        repeat(mapSize) {
            val keyMajor = scanner.peekMajor()
            if (keyMajor != 3) {
                scanner.skipItem() // key
                scanner.skipItem() // value
                return@repeat
            }
            val key = scanner.readTextString()
            when (key) {
                DOCUMENTS -> {
                    documentsRaw = readDocumentsNameSpaces(scanner)
                }
                ISSUER_SIGNED -> {
                    issuerSignedRaw = readIssuerSignedNameSpaces(scanner)
                }
                NAME_SPACES -> {
                    latestRaw = readNameSpacesMap(scanner)
                }
                else -> scanner.skipItem()
            }
        }

        return documentsRaw ?: issuerSignedRaw ?: latestRaw ?: emptyMap()
    }

    /** [extract] for a bare `IssuerSigned` map; nothing else is looked for. */
    fun extractFromIssuerSigned(issuerSignedCbor: ByteArray): Map<String, List<ByteArray>> =
        readIssuerSignedNameSpaces(CborByteScanner(issuerSignedCbor), strict = true)

    private fun readDocumentsNameSpaces(scanner: CborByteScanner): Map<String, List<ByteArray>> {
        val arraySize = scanner.readArraySize()
        if (arraySize == 0) {
            return emptyMap()
        }
        // Shape C: only documents[0] is used by parse(); capture that document's nameSpaces.
        val first = readIssuerSignedFromDocumentMap(scanner)
        repeat(arraySize - 1) { scanner.skipItem() }
        return first
    }

    private fun readIssuerSignedFromDocumentMap(scanner: CborByteScanner): Map<String, List<ByteArray>> {
        val mapSize = scanner.readMapSize()
        var result: Map<String, List<ByteArray>> = emptyMap()
        repeat(mapSize) {
            val keyMajor = scanner.peekMajor()
            if (keyMajor != 3) {
                scanner.skipItem()
                scanner.skipItem()
                return@repeat
            }
            val key = scanner.readTextString()
            if (key == ISSUER_SIGNED) {
                result = readIssuerSignedNameSpaces(scanner)
            } else {
                scanner.skipItem()
            }
        }
        return result
    }

    /** @param strict rejects a repeated namespace too (see [readNameSpacesMap]). */
    private fun readIssuerSignedNameSpaces(
        scanner: CborByteScanner,
        strict: Boolean = false,
    ): Map<String, List<ByteArray>> {
        val mapSize = scanner.readMapSize()
        var result: Map<String, List<ByteArray>> = emptyMap()
        // The decoder keeps one of two repeated keys, so the raw capture rejects them.
        val seen = mutableSetOf<String>()
        repeat(mapSize) {
            val keyMajor = scanner.peekMajor()
            if (keyMajor != 3) {
                scanner.skipItem()
                scanner.skipItem()
                return@repeat
            }
            val key = scanner.readTextString()
            require(seen.add(key)) { "Duplicate IssuerSigned key '$key'" }
            if (key == NAME_SPACES) {
                result = readNameSpacesMap(scanner, rejectDuplicateNamespaces = strict)
            } else {
                scanner.skipItem()
            }
        }
        return result
    }

    /**
     * @param rejectDuplicateNamespaces true for a bare `IssuerSigned` (presentations); the credential
     *   shapes keep the last of two repeated namespaces, like cbor-java.
     */
    private fun readNameSpacesMap(
        scanner: CborByteScanner,
        rejectDuplicateNamespaces: Boolean = false,
    ): Map<String, List<ByteArray>> {
        val mapSize = scanner.readMapSize()
        val result = linkedMapOf<String, List<ByteArray>>()
        repeat(mapSize) {
            val keyMajor = scanner.peekMajor()
            if (keyMajor != 3) {
                scanner.skipItem()
                scanner.skipItem()
                return@repeat
            }
            val namespace = scanner.readTextString()
            if (rejectDuplicateNamespaces) {
                require(namespace !in result) { "Duplicate namespace '$namespace'" }
            }
            val arraySize = scanner.readArraySize()
            // Never size from untrusted input alone: each item takes at least one byte.
            val items = ArrayList<ByteArray>(minOf(arraySize, scanner.remaining()))
            repeat(arraySize) {
                items.add(scanner.takeItemBytes())
            }
            result[namespace] = items
        }
        return result
    }

    private const val ISSUER_SIGNED = "issuerSigned"
}
