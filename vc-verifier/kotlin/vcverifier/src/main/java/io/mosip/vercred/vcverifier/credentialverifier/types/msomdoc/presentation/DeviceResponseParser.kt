package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOCUMENTS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DOC_TYPE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.ISSUER_SIGNED
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.NAME_SPACES
import io.mosip.vercred.vcverifier.data.MsoMdocDocumentError
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborByteScanner
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.util.logging.Logger

/** Element error codes by namespace, then by element identifier. */
internal typealias ElementErrors = kotlin.collections.Map<String, kotlin.collections.Map<String, Long>>

/** A DeviceResponse as received: its bytes, its decoded map and the unsigned `documentErrors`. */
internal class ReceivedDeviceResponse(
    val bytes: ByteArray,
    val cbor: Map,
    val documentErrors: List<MsoMdocDocumentError>,
)

/**
 * One `Document` as received. A part is null when it is missing or of the wrong type. The bytes are
 * also null when the document, `issuerSigned` or `deviceSigned` repeats a key, because the decoded
 * value could then differ from the bytes that are hashed or signed.
 *
 * @param issuerSignedBytes the encoded `IssuerSigned`, whose IssuerSignedItemBytes are hashed as received.
 * @param deviceNameSpacesBytes the encoded `DeviceNameSpacesBytes` (#6.24(bstr)), signed as received.
 */
internal class ReceivedDocument(
    val docType: String?,
    val issuerSigned: Map?,
    val issuerSignedBytes: ByteArray?,
    val deviceSigned: Map?,
    val deviceNameSpacesBytes: ByteArray?,
    val elementErrors: ElementErrors,
)

/**
 * Reads an ISO 18013-5 `DeviceResponse`. It only reads data: the rules are checked by
 * [MsoMdocPresentationVerifier]. Indefinite-length encoding is rejected by [CborByteScanner].
 */
internal class DeviceResponseParser {
    private val logger = Logger.getLogger(DeviceResponseParser::class.java.name)

    /** base64url, then CBOR. */
    fun parse(deviceResponse: String): ReceivedDeviceResponse {
        val bytes = try {
            Base64Decoder().decodeFromBase64Url(deviceResponse)
        } catch (exception: Exception) {
            throw invalidDeviceResponse("not base64url: ${exception.message}")
        }
        val decoded = try {
            BoundedCborDecoder.decode(bytes).singleOrNull()
        } catch (exception: Exception) {
            null
        }
        val cbor = decoded as? Map ?: throw invalidDeviceResponse("not a single CBOR map")
        return ReceivedDeviceResponse(bytes, cbor, readDocumentErrors(cbor))
    }

    /**
     * Splits `documents` into the bytes of each document, and reads each document from its own bytes.
     * Call it once `documents` is known to be a non-empty array.
     */
    fun readDocuments(response: ReceivedDeviceResponse): List<ReceivedDocument> {
        val documents = mutableListOf<ReceivedDocument>()
        try {
            val scanner = CborByteScanner(response.bytes)
            forEachTextKey(scanner) { key ->
                if (key != DOCUMENTS) return@forEachTextKey false
                repeat(scanner.readArraySize()) { documents.add(readDocument(scanner.takeItemBytes())) }
                true
            }
        } catch (exception: IllegalArgumentException) {
            throw invalidDeviceResponse("documents cannot be read: ${exception.message}")
        }
        return documents
    }

    private fun readDocument(documentBytes: ByteArray): ReceivedDocument {
        // Part of a DeviceResponse that already decoded, so it decodes on its own.
        val document = BoundedCborDecoder.decode(documentBytes).single()
        var issuerSignedBytes: ByteArray? = null
        var deviceNameSpacesBytes: ByteArray? = null
        try {
            val scanner = CborByteScanner(documentBytes)
            forEachTextKeyIfMap(scanner) { key ->
                when (key) {
                    ISSUER_SIGNED -> {
                        val bytes = scanner.takeItemBytes()
                        // Only checks that no key repeats; the keys are checked by the verifier.
                        forEachTextKeyIfMap(CborByteScanner(bytes)) { false }
                        issuerSignedBytes = bytes
                        true
                    }
                    DOCUMENT_DEVICE_SIGNED -> {
                        forEachTextKeyIfMap(scanner) { deviceSignedKey ->
                            if (deviceSignedKey != NAME_SPACES) return@forEachTextKeyIfMap false
                            deviceNameSpacesBytes = scanner.takeItemBytes()
                            true
                        }
                        true
                    }
                    else -> false
                }
            }
        } catch (exception: IllegalArgumentException) {
            logger.warning("Document repeats a key")
            issuerSignedBytes = null
            deviceNameSpacesBytes = null
        }
        return ReceivedDocument(
            docType = (document.getOrNull(DOC_TYPE) as? UnicodeString)?.string,
            issuerSigned = document.getOrNull(ISSUER_SIGNED) as? Map,
            issuerSignedBytes = issuerSignedBytes,
            deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map,
            deviceNameSpacesBytes = deviceNameSpacesBytes,
            elementErrors = readElementErrors(document),
        )
    }

    /**
     * `documentErrors` = [+ { DocType => ErrorCode }]: the documents the wallet could not return.
     * Unsigned and informational, so malformed entries are skipped.
     */
    private fun readDocumentErrors(response: Map): List<MsoMdocDocumentError> {
        val entries = (response.getOrNull(DEVICE_RESPONSE_DOCUMENT_ERRORS) as? Array)?.dataItems.orEmpty()
        val documentErrors = mutableListOf<MsoMdocDocumentError>()
        for (entry in entries.filterIsInstance<Map>()) {
            for ((docType, code) in readErrorCodes(entry)) {
                documentErrors.add(MsoMdocDocumentError(docType, code))
            }
        }
        return documentErrors
    }

    /** `Document.errors` = { + NameSpace => { + DataElementIdentifier => ErrorCode } }; see [readDocumentErrors]. */
    private fun readElementErrors(document: DataItem): ElementErrors {
        val errors = document.getOrNull(DOCUMENT_ERRORS) as? Map ?: return emptyMap()
        val elementErrors = linkedMapOf<String, kotlin.collections.Map<String, Long>>()
        for (namespace in errors.keys.filterIsInstance<UnicodeString>()) {
            val namespaceErrors = errors.get(namespace) as? Map ?: continue
            val codes = readErrorCodes(namespaceErrors)
            if (codes.isNotEmpty()) elementErrors[namespace.string] = codes
        }
        return elementErrors
    }

    private fun readErrorCodes(errors: Map): kotlin.collections.Map<String, Long> {
        val codes = linkedMapOf<String, Long>()
        for (key in errors.keys.filterIsInstance<UnicodeString>()) {
            val code = errors.get(key).toLongOrNull() ?: continue
            codes[key.string] = code
        }
        return codes
    }

    /** [forEachTextKey] for a map; any other item is skipped. */
    private fun forEachTextKeyIfMap(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        if (scanner.peekMajor() == MAJOR_MAP) forEachTextKey(scanner, onKey) else scanner.skipItem()
    }

    /**
     * Walks a map. For each text key, [onKey] either reads the value and returns true, or returns
     * false so the value is skipped. Non-text keys and their values are skipped. A repeated text key
     * throws [IllegalArgumentException].
     */
    private fun forEachTextKey(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        val seen = mutableSetOf<String>()
        repeat(scanner.readMapSize()) {
            if (scanner.peekMajor() != MAJOR_TEXT_STRING) {
                scanner.skipItem()
                scanner.skipItem()
                return@repeat
            }
            val key = scanner.readTextString()
            // The key comes from the wallet, so it is not in the message (which is logged).
            require(seen.add(key)) { "repeated map key" }
            if (!onKey(key)) scanner.skipItem()
        }
    }

    private fun invalidDeviceResponse(detail: String): ValidationException {
        logger.warning("Invalid DeviceResponse: $detail")
        return ValidationException(ERROR_MESSAGE_INVALID_DEVICE_RESPONSE, ERROR_CODE_INVALID_DEVICE_RESPONSE)
    }

    private companion object {
        const val MAJOR_TEXT_STRING = 3
        const val MAJOR_MAP = 5
    }
}
