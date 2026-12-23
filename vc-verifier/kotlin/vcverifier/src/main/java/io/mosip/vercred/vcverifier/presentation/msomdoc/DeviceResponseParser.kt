package io.mosip.vercred.vcverifier.presentation.msomdoc

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_REPEATED_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DOCUMENT
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_SIGNED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DOCUMENT_DEVICE_SIGNED
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOCUMENTS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOC_TYPE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.NAME_SPACES
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.Base64Decoder
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborByteScanner
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.util.logging.Logger

/** A DeviceResponse as received: its bytes and its decoded map. */
internal class ReceivedDeviceResponse(
    val bytes: ByteArray,
    val cbor: Map,
)

/**
 * One `Document = { docType, issuerSigned, deviceSigned }` as received.
 *
 * @param issuerSignedBytes the encoded `IssuerSigned`, whose IssuerSignedItemBytes are hashed as received.
 * @param deviceNameSpacesBytes the encoded `DeviceNameSpacesBytes` (#6.24(bstr)), signed as received;
 *   null when `deviceSigned` has no `nameSpaces`.
 */
internal class ReceivedDocument(
    val docType: String,
    val issuerSigned: Map,
    val issuerSignedBytes: ByteArray,
    val deviceSigned: Map,
    val deviceNameSpacesBytes: ByteArray?,
)

/**
 * Reads an ISO 18013-5 `DeviceResponse`. It only reads data: the rules are checked by
 * [MsoMdocPresentationVerifier]. It throws [ValidationException] when the data cannot be read:
 * not CBOR, a document without its parts, or a repeated map key (the decoded value could then
 * differ from the bytes that are hashed or signed). Indefinite-length encoding is rejected by
 * [CborByteScanner].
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
        return ReceivedDeviceResponse(bytes, cbor)
    }

    /**
     * Takes the bytes of the only document in `documents`, and reads the document from them.
     * Call it once `documents` is known to be an array of exactly one document.
     */
    fun readDocument(response: ReceivedDeviceResponse): ReceivedDocument {
        var documentBytes: ByteArray? = null
        try {
            val scanner = CborByteScanner(response.bytes)
            forEachTextKey(scanner) { key ->
                if (key != DOCUMENTS) return@forEachTextKey false
                require(scanner.readArraySize() == 1) { "documents must have exactly one entry" }
                documentBytes = scanner.takeItemBytes()
                true
            }
        } catch (exception: IllegalArgumentException) {
            throw invalidDeviceResponse("documents cannot be read: ${exception.message}")
        }
        return parseDocument(documentBytes ?: throw invalidDeviceResponse("documents is missing"))
    }

    private fun parseDocument(documentBytes: ByteArray): ReceivedDocument {
        // Part of a DeviceResponse that already decoded, so it decodes on its own.
        val document = BoundedCborDecoder.decode(documentBytes).single() as? Map ?: throw invalidDocument()
        val docType = (document.getOrNull(DOC_TYPE) as? UnicodeString)?.string
        val issuerSigned = document.getOrNull(ISSUER_SIGNED) as? Map
        val deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map
        if (docType == null || issuerSigned == null || deviceSigned == null) throw invalidDocument()

        // The raw bytes, and no repeated key in the document, issuerSigned, deviceSigned or deviceAuth.
        var issuerSignedBytes: ByteArray? = null
        var deviceNameSpacesBytes: ByteArray? = null
        try {
            val scanner = CborByteScanner(documentBytes)
            forEachTextKey(scanner) { key ->
                when (key) {
                    ISSUER_SIGNED -> {
                        val bytes = scanner.takeItemBytes()
                        forEachTextKey(CborByteScanner(bytes)) { false }
                        issuerSignedBytes = bytes
                    }
                    DOCUMENT_DEVICE_SIGNED -> forEachTextKey(scanner) { deviceSignedKey ->
                        when (deviceSignedKey) {
                            NAME_SPACES -> deviceNameSpacesBytes = scanner.takeItemBytes()
                            DEVICE_SIGNED_DEVICE_AUTH -> forEachTextKeyIfMap(scanner) { false }
                        }
                        deviceSignedKey == NAME_SPACES || deviceSignedKey == DEVICE_SIGNED_DEVICE_AUTH
                    }
                }
                key == ISSUER_SIGNED || key == DOCUMENT_DEVICE_SIGNED
            }
        } catch (exception: IllegalArgumentException) {
            throw invalidDocument()
        }
        return ReceivedDocument(
            docType = docType,
            issuerSigned = issuerSigned,
            issuerSignedBytes = issuerSignedBytes ?: throw invalidDocument(),
            deviceSigned = deviceSigned,
            deviceNameSpacesBytes = deviceNameSpacesBytes,
        )
    }

    /** [forEachTextKey] for a map; any other item is skipped. */
    private fun forEachTextKeyIfMap(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        if (scanner.peekMajor() == MAJOR_MAP) forEachTextKey(scanner, onKey) else scanner.skipItem()
    }

    /**
     * Walks a map. For each text key, [onKey] either reads the value and returns true, or returns
     * false so the value is skipped. Non-text keys and their values are skipped. Any repeated key,
     * text or not, throws [ValidationException].
     */
    private fun forEachTextKey(scanner: CborByteScanner, onKey: (String) -> Boolean) {
        val seenText = mutableSetOf<String>()
        // Other keys are compared by decoded value, so two encodings of one key still count as a repeat.
        val seenOther = mutableSetOf<DataItem>()
        repeat(scanner.readMapSize()) {
            if (scanner.peekMajor() != MAJOR_TEXT_STRING) {
                val key = BoundedCborDecoder.decode(scanner.takeItemBytes()).single()
                if (!seenOther.add(key)) throw repeatedKey()
                scanner.skipItem()
                return@repeat
            }
            val key = scanner.readTextString()
            if (!seenText.add(key)) throw repeatedKey()
            if (!onKey(key)) scanner.skipItem()
        }
    }

    private fun repeatedKey(): ValidationException {
        // The key comes from the wallet, so it is not logged.
        logger.warning("DeviceResponse repeats a map key")
        return ValidationException(ERROR_MESSAGE_DEVICE_RESPONSE_REPEATED_KEY, ERROR_CODE_INVALID_DEVICE_RESPONSE)
    }

    private fun invalidDocument(): ValidationException {
        logger.warning("Document is malformed")
        return ValidationException(ERROR_MESSAGE_INVALID_DOCUMENT, ERROR_CODE_INVALID_DEVICE_RESPONSE)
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
