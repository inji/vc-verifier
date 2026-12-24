package io.mosip.vercred.vcverifier.utils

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
 */
internal class ReceivedDocument(
    val docType: String,
    val issuerSigned: Map,
    val issuerSignedBytes: ByteArray,
    val deviceSigned: ReceivedDeviceSigned,
)

/**
 * `DeviceSigned = { nameSpaces, deviceAuth }` as received.
 *
 * @param deviceAuth the decoded `deviceAuth`; null when it is missing.
 * @param nameSpacesBytes the encoded `DeviceNameSpacesBytes` (#6.24(bstr)), exactly as received,
 *   because the wallet signed these bytes; null when `nameSpaces` is missing.
 */
internal class ReceivedDeviceSigned(
    val deviceAuth: DataItem?,
    val nameSpacesBytes: ByteArray?,
)

/**
 * Reads an ISO 18013-5 `DeviceResponse`. It only reads data: the rules are checked by
 * [io.mosip.vercred.vcverifier.presentationverifier.msomdoc.MsoMdocPresentationVerifier]. It throws [ValidationException] when the data cannot be read:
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
        val documentBytes = try {
            val documents = readRawValues(response.bytes)[DOCUMENTS] ?: throw invalidDeviceResponse("documents is missing")
            val scanner = CborByteScanner(documents)
            require(scanner.readArraySize() == 1) { "documents must have exactly one entry" }
            scanner.takeItemBytes()
        } catch (exception: IllegalArgumentException) {
            throw invalidDeviceResponse("documents cannot be read: ${exception.message}")
        }
        return parseDocument(documentBytes)
    }

    private fun parseDocument(documentBytes: ByteArray): ReceivedDocument {
        // Part of a DeviceResponse that already decoded, so it decodes on its own.
        val document = BoundedCborDecoder.decode(documentBytes).single() as? Map ?: throw invalidDocument()
        val docType = (document.getOrNull(DOC_TYPE) as? UnicodeString)?.string
        val issuerSigned = document.getOrNull(ISSUER_SIGNED) as? Map
        val deviceSigned = document.getOrNull(DOCUMENT_DEVICE_SIGNED) as? Map
        if (docType == null || issuerSigned == null || deviceSigned == null) throw invalidDocument()

        // The raw bytes, and no repeated key in the document, issuerSigned, deviceSigned or deviceAuth.
        val (issuerSignedBytes, deviceNameSpacesBytes) = try {
            val rawDocument = readRawValues(documentBytes)
            val issuerSignedBytes = rawDocument[ISSUER_SIGNED] ?: throw invalidDocument()
            readRawValues(issuerSignedBytes)
            val rawDeviceSigned = readRawValues(rawDocument[DOCUMENT_DEVICE_SIGNED] ?: throw invalidDocument())
            rawDeviceSigned[DEVICE_SIGNED_DEVICE_AUTH]?.let { if (isMap(it)) readRawValues(it) }
            issuerSignedBytes to rawDeviceSigned[NAME_SPACES]
        } catch (exception: IllegalArgumentException) {
            throw invalidDocument()
        }
        return ReceivedDocument(
            docType = docType,
            issuerSigned = issuerSigned,
            issuerSignedBytes = issuerSignedBytes,
            deviceSigned = ReceivedDeviceSigned(
                deviceAuth = deviceSigned.getOrNull(DEVICE_SIGNED_DEVICE_AUTH),
                nameSpacesBytes = deviceNameSpacesBytes,
            ),
        )
    }

    /**
     * The raw bytes of each value in a map, by text key. Values with other keys are skipped. Any
     * repeated key, text or not, throws [ValidationException].
     */
    private fun readRawValues(mapBytes: ByteArray): kotlin.collections.Map<String, ByteArray> {
        val scanner = CborByteScanner(mapBytes)
        val values = mutableMapOf<String, ByteArray>()
        // Other keys are compared by decoded value, so two encodings of one key still count as a repeat.
        val otherKeys = mutableSetOf<DataItem>()
        repeat(scanner.readMapSize()) {
            if (scanner.peekMajor() == MAJOR_TEXT_STRING) {
                val key = scanner.readTextString()
                if (values.put(key, scanner.takeItemBytes()) != null) throw repeatedKey()
            } else {
                val key = BoundedCborDecoder.decode(scanner.takeItemBytes()).single()
                if (!otherKeys.add(key)) throw repeatedKey()
                scanner.skipItem()
            }
        }
        return values
    }

    private fun isMap(itemBytes: ByteArray) = CborByteScanner(itemBytes).peekMajor() == MAJOR_MAP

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
