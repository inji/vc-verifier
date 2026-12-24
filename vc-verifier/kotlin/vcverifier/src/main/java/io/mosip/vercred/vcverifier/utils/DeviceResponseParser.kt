package io.mosip.vercred.vcverifier.utils

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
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
 * not CBOR, a repeated map key at any level (the decoded value could then differ from the bytes
 * that are hashed or signed), or a document without its parts. Indefinite-length encoding is
 * rejected by [CborByteScanner].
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
            // Rejects a repeated map key at every level of the DeviceResponse.
            BoundedCborDecoder.decode(bytes, rejectDuplicateKeys = true).singleOrNull()
        } catch (exception: Exception) {
            null
        }
        val cbor = decoded as? Map ?: throw invalidDeviceResponse("not a single CBOR map, or a repeated map key")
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

        // The bytes as received of issuerSigned and deviceSigned.nameSpaces.
        val (issuerSignedBytes, deviceNameSpacesBytes) = try {
            val rawDocument = readRawValues(documentBytes)
            val issuerSignedBytes = rawDocument[ISSUER_SIGNED] ?: throw invalidDocument()
            val rawDeviceSigned = readRawValues(rawDocument[DOCUMENT_DEVICE_SIGNED] ?: throw invalidDocument())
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
     * The bytes as received of each value in a map, by text key; values with other keys are skipped.
     * Repeated keys were already rejected when the DeviceResponse was decoded.
     */
    private fun readRawValues(mapBytes: ByteArray): kotlin.collections.Map<String, ByteArray> {
        val scanner = CborByteScanner(mapBytes)
        val values = mutableMapOf<String, ByteArray>()
        repeat(scanner.readMapSize()) {
            if (scanner.peekMajor() == MAJOR_TEXT_STRING) {
                values[scanner.readTextString()] = scanner.takeItemBytes()
            } else {
                scanner.skipItem()
                scanner.skipItem()
            }
        }
        return values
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
    }
}
