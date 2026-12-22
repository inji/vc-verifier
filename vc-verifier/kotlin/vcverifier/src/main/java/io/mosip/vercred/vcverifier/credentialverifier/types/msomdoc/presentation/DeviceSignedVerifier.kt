package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.Number
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.COSE_ALG_HEADER_LABEL
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.SUPPORTED_COSE_ALGS
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import java.security.PublicKey
import java.util.logging.Logger

/** Data elements by namespace, then by element identifier. */
internal typealias DataElements = kotlin.collections.Map<String, kotlin.collections.Map<String, DataItem>>

/**
 * The holder proof result of one document.
 *
 * @param elements the device-signed data elements; empty when [result] failed.
 */
internal class DeviceSignedResult(
    val result: VerificationResult,
    val elements: DataElements = emptyMap(),
)

/**
 * The holder proof of one DeviceResponse `Document`: ISO 18013-5 §9.1.3, mdoc authentication with
 * `deviceSignature`. Run it only after the issuer proof has passed, so the MSO (and its `deviceKey`)
 * is trusted. `deviceMac` is not supported yet.
 */
internal class DeviceSignedVerifier {
    private val logger = Logger.getLogger(DeviceSignedVerifier::class.java.name)

    /**
     * @param deviceSigned the document's `deviceSigned` map.
     * @param rawDocType the encoded `docType`, as received.
     * @param rawDeviceNameSpaces the encoded `deviceSigned.nameSpaces`, as received; null when missing.
     * @param mso the verified MSO of the document.
     * @param sessionTranscript the SessionTranscript of the flow, built by the caller.
     */
    fun verify(
        deviceSigned: Map,
        rawDocType: ByteArray,
        rawDeviceNameSpaces: ByteArray?,
        mso: Map,
        sessionTranscript: Array,
    ): DeviceSignedResult = try {
        val elements = verifyHolderProof(deviceSigned, rawDocType, rawDeviceNameSpaces, mso, sessionTranscript)
        DeviceSignedResult(VerificationResult(true, "", ""), elements)
    } catch (exception: ValidationException) {
        DeviceSignedResult(VerificationResult(false, exception.errorMessage, exception.errorCode))
    }

    /** Each step throws [ValidationException] with its own error code. Returns the device-signed elements. */
    private fun verifyHolderProof(
        deviceSigned: Map,
        rawDocType: ByteArray,
        rawDeviceNameSpaces: ByteArray?,
        mso: Map,
        sessionTranscript: Array,
    ): DataElements {
        // a. deviceKey from the MSO
        val deviceKey = parseDeviceKey(mso)

        // b. deviceAuth holds deviceSignature only (deviceMac -> unsupported)
        val deviceAuth = parseDeviceAuth(deviceSigned)
        validateDeviceSignatureOnly(deviceAuth)
        val deviceSignature: DataItem = deviceAuth.get(UnicodeString(DEVICE_AUTH_SIGNATURE))

        // c. DeviceAuthenticationBytes from the SessionTranscript and the as-received device nameSpaces
        if (rawDeviceNameSpaces == null) throw invalidDeviceNameSpaces()
        val deviceNameSpaces = parseDeviceNameSpaces(deviceSigned, rawDeviceNameSpaces)
        validateDeviceSignatureStructure(deviceSignature)
        val deviceAuthenticationBytes = MdocSessionTranscript.deviceAuthenticationBytes(
            sessionTranscript,
            rawDocType,
            rawDeviceNameSpaces,
        )

        // d. deviceSignature verifies with deviceKey
        if (!CoseSignatureVerifierImpl().verifyDetached(deviceKey, deviceSignature, deviceAuthenticationBytes)) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
        }

        // e. wallet-signed elements are allowed by keyAuthorizations
        validateKeyAuthorizations(deviceNameSpaces, mso)
        return deviceNameSpaces
    }

    private fun parseDeviceKey(mso: Map): PublicKey =
        MdocDeviceKey.toPublicKey(mso.getOrNull(MSO_DEVICE_KEY_INFO)?.getOrNull(MSO_DEVICE_KEY))

    private fun parseDeviceAuth(deviceSigned: Map): Map =
        deviceSigned.getOrNull(DEVICE_SIGNED_DEVICE_AUTH) as? Map
            ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)

    /** `deviceMac` alone is reported as unsupported; anything else but exactly a `deviceSignature` is invalid. */
    private fun validateDeviceSignatureOnly(deviceAuth: Map) {
        val deviceSignature = deviceAuth.getOrNull(DEVICE_AUTH_SIGNATURE)
        val deviceMac = deviceAuth.getOrNull(DEVICE_AUTH_MAC)
        if (deviceSignature == null && deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC, ERROR_CODE_UNSUPPORTED_DEVICE_AUTH)
        }
        if (deviceSignature == null || deviceMac != null) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
    }

    /**
     * `deviceSigned.nameSpaces` = #6.24(bstr .cbor DeviceNameSpaces),
     * DeviceNameSpaces = { * NameSpace => { + DataElementIdentifier => DataElementValue } }.
     */
    private fun parseDeviceNameSpaces(deviceSigned: Map, rawDeviceNameSpaces: ByteArray): DataElements {
        val tagged = deviceSigned.getOrNull(DEVICE_SIGNED_NAME_SPACES) as? ByteString
        if (tagged == null || tagged.tag?.value != TAG_ENCODED_CBOR) {
            throw invalidDeviceNameSpaces()
        }
        // The as-received bytes (which are signed over) must be the item that is parsed (and returned).
        val rawItem = decodeSingleOrNull(rawDeviceNameSpaces, rejectDuplicateKeys = false) as? ByteString
        if (rawItem == null || !rawItem.bytes.contentEquals(tagged.bytes)) {
            throw invalidDeviceNameSpaces()
        }
        val nameSpaces = decodeSingleOrNull(tagged.bytes, rejectDuplicateKeys = true) as? Map
            ?: throw invalidDeviceNameSpaces()

        // CBOR keys that differ only by a tag are distinct map keys but convert to the same string:
        // reject them, so no element is silently dropped.
        val result = linkedMapOf<String, kotlin.collections.Map<String, DataItem>>()
        for (namespaceKey in nameSpaces.keys) {
            val namespace = (namespaceKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
            if (namespace in result) throw invalidDeviceNameSpaces()
            val elements = nameSpaces.get(namespaceKey) as? Map
            if (elements == null || elements.keys.isEmpty()) throw invalidDeviceNameSpaces()
            val elementValues = linkedMapOf<String, DataItem>()
            for (elementKey in elements.keys) {
                val identifier = (elementKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
                if (identifier in elementValues) throw invalidDeviceNameSpaces()
                elementValues[identifier] = elements.get(elementKey)
            }
            result[namespace] = elementValues
        }
        return result
    }

    /** COSE_Sign1 = [ protected: bstr, unprotected: map, payload: null (detached), signature: bstr ], alg ES256. */
    private fun validateDeviceSignatureStructure(deviceSignature: DataItem) {
        val parts = (deviceSignature as? Array)?.dataItems
        val protectedHeader = parts?.getOrNull(0) as? ByteString
        if (parts == null || parts.size != 4 || protectedHeader == null || parts[1] !is Map ||
            (parts[2] as? SimpleValue)?.simpleValueType != SimpleValueType.NULL || parts[3] !is ByteString
        ) {
            throw ValidationException(ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
        val header = decodeSingleOrNull(protectedHeader.bytes, rejectDuplicateKeys = true) as? Map
        val alg = (header?.get(UnsignedInteger(COSE_ALG_HEADER_LABEL)) as? Number)?.value
        if (alg == null || alg !in SUPPORTED_COSE_ALGS) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
    }

    /**
     * ISO 18013-5 §9.1.2.4: KeyAuthorizations = { ? "nameSpaces": [+ NameSpace],
     * ? "dataElements": { + NameSpace => [+ DataElementIdentifier] } }. A device-signed element is
     * allowed when its whole namespace is authorized, or the element itself is.
     */
    private fun validateKeyAuthorizations(deviceNameSpaces: DataElements, mso: Map) {
        if (deviceNameSpaces.isEmpty()) return
        val keyAuthorizations = mso.getOrNull(MSO_DEVICE_KEY_INFO)?.getOrNull(MSO_KEY_AUTHORIZATIONS) as? Map
        val authorizedNameSpaces = textValues(keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_NAME_SPACES))
        val authorizedElements = keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_DATA_ELEMENTS) as? Map

        for ((namespace, elements) in deviceNameSpaces) {
            if (namespace in authorizedNameSpaces) continue
            val authorizedInNamespace = textValues(authorizedElements?.getOrNull(namespace))
            if (!authorizedInNamespace.containsAll(elements.keys)) {
                logger.warning("Device-signed element in namespace '$namespace' is not authorized")
                throw ValidationException(
                    ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT,
                    ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
                )
            }
        }
    }

    /** The text strings of a CBOR array; empty for anything else. */
    private fun textValues(item: DataItem?): Set<String> =
        (item as? Array)?.dataItems?.mapNotNull { (it as? UnicodeString)?.string }?.toSet().orEmpty()

    /** The single CBOR item in [bytes], or null when they are not exactly one well-formed item. */
    private fun decodeSingleOrNull(bytes: ByteArray, rejectDuplicateKeys: Boolean): DataItem? = try {
        BoundedCborDecoder.decode(bytes, rejectDuplicateKeys = rejectDuplicateKeys).singleOrNull()
    } catch (exception: Exception) {
        null
    }

    private fun invalidDeviceNameSpaces() =
        ValidationException(ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES, ERROR_CODE_INVALID_DEVICE_RESPONSE)
}
