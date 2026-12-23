package io.mosip.vercred.vcverifier.presentationverifier.msomdoc

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.Number
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_MAC
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_SIGNATURE_CRIT
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.SECP256R1
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_AUTH_MAC
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_AUTH_SIGNATURE
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_SIGNED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.KEY_AUTHORIZATIONS_DATA_ELEMENTS
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.MSO_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.MSO_KEY_AUTHORIZATIONS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.COSE_ALG_HEADER_LABEL
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.NAME_SPACES
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.SUPPORTED_COSE_ALGS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import io.mosip.vercred.vcverifier.utils.MsoMdocSessionTranscript
import io.mosip.vercred.vcverifier.utils.ReceivedDocument
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.spec.ECNamedCurveSpec
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.logging.Logger

/** Data elements by namespace, then by element identifier. */
internal typealias DataElements = kotlin.collections.Map<String, kotlin.collections.Map<String, DataItem>>

// RFC 9052 / RFC 9053 COSE header and COSE_Key labels and values.
private const val COSE_CRIT_HEADER_LABEL = 2L
private const val COSE_KEY_KTY = 1L
private const val COSE_KEY_EC2_CRV = -1L
private const val COSE_KEY_EC2_X = -2L
private const val COSE_KEY_EC2_Y = -3L
private const val COSE_KTY_EC2 = 2L
private const val COSE_CRV_P256 = 1L
private const val P256_COORDINATE_BYTES = 32
private const val UNCOMPRESSED_POINT_PREFIX: Byte = 0x04

/**
 * The holder proof of one DeviceResponse `Document`: ISO 18013-5 §9.1.3, mdoc authentication with
 * `deviceSignature`. Run it only after the issuer proof has passed, so the MSO (and its `deviceKey`)
 * is trusted. `deviceMac` is not supported yet.
 */
internal class MsoMdocHolderProofVerifier {
    private val logger = Logger.getLogger(MsoMdocHolderProofVerifier::class.java.name)

    /**
     * Each step throws [ValidationException] with its own error code, which is returned as the result.
     * The device-signed elements are checked but not returned.
     *
     * @param document the document, as received.
     * @param deviceKeyInfo `deviceKeyInfo` of the verified MSO; null when the MSO has none.
     * @param sessionTranscript the SessionTranscript of the flow, built by the caller.
     */
    fun verify(document: ReceivedDocument, deviceKeyInfo: DataItem?, sessionTranscript: Array): VerificationResult {
        try {
            // a. deviceKey from the MSO
            val deviceKey = toPublicKey(deviceKeyInfo?.getOrNull(MSO_DEVICE_KEY))

            // b. deviceAuth holds deviceSignature only (deviceMac -> unsupported), a detached ES256 COSE_Sign1
            val deviceAuth = document.deviceSigned.getOrNull(DEVICE_SIGNED_DEVICE_AUTH) as? Map
                ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)
            validateDeviceSignatureOnly(deviceAuth)
            val deviceSignature: DataItem = deviceAuth.get(UnicodeString(DEVICE_AUTH_SIGNATURE))
            validateDeviceSignatureStructure(deviceSignature)

            // c. DeviceAuthenticationBytes from the SessionTranscript and the as-received device nameSpaces
            val deviceNameSpacesBytes = document.deviceNameSpacesBytes ?: throw invalidDeviceNameSpaces()
            val deviceNameSpaces = validateDeviceNameSpaces(document.deviceSigned, deviceNameSpacesBytes)
            val deviceAuthenticationBytes = MsoMdocSessionTranscript.deviceAuthenticationBytes(
                sessionTranscript,
                document.docType,
                deviceNameSpacesBytes,
            )

            // d. deviceSignature verifies with deviceKey
            if (!CoseSignatureVerifierImpl().verifyDetached(deviceKey, deviceSignature, deviceAuthenticationBytes)) {
                throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
            }

            // e. wallet-signed elements are allowed by keyAuthorizations
            validateKeyAuthorizations(deviceNameSpaces, deviceKeyInfo)
            return VerificationResult(true, "", "")
        } catch (exception: ValidationException) {
            return VerificationResult(false, exception.errorMessage, exception.errorCode)
        }
    }

    /**
     * Decodes the MSO `deviceKeyInfo.deviceKey` (a COSE_Key) into a [PublicKey].
     *
     * Only EC2 P-256 with explicit x and y coordinates is accepted: the holder proof is checked with
     * ES256 only, matching the issuer-side algorithm support. The point must lie on the curve.
     */
    internal fun toPublicKey(coseKey: DataItem?): PublicKey {
        val key = coseKey as? Map ?: throw invalidDeviceKey()
        if (key.get(cborInt(COSE_KEY_KTY)).toLongOrNull() != COSE_KTY_EC2 ||
            key.get(cborInt(COSE_KEY_EC2_CRV)).toLongOrNull() != COSE_CRV_P256
        ) {
            throw invalidDeviceKey()
        }
        val x = (key.get(cborInt(COSE_KEY_EC2_X)) as? ByteString)?.bytes
        val y = (key.get(cborInt(COSE_KEY_EC2_Y)) as? ByteString)?.bytes
        if (x == null || y == null || x.size != P256_COORDINATE_BYTES || y.size != P256_COORDINATE_BYTES) {
            throw invalidDeviceKey()
        }
        val params = ECNamedCurveTable.getParameterSpec(SECP256R1)
        return try {
            // decodePoint rejects a point that is not on the curve.
            val point = params.curve.decodePoint(byteArrayOf(UNCOMPRESSED_POINT_PREFIX) + x + y)
            val spec = ECNamedCurveSpec(SECP256R1, params.curve, params.g, params.n, params.h)
            val ecPoint = ECPoint(point.affineXCoord.toBigInteger(), point.affineYCoord.toBigInteger())
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ecPoint, spec))
        } catch (exception: Exception) {
            throw invalidDeviceKey()
        }
    }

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
     * Checks `deviceSigned.nameSpaces` = #6.24(bstr .cbor DeviceNameSpaces), and returns its elements:
     * DeviceNameSpaces = { * NameSpace => { + DataElementIdentifier => DataElementValue } }.
     */
    private fun validateDeviceNameSpaces(deviceSigned: Map, deviceNameSpacesBytes: ByteArray): DataElements {
        val tagged = deviceSigned.getOrNull(NAME_SPACES) as? ByteString
        if (tagged == null || tagged.tag?.value != TAG_ENCODED_CBOR) {
            throw invalidDeviceNameSpaces()
        }
        // The as-received bytes (which are signed over) must be the item that is parsed.
        val rawItem = decodeSingleOrNull(deviceNameSpacesBytes, rejectDuplicateKeys = false) as? ByteString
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

    /**
     * COSE_Sign1 = [ protected: bstr, unprotected: map, payload: null (detached), signature: bstr ], alg ES256.
     * RFC 9052 §3.1: a header listed in `crit` must be understood, and alg is the only header used here,
     * so `crit` may list only alg, and only in the protected header.
     */
    private fun validateDeviceSignatureStructure(deviceSignature: DataItem) {
        val parts = (deviceSignature as? Array)?.dataItems
        val protectedHeader = parts?.getOrNull(0) as? ByteString
        val unprotectedHeader = parts?.getOrNull(1) as? Map
        if (parts == null || parts.size != 4 || protectedHeader == null || unprotectedHeader == null ||
            (parts[2] as? SimpleValue)?.simpleValueType != SimpleValueType.NULL || parts[3] !is ByteString
        ) {
            throw ValidationException(ERROR_MESSAGE_MALFORMED_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
        val header = decodeSingleOrNull(protectedHeader.bytes, rejectDuplicateKeys = true) as? Map
        val alg = (header?.get(UnsignedInteger(COSE_ALG_HEADER_LABEL)) as? Number)?.value
        if (header == null || alg == null || alg !in SUPPORTED_COSE_ALGS) {
            throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE_ALG, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
        val critLabel = UnsignedInteger(COSE_CRIT_HEADER_LABEL)
        val crit = header.get(critLabel)
        val critLabels = (crit as? Array)?.dataItems
        if (unprotectedHeader.get(critLabel) != null ||
            (crit != null && (critLabels.isNullOrEmpty() || critLabels.any { it.toLongOrNull() != COSE_ALG_HEADER_LABEL }))
        ) {
            throw ValidationException(ERROR_MESSAGE_UNSUPPORTED_DEVICE_SIGNATURE_CRIT, ERROR_CODE_INVALID_DEVICE_AUTH)
        }
    }

    /**
     * ISO 18013-5 §9.1.2.4: KeyAuthorizations = { ? "nameSpaces": [+ NameSpace],
     * ? "dataElements": { + NameSpace => [+ DataElementIdentifier] } }. A device-signed element is
     * allowed when its whole namespace is authorized, or the element itself is.
     */
    private fun validateKeyAuthorizations(deviceNameSpaces: DataElements, deviceKeyInfo: DataItem?) {
        if (deviceNameSpaces.isEmpty()) return
        val keyAuthorizations = deviceKeyInfo?.getOrNull(MSO_KEY_AUTHORIZATIONS) as? Map
        val authorizedNameSpaces = textValues(keyAuthorizations?.getOrNull(NAME_SPACES))
        val authorizedElements = keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_DATA_ELEMENTS) as? Map

        for ((namespace, elements) in deviceNameSpaces) {
            if (namespace in authorizedNameSpaces) continue
            val authorizedInNamespace = textValues(authorizedElements?.getOrNull(namespace))
            if (!authorizedInNamespace.containsAll(elements.keys)) {
                // The namespace comes from the wallet, so it is not logged.
                logger.warning("A device-signed element is not authorized by keyAuthorizations")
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

    /** The value of a CBOR integer, or null for any other type or when it does not fit a Long. */
    private fun DataItem?.toLongOrNull(): Long? =
        (this as? Number)?.value?.takeIf { it.bitLength() < Long.SIZE_BITS }?.toLong()

    private fun cborInt(value: Long): DataItem =
        if (value < 0) NegativeInteger(value) else UnsignedInteger(value)

    private fun invalidDeviceKey() =
        ValidationException(ERROR_MESSAGE_INVALID_DEVICE_KEY, ERROR_CODE_INVALID_DEVICE_KEY)

    private fun invalidDeviceNameSpaces() =
        ValidationException(ERROR_MESSAGE_INVALID_DEVICE_NAME_SPACES, ERROR_CODE_INVALID_DEVICE_RESPONSE)
}
