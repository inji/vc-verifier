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
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.EXCEPTION_DURING_VERIFICATION
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_AUTH_MAC
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.DEVICE_AUTH_SIGNATURE
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.KEY_AUTHORIZATIONS_DATA_ELEMENTS
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.MSO_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.DeviceResponseConstants.MSO_KEY_AUTHORIZATIONS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.COSE_ALG_HEADER_LABEL
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.NAME_SPACES
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.SUPPORTED_COSE_ALGS
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.TAG_ENCODED_CBOR
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.keyResolver.getECR1PublicKeyFromHex
import io.mosip.vercred.vcverifier.signature.impl.CoseSignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.BoundedCborDecoder
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull
import io.mosip.vercred.vcverifier.utils.MsoMdocSessionTranscript
import io.mosip.vercred.vcverifier.utils.ReceivedDeviceSigned
import org.bouncycastle.util.encoders.Hex
import java.security.PublicKey
import java.util.logging.Level
import java.util.logging.Logger

// RFC 9052 / RFC 9053 COSE header and COSE_Key labels and values.
private const val COSE_CRIT_HEADER_LABEL = 2L
private const val COSE_KEY_KTY = 1L
private const val COSE_KEY_EC2_CRV = -1L
private const val COSE_KEY_EC2_X = -2L
private const val COSE_KEY_EC2_Y = -3L
private const val COSE_KTY_EC2 = 2L
private const val COSE_CRV_P256 = 1L
private const val P256_COORDINATE_BYTES = 32
private const val UNCOMPRESSED_POINT_PREFIX = "04"

/**
 * The holder proof of one DeviceResponse `Document`: ISO 18013-5 §9.1.3, mdoc authentication with
 * `deviceSignature`. Run it only after the issuer proof has passed, so the MSO (and its `deviceKey`)
 * is trusted. `deviceMac` is not supported yet.
 */
internal class MsoMdocHolderProofVerifier {
    private val logger = Logger.getLogger(MsoMdocHolderProofVerifier::class.java.name)

    /**
     * Each step throws [ValidationException] with its own error code, which is returned as the result.
     * Any other exception is returned as a failed result too, so it never reaches the caller. The
     * device-signed elements are checked but not returned.
     *
     * @param deviceSigned the document's `deviceSigned`, as received.
     * @param docType the document's `docType`, already checked against the MSO.
     * @param deviceKeyInfo `deviceKeyInfo` of the verified MSO.
     * @param sessionTranscript the SessionTranscript of the flow, built by the caller.
     */
    fun verifyDeviceSigned(
        deviceSigned: ReceivedDeviceSigned,
        docType: String,
        deviceKeyInfo: DataItem,
        sessionTranscript: Array,
    ): VerificationResult {
        try {
            // a. deviceKey from the MSO
            val deviceKey = toPublicKey(deviceKeyInfo.getOrNull(MSO_DEVICE_KEY))

            // b. deviceAuth holds deviceSignature only (deviceMac -> unsupported), a detached ES256 COSE_Sign1
            val deviceAuth = deviceSigned.deviceAuth as? Map
                ?: throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_AUTH, ERROR_CODE_INVALID_DEVICE_AUTH)
            validateDeviceSignatureOnly(deviceAuth)
            val deviceSignature: DataItem = deviceAuth.get(UnicodeString(DEVICE_AUTH_SIGNATURE))
            validateDeviceSignatureStructure(deviceSignature)

            // c. DeviceAuthenticationBytes from the SessionTranscript and the as-received device nameSpaces
            val nameSpacesBytes = deviceSigned.nameSpacesBytes ?: throw invalidDeviceNameSpaces()
            val deviceSignedElements = validateDeviceNameSpaces(nameSpacesBytes)
            val deviceAuthenticationBytes = MsoMdocSessionTranscript.deviceAuthenticationBytes(
                sessionTranscript,
                docType,
                nameSpacesBytes,
            )

            // d. deviceSignature verifies with deviceKey
            if (!CoseSignatureVerifierImpl().verifyDetached(deviceKey, deviceSignature, deviceAuthenticationBytes)) {
                throw ValidationException(ERROR_MESSAGE_INVALID_DEVICE_SIGNATURE, ERROR_CODE_INVALID_DEVICE_SIGNATURE)
            }

            // e. wallet-signed elements are allowed by keyAuthorizations
            validateKeyAuthorizations(deviceSignedElements, deviceKeyInfo)
            return VerificationResult(true, "", "")
        } catch (exception: ValidationException) {
            logger.warning("Holder proof failed: ${exception.errorCode}")
            return VerificationResult(false, exception.errorMessage, exception.errorCode)
        } catch (exception: Exception) {
            logger.log(Level.WARNING, "Holder proof could not be checked", exception)
            return VerificationResult(
                false,
                "$EXCEPTION_DURING_VERIFICATION${exception.message}",
                ERROR_CODE_VERIFICATION_FAILED
            )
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
        return try {
            // The uncompressed point; decoding it rejects a point that is not on the curve.
            getECR1PublicKeyFromHex(UNCOMPRESSED_POINT_PREFIX + Hex.toHexString(x + y))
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
     * Checks `deviceSigned.nameSpaces` = #6.24(bstr .cbor DeviceNameSpaces), read from the bytes as
     * received, and returns its element identifiers by namespace:
     * DeviceNameSpaces = { * NameSpace => { + DataElementIdentifier => DataElementValue } }.
     */
    private fun validateDeviceNameSpaces(nameSpacesBytes: ByteArray): kotlin.collections.Map<String, Set<String>> {
        val tagged = decodeSingleOrNull(nameSpacesBytes, rejectDuplicateKeys = false) as? ByteString
        if (tagged == null || tagged.tag?.value != TAG_ENCODED_CBOR) {
            throw invalidDeviceNameSpaces()
        }
        val nameSpaces = decodeSingleOrNull(tagged.bytes, rejectDuplicateKeys = true) as? Map
            ?: throw invalidDeviceNameSpaces()

        // CBOR keys that differ only by a tag are distinct map keys but convert to the same string:
        // reject them, so no element is silently dropped.
        val result = linkedMapOf<String, Set<String>>()
        for (namespaceKey in nameSpaces.keys) {
            val namespace = (namespaceKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
            if (namespace in result) throw invalidDeviceNameSpaces()
            val elements = nameSpaces.get(namespaceKey) as? Map
            if (elements == null || elements.keys.isEmpty()) throw invalidDeviceNameSpaces()
            val identifiers = linkedSetOf<String>()
            for (elementKey in elements.keys) {
                val identifier = (elementKey as? UnicodeString)?.string ?: throw invalidDeviceNameSpaces()
                if (!identifiers.add(identifier)) throw invalidDeviceNameSpaces()
            }
            result[namespace] = identifiers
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
    private fun validateKeyAuthorizations(
        deviceSignedElements: kotlin.collections.Map<String, Set<String>>,
        deviceKeyInfo: DataItem,
    ) {
        if (deviceSignedElements.isEmpty()) return
        val keyAuthorizations = deviceKeyInfo.getOrNull(MSO_KEY_AUTHORIZATIONS) as? Map
        val authorizedNameSpaces = textValues(keyAuthorizations?.getOrNull(NAME_SPACES))
        val authorizedElements = keyAuthorizations?.getOrNull(KEY_AUTHORIZATIONS_DATA_ELEMENTS) as? Map

        for ((namespace, identifiers) in deviceSignedElements) {
            if (namespace in authorizedNameSpaces) continue
            val authorizedInNamespace = textValues(authorizedElements?.getOrNull(namespace))
            if (!authorizedInNamespace.containsAll(identifiers)) {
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
