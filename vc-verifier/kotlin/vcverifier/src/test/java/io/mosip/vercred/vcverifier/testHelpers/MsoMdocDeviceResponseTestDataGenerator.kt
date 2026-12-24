package io.mosip.vercred.vcverifier.testHelpers

import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.Map as CborMap

/**
 * Plays the wallet: builds signed ISO 18013-5 DeviceResponses as sent over OpenID4VP 1.0.
 *
 * The SessionTranscript and DeviceAuthentication are built here independently of the production
 * code, so tests check the verifier against the specification rather than against itself.
 */
internal object MsoMdocDeviceResponseTestDataGenerator {

    /** The values the verifier put in its request, as the wallet signs over them. */
    data class Session(
        val clientId: String = "x509_san_dns:verifier.example.com",
        val nonce: String = "n-0S6_WzA2Mj",
        val jwkThumbprint: ByteArray? = ByteArray(32) { it.toByte() },
        val responseUri: String = "https://verifier.example.com/vp-submission",
    )

    val DEFAULT_SESSION = Session()

    enum class DeviceAuthMode { SIGNATURE, MAC, BOTH, NONE }

    class DocumentSpec(
        /** IssuerSigned bytes as sent (the OpenID4VCI 1.0 credential shape). */
        val issuerSigned: ByteArray,
        val deviceKey: KeyPair,
        val docType: String = MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE,
        val deviceNameSpaces: CborMap = CborMap(),
        val authMode: DeviceAuthMode = DeviceAuthMode.SIGNATURE,
        /** The session the wallet signs over (a replay uses another request's values). */
        val signedSession: Session = DEFAULT_SESSION,
        val alg: Long = -7,
        /** Replaces the encoding of [deviceNameSpaces], e.g. with one that repeats a key. */
        val encodedDeviceNameSpaces: ByteArray = encode(deviceNameSpaces),
        val deviceSignatureTag: Long? = null,
        val errors: DataItem? = null,
        /** Replaces the encoded protected header `{1: alg}`, e.g. with one that repeats a key. */
        val encodedProtectedHeader: ByteArray? = null,
        val unprotectedHeader: CborMap = CborMap(),
    )

    fun newDeviceKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** COSE_Key (RFC 9053) for an EC P-256 public key. */
    fun coseKey(publicKey: ECPublicKey): CborMap = CborMap().apply {
        put(UnsignedInteger(1), UnsignedInteger(2)) // kty: EC2
        put(NegativeInteger(-1), UnsignedInteger(1)) // crv: P-256
        put(NegativeInteger(-2), ByteString(fixedWidth(publicKey.w.affineX)))
        put(NegativeInteger(-3), ByteString(fixedWidth(publicKey.w.affineY)))
    }

    fun deviceKeyInfo(publicKey: ECPublicKey, keyAuthorizations: DataItem? = null): CborMap = CborMap().apply {
        put(UnicodeString("deviceKey"), coseKey(publicKey))
        keyAuthorizations?.let { put(UnicodeString("keyAuthorizations"), it) }
    }

    /** An mDL whose MSO is bound to [deviceKey], as IssuerSigned bytes. */
    fun issuerSigned(
        deviceKey: KeyPair,
        keyAuthorizations: DataItem? = null,
        create: (DataItem) -> String = { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(deviceKeyInfo = deviceKeyInfo)
        },
    ): ByteArray = Base64.getUrlDecoder().decode(
        create(deviceKeyInfo(deviceKey.public as ECPublicKey, keyAuthorizations))
    )

    /** SessionTranscript = [null, null, ["OpenID4VPHandover", SHA-256(CBOR([clientId, nonce, jwkThumbprint, responseUri]))]]. */
    fun sessionTranscript(session: Session): CborArray {
        val handoverInfo = CborArray().apply {
            add(UnicodeString(session.clientId))
            add(UnicodeString(session.nonce))
            add(session.jwkThumbprint?.let { ByteString(it) } ?: SimpleValue.NULL)
            add(UnicodeString(session.responseUri))
        }
        val hash = MessageDigest.getInstance("SHA-256").digest(encode(handoverInfo))
        return CborArray().apply {
            add(SimpleValue.NULL)
            add(SimpleValue.NULL)
            add(CborArray().apply {
                add(UnicodeString("OpenID4VPHandover"))
                add(ByteString(hash))
            })
        }
    }

    fun deviceResponse(
        documents: List<DocumentSpec>,
        version: String = "1.0",
        status: Long = 0,
        includeDocuments: Boolean = true,
        /** Encoded items sent after [documents], e.g. malformed ones. */
        rawDocuments: List<ByteArray> = emptyList(),
        documentErrors: DataItem? = null,
    ): String {
        val out = ByteArrayOutputStream()
        out.write(header(5, 2 + (if (includeDocuments) 1 else 0) + (if (documentErrors != null) 1 else 0)))
        out.write(encode(UnicodeString("version")))
        out.write(encode(UnicodeString(version)))
        if (includeDocuments) {
            out.write(encode(UnicodeString("documents")))
            out.write(header(4, documents.size + rawDocuments.size))
            documents.forEach { out.write(document(it)) }
            rawDocuments.forEach { out.write(it) }
        }
        documentErrors?.let {
            out.write(encode(UnicodeString("documentErrors")))
            out.write(encode(it))
        }
        out.write(encode(UnicodeString("status")))
        out.write(encode(UnsignedInteger(status)))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(out.toByteArray())
    }

    private fun document(spec: DocumentSpec): ByteArray {
        val deviceNameSpacesBytes = ByteString(spec.encodedDeviceNameSpaces).apply { setTag(24) }
        val deviceAuth = CborMap().apply {
            if (spec.authMode == DeviceAuthMode.SIGNATURE || spec.authMode == DeviceAuthMode.BOTH) {
                put(UnicodeString("deviceSignature"), deviceSignature(spec, deviceNameSpacesBytes))
            }
            if (spec.authMode == DeviceAuthMode.MAC || spec.authMode == DeviceAuthMode.BOTH) {
                put(UnicodeString("deviceMac"), deviceMac())
            }
        }
        val deviceSigned = CborMap().apply {
            put(UnicodeString("nameSpaces"), deviceNameSpacesBytes)
            put(UnicodeString("deviceAuth"), deviceAuth)
        }
        // Written by hand so issuerSigned keeps its exact wire bytes.
        return header(5, if (spec.errors == null) 3 else 4) +
            encode(UnicodeString("docType")) + encode(UnicodeString(spec.docType)) +
            encode(UnicodeString("issuerSigned")) + spec.issuerSigned +
            encode(UnicodeString("deviceSigned")) + encode(deviceSigned) +
            (spec.errors?.let { encode(UnicodeString("errors")) + encode(it) } ?: ByteArray(0))
    }

    private fun deviceSignature(spec: DocumentSpec, deviceNameSpacesBytes: ByteString): CborArray {
        val deviceAuthentication = CborArray().apply {
            add(UnicodeString("DeviceAuthentication"))
            add(sessionTranscript(spec.signedSession))
            add(UnicodeString(spec.docType))
            add(deviceNameSpacesBytes)
        }
        val payload = encode(ByteString(encode(deviceAuthentication)).apply { setTag(24) })
        val algItem: DataItem = if (spec.alg < 0) NegativeInteger(spec.alg) else UnsignedInteger(spec.alg)
        val protectedHeader = spec.encodedProtectedHeader
            ?: encode(CborMap().apply { put(UnsignedInteger(1), algItem) })
        val toBeSigned = encode(CborArray().apply {
            add(UnicodeString("Signature1"))
            add(ByteString(protectedHeader))
            add(ByteString(ByteArray(0)))
            add(ByteString(payload))
        })
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(spec.deviceKey.private)
            update(toBeSigned)
            sign()
        }
        val sequence = ASN1Sequence.getInstance(der)
        val signature = fixedWidth((sequence.getObjectAt(0) as ASN1Integer).positiveValue) +
            fixedWidth((sequence.getObjectAt(1) as ASN1Integer).positiveValue)
        return CborArray().apply {
            add(ByteString(protectedHeader))
            add(spec.unprotectedHeader)
            add(SimpleValue.NULL) // detached payload
            add(ByteString(signature))
            spec.deviceSignatureTag?.let { setTag(it) }
        }
    }

    /** A COSE_Mac0 placeholder (HMAC 256/256); its tag is never checked since deviceMac is rejected. */
    private fun deviceMac(): CborArray = CborArray().apply {
        add(ByteString(encode(CborMap().apply { put(UnsignedInteger(1), UnsignedInteger(5)) })))
        add(CborMap())
        add(SimpleValue.NULL)
        add(ByteString(ByteArray(32)))
    }

    fun encode(dataItem: DataItem): ByteArray =
        ByteArrayOutputStream().also { CborEncoder(it).encode(dataItem) }.toByteArray()

    private fun header(major: Int, length: Int): ByteArray {
        require(length < 24) { "test helper supports short headers only" }
        return byteArrayOf(((major shl 5) or length).toByte())
    }

    private fun fixedWidth(value: BigInteger): ByteArray {
        val bytes = value.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else it }
        return ByteArray(32 - bytes.size) + bytes
    }
}
