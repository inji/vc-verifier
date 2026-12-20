package io.mosip.vercred.vcverifier

import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_LIKELY_TAMPERED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import io.mosip.vercred.vcverifier.data.MsoMdocPresentationVerificationResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import testutils.MdlEdgeCaseTestDataGenerator
import testutils.MdlEdgeCaseTestDataGenerator.MDL_NAMESPACE
import testutils.MdocDeviceResponseTestDataGenerator
import testutils.MdocDeviceResponseTestDataGenerator.DEFAULT_SESSION
import testutils.MdocDeviceResponseTestDataGenerator.DeviceAuthMode
import testutils.MdocDeviceResponseTestDataGenerator.DocumentSpec
import testutils.MdocDeviceResponseTestDataGenerator.Session
import java.time.Instant
import java.util.Base64
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.Map as CborMap

internal class PresentationVerifierMsoMdocTest {

    private val generator = MdocDeviceResponseTestDataGenerator
    private val deviceKey = generator.newDeviceKeyPair()

    private fun verify(
        deviceResponse: String,
        session: Session = DEFAULT_SESSION,
    ): MsoMdocPresentationVerificationResult = PresentationVerifier().verifyMsoMdocPresentation(
        deviceResponse,
        session.clientId,
        session.nonce,
        session.jwkThumbprint,
        session.responseUri,
    )

    private fun document(
        issuerSigned: ByteArray = generator.issuerSigned(deviceKey),
        configure: (ByteArray) -> DocumentSpec = { DocumentSpec(it, deviceKey) },
    ) = configure(issuerSigned)

    @Test
    fun `valid presentation passes with issuer and holder proof and returns claims`() {
        val result = verify(generator.deviceResponse(listOf(document())))

        assertTrue(result.verificationResult.verificationStatus, result.verificationResult.verificationMessage)
        assertEquals("", result.verificationResult.verificationErrorCode)
        val doc = result.documentResults.single()
        assertEquals(MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE, doc.docType)
        assertTrue(doc.issuerProofResult!!.verificationStatus)
        assertTrue(doc.holderProofResult!!.verificationStatus)
        val claims = doc.issuerSignedClaims.getValue(MDL_NAMESPACE)
        assertEquals("Doe", claims["family_name"])
        assertEquals("1990-01-01", claims["birth_date"])
        assertTrue(doc.deviceSignedClaims.isEmpty())
    }

    @Test
    fun `unencrypted response verifies with a null jwkThumbprint on both sides`() {
        val session = DEFAULT_SESSION.copy(jwkThumbprint = null)
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, signedSession = session) }))

        assertTrue(verify(response, session).verificationResult.verificationStatus)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("replayedSessions")
    fun `response signed for another session fails the holder proof`(
        @Suppress("UNUSED_PARAMETER") name: String,
        signedSession: Session,
    ) {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, signedSession = signedSession) }))

        val result = verify(response, DEFAULT_SESSION)

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, result.verificationResult.verificationErrorCode)
        val doc = result.documentResults.single()
        assertTrue(doc.issuerProofResult!!.verificationStatus)
        assertFalse(doc.holderProofResult!!.verificationStatus)
        assertTrue(doc.issuerSignedClaims.isEmpty())
    }

    @Test
    fun `mDL copied to another wallet fails the holder proof`() {
        val otherWallet = generator.newDeviceKeyPair()
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, otherWallet) }))

        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, verify(response).verificationResult.verificationErrorCode)
    }

    @Test
    fun `tampered field fails the issuer proof and skips the holder proof`() {
        val issuerSigned = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                tamperedElement = "family_name" to UnicodeString("Mallory"),
            )
        }
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_LIKELY_TAMPERED, result.verificationResult.verificationErrorCode)
        assertFalse(result.documentResults.single().issuerProofResult!!.verificationStatus)
        assertNull(result.documentResults.single().holderProofResult)
    }

    @Test
    fun `hidden fields still pass and are not returned`() {
        val issuerSigned = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                discloseOnly = setOf("family_name", "birth_date"),
            )
        }
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertTrue(result.verificationResult.verificationStatus, result.verificationResult.verificationMessage)
        assertEquals(
            setOf("family_name", "birth_date"),
            result.documentResults.single().issuerSignedClaims.getValue(MDL_NAMESPACE).keys
        )
    }

    @Test
    fun `expired mDL with a valid holder proof is reported as expired`() {
        val now = Instant.now()
        val issuerSigned = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                signed = now.minusSeconds(10L * 86400),
                validFrom = now.minusSeconds(9L * 86400),
                validUntil = now.minusSeconds(86400),
            )
        }
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertTrue(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_VC_EXPIRED, result.verificationResult.verificationErrorCode)
        assertTrue(result.documentResults.single().holderProofResult!!.verificationStatus)
    }

    @Test
    fun `non-zero status fails with no documents verified`() {
        val result = verify(generator.deviceResponse(listOf(document()), status = 10))

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_DEVICE_RESPONSE_STATUS, result.verificationResult.verificationErrorCode)
        assertTrue(result.documentResults.isEmpty())
    }

    @Test
    fun `missing or empty documents fails`() {
        assertEquals(
            ERROR_CODE_DEVICE_RESPONSE_STATUS,
            verify(generator.deviceResponse(emptyList(), includeDocuments = false)).verificationResult.verificationErrorCode
        )
        assertEquals(
            ERROR_CODE_DEVICE_RESPONSE_STATUS,
            verify(generator.deviceResponse(emptyList())).verificationResult.verificationErrorCode
        )
    }

    @Test
    fun `deviceMac is rejected as an unsupported holder proof`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, authMode = DeviceAuthMode.MAC) }))

        val result = verify(response)

        assertEquals(ERROR_CODE_UNSUPPORTED_DEVICE_AUTH, result.verificationResult.verificationErrorCode)
        assertTrue(result.documentResults.single().issuerProofResult!!.verificationStatus)
    }

    @ParameterizedTest
    @MethodSource("invalidDeviceAuthModes")
    fun `deviceAuth with both or neither proof is invalid`(mode: DeviceAuthMode) {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, authMode = mode) }))

        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, verify(response).verificationResult.verificationErrorCode)
    }

    @Test
    fun `deviceSignature with an alg other than ES256 is rejected`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, alg = -35) }))

        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, verify(response).verificationResult.verificationErrorCode)
    }

    @Test
    fun `device-signed element without keyAuthorizations fails`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSignedAgeOver18()) }))

        val result = verify(response)

        assertEquals(ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT, result.verificationResult.verificationErrorCode)
    }

    @Test
    fun `device-signed element authorized by namespace passes and is returned separately`() {
        val keyAuthorizations = CborMap().apply {
            put(UnicodeString("nameSpaces"), CborArray().apply { add(UnicodeString(MDL_NAMESPACE)) })
        }
        val issuerSigned = generator.issuerSigned(deviceKey, keyAuthorizations)
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSignedAgeOver18()) })
        )

        val result = verify(response)

        assertTrue(result.verificationResult.verificationStatus, result.verificationResult.verificationMessage)
        assertEquals(true, result.documentResults.single().deviceSignedClaims.getValue(MDL_NAMESPACE)["age_over_18"])
    }

    @Test
    fun `device-signed element authorization by dataElements is per element`() {
        fun keyAuthorizations(vararg elements: String) = CborMap().apply {
            put(UnicodeString("dataElements"), CborMap().apply {
                put(UnicodeString(MDL_NAMESPACE), CborArray().apply { elements.forEach { add(UnicodeString(it)) } })
            })
        }
        fun responseWith(auth: CborMap) = generator.deviceResponse(
            listOf(document(generator.issuerSigned(deviceKey, auth)) {
                DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSignedAgeOver18())
            })
        )

        assertTrue(verify(responseWith(keyAuthorizations("age_over_18"))).verificationResult.verificationStatus)
        assertEquals(
            ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT,
            verify(responseWith(keyAuthorizations("age_over_21"))).verificationResult.verificationErrorCode
        )
    }

    @Test
    fun `every document is verified and the first failure is reported`() {
        val otherWallet = generator.newDeviceKeyPair()
        val good = document()
        val copied = document { DocumentSpec(it, otherWallet) }

        val bothGood = verify(generator.deviceResponse(listOf(good, document())))
        assertTrue(bothGood.verificationResult.verificationStatus)
        assertEquals(2, bothGood.documentResults.size)

        val secondBad = verify(generator.deviceResponse(listOf(good, copied)))
        assertFalse(secondBad.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, secondBad.verificationResult.verificationErrorCode)
        assertTrue(secondBad.documentResults[0].verificationResult.verificationStatus)
        assertFalse(secondBad.documentResults[1].verificationResult.verificationStatus)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malformedDocuments")
    fun `malformed document keeps its slot and the results of the other documents`(
        @Suppress("UNUSED_PARAMETER") name: String,
        malformedDocument: ByteArray,
    ) {
        val result = verify(appendDocument(generator.deviceResponse(listOf(document())), malformedDocument))

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.verificationResult.verificationErrorCode)
        assertEquals(2, result.documentResults.size)
        assertTrue(result.documentResults[0].verificationResult.verificationStatus)
        assertEquals(
            ERROR_CODE_INVALID_DEVICE_RESPONSE,
            result.documentResults[1].verificationResult.verificationErrorCode
        )
    }

    @Test
    fun `tagged null in one response does not affect the next presentation`() {
        val taggedNull = Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(0xc0.toByte(), 0xf6.toByte()))
        val response = generator.deviceResponse(listOf(document()))

        assertEquals(ERROR_CODE_INVALID_DEVICE_RESPONSE, verify(taggedNull).verificationResult.verificationErrorCode)
        val result = verify(response).verificationResult

        assertTrue(result.verificationStatus, result.verificationMessage)
    }

    @Test
    fun `Document docType that differs from the MSO docType fails`() {
        val response = generator.deviceResponse(
            listOf(document { DocumentSpec(it, deviceKey, docType = "org.iso.23220.photoid.1") })
        )

        val result = verify(response)

        assertEquals(ERROR_CODE_INVALID_DOC_TYPE, result.verificationResult.verificationErrorCode)
        assertNull(result.documentResults.single().holderProofResult)
    }

    @Test
    fun `MSO without a usable deviceKey fails the holder proof`() {
        val issuerSigned = Base64.getUrlDecoder().decode(MdlEdgeCaseTestDataGenerator.create())
        val response = generator.deviceResponse(listOf(DocumentSpec(issuerSigned, deviceKey)))

        assertEquals(ERROR_CODE_INVALID_DEVICE_KEY, verify(response).verificationResult.verificationErrorCode)
    }

    @ParameterizedTest
    @MethodSource("malformedDeviceResponses")
    fun `malformed DeviceResponse is rejected`(deviceResponse: String) {
        val result = verify(deviceResponse)

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.verificationResult.verificationErrorCode)
        assertTrue(result.documentResults.isEmpty())
    }

    @ParameterizedTest
    @ValueSource(strings = ["1.1", "2.0"])
    fun `DeviceResponse version other than 1_0 is rejected`(version: String) {
        val result = verify(generator.deviceResponse(listOf(document()), version = version))

        assertEquals(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.verificationResult.verificationErrorCode)
    }

    /** Adds a raw item to the one-element `documents` array, which is followed by only `"status": 0`. */
    private fun appendDocument(deviceResponse: String, document: ByteArray): String {
        val bytes = Base64.getUrlDecoder().decode(deviceResponse)
        val documentsHeader = String(bytes, Charsets.ISO_8859_1).indexOf("documents") + "documents".length
        bytes[documentsHeader] = 0x82.toByte()
        val statusStart = bytes.size - ("status".length + 2)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            bytes.copyOfRange(0, statusStart) + document + bytes.copyOfRange(statusStart, bytes.size)
        )
    }

    private fun deviceSignedAgeOver18() = CborMap().apply {
        put(UnicodeString(MDL_NAMESPACE), CborMap().apply {
            put(UnicodeString("age_over_18"), co.nstant.`in`.cbor.model.SimpleValue.TRUE)
        })
    }

    companion object {
        @JvmStatic
        fun replayedSessions() = listOf(
            Arguments.of("wrong nonce", DEFAULT_SESSION.copy(nonce = "another-nonce")),
            Arguments.of("wrong clientId", DEFAULT_SESSION.copy(clientId = "x509_san_dns:attacker.example.com")),
            Arguments.of("wrong responseUri", DEFAULT_SESSION.copy(responseUri = "https://attacker.example.com/cb")),
            Arguments.of("wrong jwkThumbprint", DEFAULT_SESSION.copy(jwkThumbprint = ByteArray(32) { 7 })),
            Arguments.of("unencrypted session", DEFAULT_SESSION.copy(jwkThumbprint = null)),
        )

        @JvmStatic
        fun invalidDeviceAuthModes() = listOf(DeviceAuthMode.BOTH, DeviceAuthMode.NONE)

        @JvmStatic
        fun malformedDocuments() = listOf(
            Arguments.of("document is not a map", byteArrayOf(0)),
            Arguments.of(
                "deviceSigned is not a map",
                MdocDeviceResponseTestDataGenerator.encode(CborMap().apply {
                    put(UnicodeString("docType"), UnicodeString(MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE))
                    put(UnicodeString("issuerSigned"), CborMap())
                    put(UnicodeString("deviceSigned"), UnsignedInteger(0))
                })
            ),
        )

        @JvmStatic
        fun malformedDeviceResponses(): List<String> {
            val encoder = Base64.getUrlEncoder().withoutPadding()
            return listOf(
                "not base64url!!",
                encoder.encodeToString(byteArrayOf(0xff.toByte())),
                // A CBOR array, not a map.
                encoder.encodeToString(byteArrayOf(0x80.toByte())),
                // {"version": "1.0"} with no status.
                encoder.encodeToString(MdocDeviceResponseTestDataGenerator.encode(CborMap().apply {
                    put(UnicodeString("version"), UnicodeString("1.0"))
                })),
            )
        }
    }
}
