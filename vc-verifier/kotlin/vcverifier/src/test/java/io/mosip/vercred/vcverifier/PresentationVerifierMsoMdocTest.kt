package io.mosip.vercred.vcverifier

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mockk.every
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.unmockkConstructor
import io.mockk.unmockkObject
import io.mockk.verify as verifyCalls
import io.mosip.vercred.vcverifier.constants.CredentialFormat
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_DEVICE_RESPONSE_STATUS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_HOLDER_PROOF_NOT_CHECKED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_RESPONSE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_LIKELY_TAMPERED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_UNSUPPORTED_DEVICE_AUTH
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_MULTIPLE_DOCUMENTS
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_DEVICE_RESPONSE_REPEATED_KEY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUER_SIGNED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_UNSUPPORTED_DEVICE_SIGNATURE_CRIT
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.constants.MsoMdocStatusConstants.STATUS_PURPOSE_REVOCATION
import io.mosip.vercred.vcverifier.data.PresentationVerificationResultV2
import io.mosip.vercred.vcverifier.data.VerificationResult
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient
import io.mosip.vercred.vcverifier.presentationverifier.msomdoc.MsoMdocHolderProofVerifier
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator.MDL_NAMESPACE
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator.DEFAULT_SESSION
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator.DeviceAuthMode
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator.DocumentSpec
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocDeviceResponseTestDataGenerator.Session
import io.mosip.vercred.vcverifier.testHelpers.MsoMdocStatusListFixtures
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import testutils.mockHttpBytesResponse
import com.nimbusds.jose.jwk.JWK
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.Map as CborMap

internal class PresentationVerifierMsoMdocTest {

    private val generator = MsoMdocDeviceResponseTestDataGenerator
    private val deviceKey = generator.newDeviceKeyPair()

    private fun verify(
        deviceResponse: String,
        session: Session = DEFAULT_SESSION,
    ): PresentationVerificationResultV2 = PresentationVerifier().verifyDeviceResponse(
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
    fun `valid presentation passes the issuer and holder proofs and returns issuerSigned as the vc`() {
        val issuerSigned = generator.issuerSigned(deviceKey)
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertSuccess(result.proofVerificationResult)
        val vcResult = result.vcResults.single()
        assertSuccess(vcResult.verificationResult)
        assertArrayEquals(issuerSigned, Base64.getUrlDecoder().decode(vcResult.vc))
        val credentialResult = CredentialsVerifier().verify(vcResult.vc, CredentialFormat.MSO_MDOC)
        assertTrue(credentialResult.verificationStatus, credentialResult.verificationMessage)
    }

    @Test
    fun `unencrypted response verifies with a null jwkThumbprint on both sides`() {
        val session = DEFAULT_SESSION.copy(jwkThumbprint = null)
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, signedSession = session) }))

        assertSuccess(verify(response, session).proofVerificationResult)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("replayedSessions")
    fun `response signed for another session fails the holder proof`(
        @Suppress("UNUSED_PARAMETER") name: String,
        signedSession: Session,
    ) {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, signedSession = signedSession) }))

        val result = verify(response, DEFAULT_SESSION)

        assertFailure(ERROR_CODE_INVALID_DEVICE_SIGNATURE, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `mDL copied to another wallet fails the holder proof`() {
        val otherWallet = generator.newDeviceKeyPair()
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, otherWallet) }))

        assertFailure(ERROR_CODE_INVALID_DEVICE_SIGNATURE, verify(response).proofVerificationResult)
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

        assertFailure(ERROR_CODE_LIKELY_TAMPERED, result.vcResults.single().verificationResult)
        assertFailure(ERROR_CODE_HOLDER_PROOF_NOT_CHECKED, result.proofVerificationResult)
    }

    @Test
    fun `tampered field with an invalid deviceSignature fails both proofs`() {
        val issuerSigned = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                tamperedElement = "family_name" to UnicodeString("Mallory"),
            )
        }
        val replayed = DEFAULT_SESSION.copy(nonce = "another-nonce")
        val result = verify(
            generator.deviceResponse(listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, signedSession = replayed) }))
        )

        assertFailure(ERROR_CODE_LIKELY_TAMPERED, result.vcResults.single().verificationResult)
        assertFalse(result.proofVerificationResult.verificationStatus)
    }

    @Test
    fun `hidden fields still pass and are not in the vc`() {
        val issuerSigned = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                discloseOnly = setOf("family_name", "birth_date"),
            )
        }
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertSuccess(result.proofVerificationResult)
        val vcResult = result.vcResults.single()
        assertSuccess(vcResult.verificationResult)
        assertEquals(setOf("family_name", "birth_date"), disclosedElements(vcResult.vc))
    }

    @Test
    fun `expired mDL with a valid holder proof is reported as expired`() {
        val result = verify(generator.deviceResponse(listOf(document(expiredIssuerSigned()))))

        val vcResult = result.vcResults.single().verificationResult
        assertTrue(vcResult.verificationStatus)
        assertEquals(ERROR_CODE_VC_EXPIRED, vcResult.verificationErrorCode)
        assertSuccess(result.proofVerificationResult)
    }

    @Test
    fun `expired mDL with an invalid deviceSignature is expired and fails the holder proof`() {
        val replayed = DEFAULT_SESSION.copy(nonce = "another-nonce")
        val response = generator.deviceResponse(
            listOf(document(expiredIssuerSigned()) { DocumentSpec(it, deviceKey, signedSession = replayed) })
        )

        val result = verify(response)

        assertFailure(ERROR_CODE_INVALID_DEVICE_SIGNATURE, result.proofVerificationResult)
        val vcResult = result.vcResults.single().verificationResult
        assertTrue(vcResult.verificationStatus)
        assertEquals(ERROR_CODE_VC_EXPIRED, vcResult.verificationErrorCode)
    }

    @Test
    fun `non-zero status fails with no documents verified`() {
        val result = verify(generator.deviceResponse(listOf(document()), status = 10))

        assertFailure(ERROR_CODE_DEVICE_RESPONSE_STATUS, result.proofVerificationResult)
        assertTrue(result.vcResults.isEmpty())
    }

    @Test
    fun `missing or empty documents fails`() {
        assertEquals(
            ERROR_CODE_DEVICE_RESPONSE_STATUS,
            verify(generator.deviceResponse(emptyList(), includeDocuments = false)).proofVerificationResult.verificationErrorCode
        )
        assertEquals(
            ERROR_CODE_DEVICE_RESPONSE_STATUS,
            verify(generator.deviceResponse(emptyList())).proofVerificationResult.verificationErrorCode
        )
    }

    @Test
    fun `deviceMac is rejected as an unsupported holder proof`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, authMode = DeviceAuthMode.MAC) }))

        val result = verify(response)

        assertFailure(ERROR_CODE_UNSUPPORTED_DEVICE_AUTH, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @ParameterizedTest
    @MethodSource("invalidDeviceAuthModes")
    fun `deviceAuth with both or neither proof is invalid`(mode: DeviceAuthMode) {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, authMode = mode) }))

        assertFailure(ERROR_CODE_INVALID_DEVICE_AUTH, verify(response).proofVerificationResult)
    }

    @Test
    fun `deviceSignature with an alg other than ES256 is rejected`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, alg = -35) }))

        assertFailure(ERROR_CODE_INVALID_DEVICE_AUTH, verify(response).proofVerificationResult)
    }

    @Test
    fun `device-signed element without keyAuthorizations fails`() {
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSignedAgeOver18()) }))

        val result = verify(response)

        assertFailure(ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `device-signed element authorized by namespace passes`() {
        val keyAuthorizations = CborMap().apply {
            put(UnicodeString("nameSpaces"), CborArray().apply { add(UnicodeString(MDL_NAMESPACE)) })
        }
        val issuerSigned = generator.issuerSigned(deviceKey, keyAuthorizations)
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSignedAgeOver18()) })
        )

        val result = verify(response)

        assertSuccess(result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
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

        assertSuccess(verify(responseWith(keyAuthorizations("age_over_18"))).proofVerificationResult)
        assertFailure(
            ERROR_CODE_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT,
            verify(responseWith(keyAuthorizations("age_over_21"))).proofVerificationResult
        )
    }

    @Test
    fun `DeviceResponse with more than one document is rejected, even when every document is valid`() {
        val otherWallet = generator.newDeviceKeyPair()
        val good = document()
        val copied = document { DocumentSpec(it, otherWallet) }

        for (documents in listOf(listOf(good, document()), listOf(good, copied))) {
            val result = verify(generator.deviceResponse(documents))

            assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
            assertEquals(ERROR_MESSAGE_DEVICE_RESPONSE_MULTIPLE_DOCUMENTS, result.proofVerificationResult.verificationMessage)
            assertTrue(result.vcResults.isEmpty())
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("documentsWithRepeatedIntegerKey")
    fun `repeated integer key rejects the DeviceResponse`(
        @Suppress("UNUSED_PARAMETER") name: String,
        document: ByteArray,
    ) {
        val result = verify(generator.deviceResponse(emptyList(), rawDocuments = listOf(document)))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertEquals(ERROR_MESSAGE_DEVICE_RESPONSE_REPEATED_KEY, result.proofVerificationResult.verificationMessage)
        assertTrue(result.vcResults.isEmpty())
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malformedDocuments")
    fun `malformed document rejects the DeviceResponse`(
        @Suppress("UNUSED_PARAMETER") name: String,
        malformedDocument: ByteArray,
    ) {
        val result = verify(generator.deviceResponse(emptyList(), rawDocuments = listOf(malformedDocument)))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertTrue(result.vcResults.isEmpty())
    }

    @Test
    fun `holder proof not checked is a new result for every presentation`() {
        val tampered = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                tamperedElement = "family_name" to UnicodeString("Mallory"),
            )
        }
        val response = generator.deviceResponse(listOf(document(tampered)))

        verify(response).proofVerificationResult.verificationStatus = true

        assertFailure(ERROR_CODE_HOLDER_PROOF_NOT_CHECKED, verify(response).proofVerificationResult)
    }

    @Test
    fun `tagged null in one response does not affect the next presentation`() {
        val taggedNull = Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(0xc0.toByte(), 0xf6.toByte()))
        val response = generator.deviceResponse(listOf(document()))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, verify(taggedNull).proofVerificationResult)

        assertSuccess(verify(response).proofVerificationResult)
    }

    @Test
    fun `Document docType that differs from the MSO docType fails`() {
        val response = generator.deviceResponse(
            listOf(document { DocumentSpec(it, deviceKey, docType = "org.iso.23220.photoid.1") })
        )

        val result = verify(response)

        assertFailure(ERROR_CODE_INVALID_DOC_TYPE, result.vcResults.single().verificationResult)
        assertFailure(ERROR_CODE_HOLDER_PROOF_NOT_CHECKED, result.proofVerificationResult)
    }

    @Test
    fun `MSO without a usable deviceKey fails the holder proof`() {
        val issuerSigned = Base64.getUrlDecoder().decode(MdlEdgeCaseTestDataGenerator.create())
        val response = generator.deviceResponse(listOf(DocumentSpec(issuerSigned, deviceKey)))

        assertFailure(ERROR_CODE_INVALID_DEVICE_KEY, verify(response).proofVerificationResult)
    }

    @ParameterizedTest
    @MethodSource("malformedDeviceResponses")
    fun `malformed DeviceResponse is rejected`(deviceResponse: String) {
        val result = verify(deviceResponse)

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertTrue(result.vcResults.isEmpty())
    }

    @ParameterizedTest
    @ValueSource(strings = ["2.0", "0.9", "1", "1.x", ""])
    fun `DeviceResponse version with a major other than 1 is rejected`(version: String) {
        val result = verify(generator.deviceResponse(listOf(document()), version = version))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertTrue(result.vcResults.isEmpty())
    }

    @Test
    fun `DeviceResponse with a later 1_x minor version is accepted, as for the MSO version`() {
        val result = verify(generator.deviceResponse(listOf(document()), version = "1.1"))

        assertSuccess(result.proofVerificationResult)
    }

    // issuerSigned structure

    @ParameterizedTest
    @ValueSource(strings = ["ISSUER_SIGNED", "DOCUMENTS"])
    fun `issuerSigned that nests a credential wrapper shape is rejected`(shape: String) {
        val wrapped = generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                shape = MdlEdgeCaseTestDataGenerator.Shape.valueOf(shape),
                deviceKeyInfo = deviceKeyInfo,
            )
        }

        assertInvalidIssuerSigned(wrapped)
    }

    @Test
    fun `issuerSigned with a key beside issuerAuth and nameSpaces is rejected`() {
        val issuerSigned = decodeMap(generator.issuerSigned(deviceKey))
        issuerSigned.put(UnicodeString("docType"), UnicodeString(MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE))

        assertInvalidIssuerSigned(generator.encode(issuerSigned))
    }

    @Test
    fun `issuerSigned without issuerAuth is rejected`() {
        val issuerSigned = decodeMap(generator.issuerSigned(deviceKey))
        issuerSigned.remove(UnicodeString("issuerAuth"))

        assertInvalidIssuerSigned(generator.encode(issuerSigned))
    }

    @Test
    fun `issuerSigned without nameSpaces passes`() {
        val issuerSigned = decodeMap(generator.issuerSigned(deviceKey))
        issuerSigned.remove(UnicodeString("nameSpaces"))

        val result = verify(generator.deviceResponse(listOf(document(generator.encode(issuerSigned)))))

        assertSuccess(result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `issuerSigned with empty nameSpaces passes`() {
        val issuerSigned = decodeMap(generator.issuerSigned(deviceKey))
        issuerSigned.put(UnicodeString("nameSpaces"), CborMap())

        val result = verify(generator.deviceResponse(listOf(document(generator.encode(issuerSigned)))))

        assertSuccess(result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `issuerSigned whose nameSpaces is not a map is rejected`() {
        val issuerSigned = decodeMap(generator.issuerSigned(deviceKey))
        issuerSigned.put(UnicodeString("nameSpaces"), UnsignedInteger(0))

        assertInvalidIssuerSigned(generator.encode(issuerSigned))
    }

    @Test
    fun `indefinite-length issuerSigned is rejected`() {
        val definite = generator.issuerSigned(deviceKey)
        assertEquals(0xa2.toByte(), definite[0])
        val indefinite = byteArrayOf(0xbf.toByte()) + definite.drop(1) + 0xff.toByte()

        val result = verify(generator.deviceResponse(listOf(document(indefinite))))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertTrue(result.vcResults.isEmpty())
    }

    @Test
    fun `strict profile also applies to presentations`() {
        fun response(includeKeyUsage: Boolean) = generator.deviceResponse(
            listOf(document(generator.issuerSigned(deviceKey) { deviceKeyInfo ->
                MdlEdgeCaseTestDataGenerator.create(includeKeyUsage = includeKeyUsage, deviceKeyInfo = deviceKeyInfo)
            }))
        )
        fun verifyWith(response: String, strict: Boolean) = PresentationVerifier().verifyDeviceResponse(
            response,
            DEFAULT_SESSION.clientId,
            DEFAULT_SESSION.nonce,
            DEFAULT_SESSION.jwkThumbprint,
            DEFAULT_SESSION.responseUri,
            mdocStrictProfile = strict,
        ).vcResults.single().verificationResult

        val withoutKeyUsage = response(includeKeyUsage = false)
        assertTrue(verifyWith(withoutKeyUsage, strict = false).verificationStatus)
        assertEquals(
            ERROR_CODE_INVALID_DS_CERT_KEY_USAGE,
            verifyWith(withoutKeyUsage, strict = true).verificationErrorCode
        )
        val conformant = verifyWith(response(includeKeyUsage = true), strict = true)
        assertTrue(conformant.verificationStatus, conformant.verificationMessage)
    }

    // deviceSigned structure

    @Test
    fun `deviceSignature tagged as COSE_Sign1 is accepted`() {
        val response = generator.deviceResponse(
            listOf(document { DocumentSpec(it, deviceKey, deviceSignatureTag = 18) })
        )

        assertSuccess(verify(response).proofVerificationResult)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidDeviceNameSpaces")
    fun `invalid DeviceNameSpaces is rejected even when signed and authorized`(
        @Suppress("UNUSED_PARAMETER") name: String,
        encodedDeviceNameSpaces: ByteArray,
    ) {
        val issuerSigned = generator.issuerSigned(deviceKey, authorizeMdlNameSpace())
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) {
                DocumentSpec(it, deviceKey, encodedDeviceNameSpaces = encodedDeviceNameSpaces)
            })
        )

        val result = verify(response)

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `device-signed element identifiers that differ only by a tag are rejected`() {
        val taggedIdentifier = UnicodeString("age_over_18").also { it.setTag(42) }
        val deviceSigned = CborMap().apply {
            put(UnicodeString(MDL_NAMESPACE), CborMap().apply {
                put(UnicodeString("age_over_18"), SimpleValue.TRUE)
                put(taggedIdentifier, SimpleValue.FALSE)
            })
        }
        val issuerSigned = generator.issuerSigned(deviceKey, authorizeMdlNameSpace())
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSigned) })
        )

        val result = verify(response)

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `device-signed namespaces that differ only by a tag are rejected`() {
        val taggedNamespace = UnicodeString(MDL_NAMESPACE).also { it.setTag(42) }
        val deviceSigned = CborMap().apply {
            put(UnicodeString(MDL_NAMESPACE), CborMap().apply { put(UnicodeString("age_over_18"), SimpleValue.TRUE) })
            put(taggedNamespace, CborMap().apply { put(UnicodeString("age_over_21"), SimpleValue.FALSE) })
        }
        val issuerSigned = generator.issuerSigned(deviceKey, authorizeMdlNameSpace())
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSigned) })
        )

        val result = verify(response)

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `element both issuer-signed and device-signed passes and the vc keeps the issuer-signed value`() {
        val deviceSigned = CborMap().apply {
            put(UnicodeString(MDL_NAMESPACE), CborMap().apply {
                put(UnicodeString("family_name"), UnicodeString("Mallory"))
            })
        }
        val issuerSigned = generator.issuerSigned(deviceKey, authorizeMdlNameSpace())
        val response = generator.deviceResponse(
            listOf(document(issuerSigned) { DocumentSpec(it, deviceKey, deviceNameSpaces = deviceSigned) })
        )

        val result = verify(response)

        assertSuccess(result.proofVerificationResult)
        val vc = result.vcResults.single()
        assertSuccess(vc.verificationResult)
        assertArrayEquals(issuerSigned, Base64.getUrlDecoder().decode(vc.vc))
    }

    // Errors reported by the wallet

    @Test
    fun `errors and documentErrors from the wallet do not change the result`() {
        val documentErrors = CborArray().apply {
            add(CborMap().apply { put(UnicodeString("org.iso.23220.photoid.1"), UnsignedInteger(0)) })
            add(UnicodeString("malformed entry"))
        }
        val errors = CborMap().apply {
            put(UnicodeString(MDL_NAMESPACE), CborMap().apply { put(UnicodeString("age_over_18"), UnsignedInteger(0)) })
        }
        val response = generator.deviceResponse(
            listOf(document { DocumentSpec(it, deviceKey, errors = errors) }),
            documentErrors = documentErrors,
        )

        val result = verify(response)

        assertSuccess(result.proofVerificationResult)
        assertSuccess(result.vcResults.single().verificationResult)
    }

    @Test
    fun `deviceSignature protected header with a repeated key is rejected`() {
        // {1: -7, 1: -7}, signed as sent.
        val repeatedAlg = byteArrayOf(0xa2.toByte(), 0x01, 0x26, 0x01, 0x26)
        val response = generator.deviceResponse(
            listOf(document { DocumentSpec(it, deviceKey, encodedProtectedHeader = repeatedAlg) })
        )

        assertFailure(ERROR_CODE_INVALID_DEVICE_AUTH, verify(response).proofVerificationResult)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("unsupportedCriticalHeaders")
    fun `deviceSignature with a critical header that is not supported is rejected`(
        @Suppress("UNUSED_PARAMETER") name: String,
        protectedHeader: CborMap,
        unprotectedHeader: CborMap,
    ) {
        // Signed as sent, so only the crit check can fail it.
        val response = generator.deviceResponse(listOf(document {
            DocumentSpec(
                it,
                deviceKey,
                encodedProtectedHeader = generator.encode(protectedHeader),
                unprotectedHeader = unprotectedHeader,
            )
        }))

        val holderProof = verify(response).proofVerificationResult

        assertFalse(holderProof.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DEVICE_AUTH, holderProof.verificationErrorCode)
        assertEquals(ERROR_MESSAGE_UNSUPPORTED_DEVICE_SIGNATURE_CRIT, holderProof.verificationMessage)
    }

    @Test
    fun `deviceSignature whose crit lists only alg passes`() {
        val protectedHeader = coseHeader(1L to NegativeInteger(-7), 2L to coseLabels(1))
        val response = generator.deviceResponse(listOf(document {
            DocumentSpec(it, deviceKey, encodedProtectedHeader = generator.encode(protectedHeader))
        }))

        assertSuccess(verify(response).proofVerificationResult)
    }

    @Test
    fun `unexpected exception in the holder proof fails only the holder proof`() {
        val response = generator.deviceResponse(listOf(document()))
        mockkConstructor(MsoMdocHolderProofVerifier::class)
        try {
            every { anyConstructed<MsoMdocHolderProofVerifier>().toPublicKey(any()) } throws IllegalStateException("boom")

            val result = verify(response)

            assertFailure(ERROR_CODE_VERIFICATION_FAILED, result.proofVerificationResult)
            assertSuccess(result.vcResults.single().verificationResult)
        } finally {
            unmockkConstructor(MsoMdocHolderProofVerifier::class)
        }
    }

    // Session values

    @ParameterizedTest(name = "{0}")
    @MethodSource("unusableSessions")
    fun `unusable session value is reported to the caller`(
        @Suppress("UNUSED_PARAMETER") name: String,
        session: Session,
    ) {
        val response = generator.deviceResponse(listOf(document()))

        assertThrows<IllegalArgumentException> { verify(response, session) }
    }

    /**
     * The Nimbus call shown in the doc page, on the P-256 key from RFC 7517 Appendix A.1, hashed by hand
     * over its RFC 7638 canonical members.
     */
    @Test
    fun `Nimbus JWK thumbprint matches the RFC 7638 digest and works as jwkThumbprint`() {
        val x = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
        val y = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
        val jwk = """{"kty":"EC","crv":"P-256","x":"$x","y":"$y","use":"enc","kid":"1"}"""
        val canonical = """{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}"""

        val thumbprint = JWK.parse(jwk).computeThumbprint().decode()

        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray()), thumbprint)
        val session = DEFAULT_SESSION.copy(jwkThumbprint = thumbprint)
        val response = generator.deviceResponse(listOf(document { DocumentSpec(it, deviceKey, signedSession = session) }))
        assertSuccess(verify(response, session).proofVerificationResult)
    }

    // Credential status

    @ParameterizedTest
    @ValueSource(booleans = [true, false])
    fun `credential status is returned beside the presentation result`(active: Boolean) {
        val result = withStatusList(active) { verifyWithStatus(generator.deviceResponse(listOf(statusDocument()))) }

        assertSuccess(result.proofVerificationResult)
        val vcResult = result.vcResults.single()
        assertSuccess(vcResult.verificationResult)
        val status = vcResult.credentialStatus.getValue(STATUS_PURPOSE_REVOCATION)
        assertEquals(active, status.isValid)
        assertNull(status.error)
    }

    @Test
    fun `credential status is not fetched for a document whose issuer proof failed`() {
        val wrongDocType = statusDocument(docType = MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE)

        withStatusList(active = true) {
            val result = verifyWithStatus(generator.deviceResponse(listOf(wrongDocType)))

            assertFailure(ERROR_CODE_INVALID_DOC_TYPE, result.vcResults.single().verificationResult)
            assertTrue(result.vcResults.single().credentialStatus.isEmpty())
            verifyCalls(exactly = 0) { NetworkManagerClient.sendHTTPRequestForBytes(any(), any(), any()) }
        }
    }

    @Test
    fun `credential status is returned when only the holder proof failed`() {
        val replayed = statusDocument(DEFAULT_SESSION.copy(nonce = "another-nonce"))

        val result = withStatusList(active = true) { verifyWithStatus(generator.deviceResponse(listOf(replayed))) }

        assertFailure(ERROR_CODE_INVALID_DEVICE_SIGNATURE, result.proofVerificationResult)
        assertTrue(result.vcResults.single().credentialStatus.getValue(STATUS_PURPOSE_REVOCATION).isValid)
    }

    @Test
    fun `credential status is empty when the MSO has no status list`() {
        val result = verifyWithStatus(generator.deviceResponse(listOf(document())))

        assertSuccess(result.proofVerificationResult)
        assertTrue(result.vcResults.single().credentialStatus.isEmpty())
    }

    private fun statusDocument(
        signedSession: Session = DEFAULT_SESSION,
        docType: String = MsoMdocStatusListFixtures.DOC_TYPE,
    ): DocumentSpec {
        val credential = MsoMdocStatusListFixtures.mdocWithStatus(
            deviceKeyInfo = generator.deviceKeyInfo(deviceKey.public as ECPublicKey)
        )
        val issuerSigned = decodeMap(Base64.getUrlDecoder().decode(credential)).get(UnicodeString("issuerSigned"))
        return DocumentSpec(
            generator.encode(issuerSigned),
            deviceKey,
            docType = docType,
            signedSession = signedSession,
        )
    }

    private fun <T> withStatusList(active: Boolean, block: () -> T): T {
        mockkObject(NetworkManagerClient.Companion)
        try {
            val cwt = MsoMdocStatusListFixtures.statusListCwt(bits = 1, valuesAtIndex = intArrayOf(if (active) 0 else 1))
            mockHttpBytesResponse(MsoMdocStatusListFixtures.STATUS_URI, cwt)
            return block()
        } finally {
            unmockkObject(NetworkManagerClient.Companion)
        }
    }

    private fun verifyWithStatus(deviceResponse: String) =
        PresentationVerifier().verifyDeviceResponseAndGetCredentialStatus(
            deviceResponse,
            DEFAULT_SESSION.clientId,
            DEFAULT_SESSION.nonce,
            DEFAULT_SESSION.jwkThumbprint,
            DEFAULT_SESSION.responseUri,
        )

    private fun assertInvalidIssuerSigned(issuerSigned: ByteArray) {
        val result = verify(generator.deviceResponse(listOf(document(issuerSigned))))

        assertFailure(ERROR_CODE_INVALID_DEVICE_RESPONSE, result.proofVerificationResult)
        assertEquals(ERROR_MESSAGE_INVALID_ISSUER_SIGNED, result.proofVerificationResult.verificationMessage)
        assertTrue(result.vcResults.isEmpty())
    }

    private fun assertSuccess(result: VerificationResult) {
        assertTrue(result.verificationStatus, result.verificationMessage)
        assertEquals("", result.verificationErrorCode, result.verificationMessage)
    }

    private fun assertFailure(errorCode: String, result: VerificationResult) {
        assertFalse(result.verificationStatus, result.verificationMessage)
        assertEquals(errorCode, result.verificationErrorCode, result.verificationMessage)
    }

    private fun expiredIssuerSigned(): ByteArray {
        val now = Instant.now()
        return generator.issuerSigned(deviceKey) { deviceKeyInfo ->
            MdlEdgeCaseTestDataGenerator.create(
                deviceKeyInfo = deviceKeyInfo,
                signed = now.minusSeconds(10L * 86400),
                validFrom = now.minusSeconds(9L * 86400),
                validUntil = now.minusSeconds(86400),
            )
        }
    }

    /** The element identifiers of the mDL namespace in a vc (an encoded IssuerSigned). */
    private fun disclosedElements(vc: String): Set<String> {
        val nameSpaces = decodeMap(Base64.getUrlDecoder().decode(vc)).get(UnicodeString("nameSpaces")) as CborMap
        return (nameSpaces.get(UnicodeString(MDL_NAMESPACE)) as CborArray).dataItems.map { item ->
            val decoded = decodeMap((item as ByteString).bytes)
            (decoded.get(UnicodeString("elementIdentifier")) as UnicodeString).string
        }.toSet()
    }

    private fun decodeMap(bytes: ByteArray) = CborDataItemUtils.fromByteArray(bytes) as CborMap

    private fun authorizeMdlNameSpace() = CborMap().apply {
        put(UnicodeString("nameSpaces"), CborArray().apply { add(UnicodeString(MDL_NAMESPACE)) })
    }

    private fun deviceSignedAgeOver18() = CborMap().apply {
        put(UnicodeString(MDL_NAMESPACE), CborMap().apply {
            put(UnicodeString("age_over_18"), SimpleValue.TRUE)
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
        fun unusableSessions() = listOf(
            Arguments.of("blank clientId", DEFAULT_SESSION.copy(clientId = " ")),
            Arguments.of("blank nonce", DEFAULT_SESSION.copy(nonce = "")),
            Arguments.of("blank responseUri", DEFAULT_SESSION.copy(responseUri = "")),
            Arguments.of(
                "base64url text of the thumbprint",
                DEFAULT_SESSION.copy(
                    jwkThumbprint = Base64.getUrlEncoder().withoutPadding().encode(DEFAULT_SESSION.jwkThumbprint)
                )
            ),
        )

        @JvmStatic
        fun invalidDeviceNameSpaces(): List<Arguments> {
            fun encode(item: DataItem) = MsoMdocDeviceResponseTestDataGenerator.encode(item)
            val namespace = encode(UnicodeString(MDL_NAMESPACE))
            val element = encode(UnicodeString("age_over_18"))
            val oneElement = byteArrayOf(0xa1.toByte()) + element + encode(SimpleValue.TRUE)
            val repeatedElement = byteArrayOf(0xa2.toByte()) +
                element + encode(SimpleValue.FALSE) + element + encode(SimpleValue.TRUE)
            return listOf(
                Arguments.of("namespace without elements", byteArrayOf(0xa1.toByte()) + namespace + 0xa0.toByte()),
                Arguments.of("repeated element", byteArrayOf(0xa1.toByte()) + namespace + repeatedElement),
                Arguments.of(
                    "repeated namespace",
                    byteArrayOf(0xa2.toByte()) + namespace + oneElement + namespace + oneElement
                ),
                Arguments.of("not a map", encode(ByteString(ByteArray(1)))),
            )
        }

        @JvmStatic
        fun malformedDocuments() = listOf(
            Arguments.of("document is not a map", byteArrayOf(0)),
            Arguments.of(
                "deviceSigned is not a map",
                MsoMdocDeviceResponseTestDataGenerator.encode(CborMap().apply {
                    put(UnicodeString("docType"), UnicodeString(MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE))
                    put(UnicodeString("issuerSigned"), CborMap())
                    put(UnicodeString("deviceSigned"), UnsignedInteger(0))
                })
            ),
            validDocumentParts().let { parts ->
                // Valid apart from the repeated key, so only the repeated-key check can fail it.
                Arguments.of(
                    "document repeats a key",
                    mapWithEntries(
                        "docType" to parts.docType,
                        "docType" to parts.docType,
                        "issuerSigned" to parts.issuerSigned,
                        "deviceSigned" to parts.deviceSigned,
                    )
                )
            },
            validDocumentParts().let { parts ->
                Arguments.of(
                    "issuerSigned repeats a key",
                    mapWithEntries(
                        "docType" to parts.docType,
                        "issuerSigned" to mapWithEntries(
                            "nameSpaces" to parts.issuerNameSpaces,
                            "issuerAuth" to parts.issuerAuth,
                            "issuerAuth" to parts.issuerAuth,
                        ),
                        "deviceSigned" to parts.deviceSigned,
                    )
                )
            },
            validDocumentParts().let { parts ->
                Arguments.of(
                    "deviceSigned repeats a key",
                    mapWithEntries(
                        "docType" to parts.docType,
                        "issuerSigned" to parts.issuerSigned,
                        "deviceSigned" to mapWithEntries(
                            "nameSpaces" to parts.deviceNameSpaces,
                            "deviceAuth" to parts.deviceAuth,
                            "deviceAuth" to parts.deviceAuth,
                        ),
                    )
                )
            },
            validDocumentParts().let { parts ->
                Arguments.of(
                    "deviceAuth repeats a key",
                    mapWithEntries(
                        "docType" to parts.docType,
                        "issuerSigned" to parts.issuerSigned,
                        "deviceSigned" to mapWithEntries(
                            "nameSpaces" to parts.deviceNameSpaces,
                            "deviceAuth" to mapWithEntries(
                                "deviceSignature" to parts.deviceSignature,
                                "deviceSignature" to parts.deviceSignature,
                            ),
                        ),
                    )
                )
            },
        )

        /** Valid documents apart from a repeated integer key, which is skipped but still must not repeat. */
        @JvmStatic
        fun documentsWithRepeatedIntegerKey(): List<Arguments> {
            val parts = validDocumentParts()
            val one = MsoMdocDeviceResponseTestDataGenerator.encode(UnsignedInteger(1))
            // The same key encoded in its long form (0x18 0x01), so only a comparison by value catches it.
            val oneLongForm = byteArrayOf(0x18, 0x01)
            val zero = MsoMdocDeviceResponseTestDataGenerator.encode(UnsignedInteger(0))
            fun deviceSigned(deviceAuth: ByteArray, vararg extra: Pair<ByteArray, ByteArray>) = mapWithKeys(
                textKey("nameSpaces") to parts.deviceNameSpaces,
                textKey("deviceAuth") to deviceAuth,
                *extra,
            )
            return listOf(
                Arguments.of(
                    "document",
                    mapWithKeys(
                        textKey("docType") to parts.docType,
                        textKey("issuerSigned") to parts.issuerSigned,
                        textKey("deviceSigned") to parts.deviceSigned,
                        one to zero,
                        one to zero,
                    )
                ),
                Arguments.of(
                    "deviceSigned",
                    mapWithKeys(
                        textKey("docType") to parts.docType,
                        textKey("issuerSigned") to parts.issuerSigned,
                        textKey("deviceSigned") to deviceSigned(parts.deviceAuth, one to zero, oneLongForm to zero),
                    )
                ),
                Arguments.of(
                    "deviceAuth",
                    mapWithKeys(
                        textKey("docType") to parts.docType,
                        textKey("issuerSigned") to parts.issuerSigned,
                        textKey("deviceSigned") to deviceSigned(
                            mapWithKeys(
                                textKey("deviceSignature") to parts.deviceSignature,
                                one to zero,
                                one to zero,
                            )
                        ),
                    )
                ),
            )
        }

        private fun textKey(key: String) = MsoMdocDeviceResponseTestDataGenerator.encode(UnicodeString(key))

        /** Encodes a map from encoded keys and values, so a key may repeat. */
        private fun mapWithKeys(vararg entries: Pair<ByteArray, ByteArray>): ByteArray =
            entries.fold(byteArrayOf((0xa0 + entries.size).toByte())) { bytes, (key, value) -> bytes + key + value }

        /** The encoded parts of a document that verifies for [DEFAULT_SESSION]. */
        private class DocumentParts(
            val docType: ByteArray,
            val issuerSigned: ByteArray,
            val issuerNameSpaces: ByteArray,
            val issuerAuth: ByteArray,
            val deviceSigned: ByteArray,
            val deviceNameSpaces: ByteArray,
            val deviceAuth: ByteArray,
            val deviceSignature: ByteArray,
        )

        private fun validDocumentParts(): DocumentParts {
            val generator = MsoMdocDeviceResponseTestDataGenerator
            val key = generator.newDeviceKeyPair()
            val issuerSigned = generator.issuerSigned(key)
            val response = Base64.getUrlDecoder().decode(generator.deviceResponse(listOf(DocumentSpec(issuerSigned, key))))
            val documents = (CborDecoder.decode(response).single() as CborMap).get(UnicodeString("documents")) as CborArray
            val deviceSigned = (documents.dataItems.single() as CborMap).get(UnicodeString("deviceSigned")) as CborMap
            val issuerSignedMap = CborDecoder.decode(issuerSigned).single() as CborMap
            return DocumentParts(
                docType = generator.encode(UnicodeString(MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE)),
                issuerSigned = issuerSigned,
                issuerNameSpaces = generator.encode(issuerSignedMap.get(UnicodeString("nameSpaces"))),
                issuerAuth = generator.encode(issuerSignedMap.get(UnicodeString("issuerAuth"))),
                deviceSigned = generator.encode(deviceSigned),
                deviceNameSpaces = generator.encode(deviceSigned.get(UnicodeString("nameSpaces"))),
                deviceAuth = generator.encode(deviceSigned.get(UnicodeString("deviceAuth"))),
                deviceSignature = generator.encode(
                    (deviceSigned.get(UnicodeString("deviceAuth")) as CborMap).get(UnicodeString("deviceSignature"))
                ),
            )
        }

        /** A COSE header map with integer labels. */
        private fun coseHeader(vararg entries: Pair<Long, DataItem>) = CborMap().apply {
            entries.forEach { (label, value) -> put(if (label < 0) NegativeInteger(label) else UnsignedInteger(label), value) }
        }

        private fun coseLabels(vararg labels: Long) = CborArray().apply { labels.forEach { add(UnsignedInteger(it)) } }

        @JvmStatic
        fun unsupportedCriticalHeaders(): List<Arguments> {
            val alg = 1L to NegativeInteger(-7)
            return listOf(
                Arguments.of(
                    "crit lists a header that is not understood",
                    coseHeader(alg, 2L to coseLabels(99), 99L to UnsignedInteger(0)),
                    CborMap(),
                ),
                Arguments.of("crit is empty", coseHeader(alg, 2L to coseLabels()), CborMap()),
                Arguments.of("crit is not an array", coseHeader(alg, 2L to UnsignedInteger(1)), CborMap()),
                Arguments.of("crit is in the unprotected header", coseHeader(alg), coseHeader(2L to coseLabels(1))),
            )
        }

        /** Encodes a map entry by entry from encoded values, so a key may repeat. */
        private fun mapWithEntries(vararg entries: Pair<String, ByteArray>): ByteArray =
            entries.fold(byteArrayOf((0xa0 + entries.size).toByte())) { bytes, (key, value) ->
                bytes + MsoMdocDeviceResponseTestDataGenerator.encode(UnicodeString(key)) + value
            }

        @JvmStatic
        fun malformedDeviceResponses(): List<String> {
            val encoder = Base64.getUrlEncoder().withoutPadding()
            return listOf(
                "not base64url!!",
                encoder.encodeToString(byteArrayOf(0xff.toByte())),
                // A CBOR array, not a map.
                encoder.encodeToString(byteArrayOf(0x80.toByte())),
                // {"version": "1.0"} with no status.
                encoder.encodeToString(MsoMdocDeviceResponseTestDataGenerator.encode(CborMap().apply {
                    put(UnicodeString("version"), UnicodeString("1.0"))
                })),
            )
        }
    }
}
