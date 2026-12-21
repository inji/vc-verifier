package io.mosip.vercred.vcverifier

import co.nstant.`in`.cbor.model.Array
import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import com.android.identity.credential.NameSpacedData
import com.android.identity.mdoc.response.DeviceResponseGenerator
import com.android.identity.mdoc.response.DeviceResponseParser
import com.android.identity.mdoc.response.DocumentGenerator
import com.android.identity.securearea.BouncyCastleSecureArea
import com.android.identity.securearea.SecureArea
import com.android.identity.storage.EphemeralStorageEngine
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DEVICE_SIGNATURE
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import testutils.MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE
import testutils.MdlEdgeCaseTestDataGenerator.MDL_NAMESPACE
import testutils.MdocDeviceResponseTestDataGenerator
import testutils.MdocDeviceResponseTestDataGenerator.DEFAULT_SESSION
import testutils.MdocDeviceResponseTestDataGenerator.DocumentSpec
import testutils.MdocDeviceResponseTestDataGenerator.Session
import java.security.KeyPair
import java.util.Base64

/**
 * Cross-checks against the DeviceResponse code of Google's identity-credential library (the predecessor
 * of Multipaz), so the wallet side does not depend only on this project's reading of ISO 18013-5.
 * The SessionTranscript is still built by the test generator; MdocSessionTranscriptTest checks the
 * format against the OpenID4VP 1.0 example.
 */
internal class MsoMdocPresentationInteropTest {

    private val generator = MdocDeviceResponseTestDataGenerator
    private val sessionTranscript = generator.encode(generator.sessionTranscript(DEFAULT_SESSION))

    @Test
    fun `DeviceResponse signed and encoded by identity-credential verifies`() {
        val result = verify(identityCredentialResponse(), DEFAULT_SESSION)

        assertTrue(result.verificationResult.verificationStatus, result.verificationResult.verificationMessage)
        val document = result.documentResults.single()
        assertEquals("Doe", document.issuerSignedClaims.getValue(MDL_NAMESPACE)["family_name"])
        assertEquals(true, document.deviceSignedClaims.getValue(MDL_NAMESPACE)["age_over_18"])
        assertEquals(mapOf(MDL_NAMESPACE to mapOf("age_over_21" to 0L)), document.elementErrors)
    }

    @Test
    fun `DeviceResponse of identity-credential for another session fails`() {
        val result = verify(identityCredentialResponse(), DEFAULT_SESSION.copy(nonce = "another-nonce"))

        assertEquals(ERROR_CODE_INVALID_DEVICE_SIGNATURE, result.verificationResult.verificationErrorCode)
    }

    @Test
    fun `DeviceResponse of the test generator is accepted by identity-credential`() {
        val deviceKey = generator.newDeviceKeyPair()
        val response = generator.deviceResponse(listOf(DocumentSpec(generator.issuerSigned(deviceKey), deviceKey)))

        val document = DeviceResponseParser()
            .setDeviceResponse(Base64.getUrlDecoder().decode(response))
            .setSessionTranscript(sessionTranscript)
            .parse()
            .documents.single()

        assertTrue(document.issuerSignedAuthenticated)
        assertEquals(0, document.numIssuerEntryDigestMatchFailures)
        assertTrue(document.deviceSignedAuthenticated)
        assertTrue(document.deviceSignedAuthenticatedViaSignature)
    }

    private fun identityCredentialResponse(): String {
        val secureArea = BouncyCastleSecureArea(EphemeralStorageEngine())
        secureArea.createKey(DEVICE_KEY, BouncyCastleSecureArea.CreateKeySettings.Builder().build())
        val devicePublicKey = secureArea.getKeyInfo(DEVICE_KEY).attestation.first().publicKey
        val keyAuthorizations = Map().apply {
            put(UnicodeString("nameSpaces"), Array().apply { add(UnicodeString(MDL_NAMESPACE)) })
        }
        val issuerSigned = CborDataItemUtils.fromByteArray(
            generator.issuerSigned(KeyPair(devicePublicKey, null), keyAuthorizations)
        ) as Map
        val nameSpaces = issuerSigned.get(UnicodeString("nameSpaces")) as Map
        val items = (nameSpaces.get(UnicodeString(MDL_NAMESPACE)) as Array).dataItems.map(generator::encode)

        val document = DocumentGenerator(
            MDL_DOC_TYPE,
            generator.encode(issuerSigned.get(UnicodeString("issuerAuth"))),
            sessionTranscript,
        )
            .setIssuerNamespaces(mapOf(MDL_NAMESPACE to items))
            .setErrors(mapOf(MDL_NAMESPACE to mapOf("age_over_21" to 0L)))
            .setDeviceNamespacesSignature(
                NameSpacedData.Builder().putEntryBoolean(MDL_NAMESPACE, "age_over_18", true).build(),
                secureArea,
                DEVICE_KEY,
                null,
                SecureArea.ALGORITHM_ES256,
            )
            .generate()
        val response = DeviceResponseGenerator(0).addDocument(document).generate()
        return Base64.getUrlEncoder().withoutPadding().encodeToString(response)
    }

    private fun verify(response: String, session: Session) = PresentationVerifier().verifyMsoMdocPresentation(
        response,
        session.clientId,
        session.nonce,
        session.jwkThumbprint,
        session.responseUri,
    )

    private companion object {
        const val DEVICE_KEY = "deviceKey"
    }
}
