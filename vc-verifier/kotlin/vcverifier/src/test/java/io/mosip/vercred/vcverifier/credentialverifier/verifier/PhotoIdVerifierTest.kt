package io.mosip.vercred.vcverifier.credentialverifier.verifier

import android.os.Build
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.UnicodeString
import io.mockk.clearAllMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_SUBJECT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_PHOTO_ID_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_LIKELY_TAMPERED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.exception.LikelyTamperedException
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.utils.BuildConfig
import org.bouncycastle.asn1.x509.KeyUsage
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.testHelpers.photoIdCertificate
import io.mosip.vercred.vcverifier.testHelpers.photoIdMandatoryRecords
import testutils.readClasspathFile
import java.math.BigInteger
import java.security.cert.X509Certificate
import java.time.Instant
import javax.security.auth.x500.X500Principal
import io.mosip.vercred.vcverifier.utils.MsoMdocVerificationHelper

class PhotoIdVerifierTest {

    private val factory = MdlEdgeCaseTestDataGenerator

    private val strict = MsoMdocVerificationOptions(strictMdlProfile = true)
    private val relaxed = MsoMdocVerificationOptions(strictMdlProfile = false)

    @BeforeEach
    fun setUp() {
        mockkObject(BuildConfig)
        every { BuildConfig.getVersionSDKInt() } returns Build.VERSION_CODES.O
    }

    @AfterEach
    fun tearDown() {
        clearAllMocks()
    }

    private fun assertVerifyFails(
        code: String,
        options: MsoMdocVerificationOptions,
        credential: String,
        message: String? = null,
    ) {
        val exception = assertThrows(ValidationException::class.java) { MsoMdocVerifier(options).verify(credential) }
        assertEquals(code, exception.errorCode)
        message?.let { assertEquals(it, exception.errorMessage) }
    }

    @Nested
    inner class StaticResourceFixtures {
        private val fixedNow = Instant.parse("2026-11-20T00:00:00Z")

        private fun options(strictProfile: Boolean) =
            MsoMdocVerificationOptions(strictMdlProfile = strictProfile, currentTimeMillis = { fixedNow.toEpochMilli() })

        private fun sample(name: String) = readClasspathFile("mso_mdoc/$name.b64url").trim()

        @Test
        fun `should pass valid Shape A Photo ID fixture from resources`() {
            assertTrue(MsoMdocVerifier(options(true)).verify(sample("photoid-valid")))
        }

        @Test
        fun `should pass valid Shape B Photo ID fixture from resources`() {
            assertTrue(MsoMdocVerifier(options(true)).verify(sample("photoid-shape-b")))
        }

        @Test
        fun `should pass valid Shape C Photo ID fixture from resources`() {
            assertTrue(MsoMdocVerifier(options(true)).verify(sample("photoid-shape-c")))
        }

        @Test
        fun `should pass the JPEG 2000 Photo ID fixture in both strict modes`() {
            listOf(true, false).forEach { strictProfile ->
                val credential = sample("photoid-jpeg2000")
                assertEquals("", MsoMdocVerifiableCredential(options(strictProfile)).validate(credential).validationErrorCode)
                assertTrue(MsoMdocVerifier(options(strictProfile)).verify(credential), "strict=$strictProfile")
            }
        }

        @Test
        fun `should detect expired Photo ID fixture from resources`() {
            val status = MsoMdocVerifiableCredential(
                MsoMdocVerificationOptions(currentTimeMillis = { fixedNow.toEpochMilli() })
            ).validate(sample("photoid-expired"))
            assertEquals(CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED, status.validationErrorCode)
        }

        @Test
        fun `should reject the Photo ID fixture with a missing mandatory element in both strict modes`() {
            listOf(true, false).forEach { strictProfile ->
                val status = MsoMdocVerifiableCredential(options(strictProfile))
                    .validate(sample("photoid-missing-element"))
                assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, status.validationErrorCode, "strict=$strictProfile")
            }
        }

        @Test
        fun `should reject the Photo ID fixture with a wrongly typed element in both strict modes`() {
            listOf(true, false).forEach { strictProfile ->
                val status = MsoMdocVerifiableCredential(options(strictProfile))
                    .validate(sample("photoid-wrong-type"))
                assertEquals(ERROR_CODE_INVALID_PHOTO_ID_ELEMENT, status.validationErrorCode, "strict=$strictProfile")
            }
        }

        @Test
        fun `should detect the tampered Photo ID fixture in both strict modes`() {
            listOf(true, false).forEach { strictProfile ->
                val credential = sample("photoid-tampered")
                assertEquals("", MsoMdocVerifiableCredential(options(strictProfile)).validate(credential).validationErrorCode)
                val exception = assertThrows(LikelyTamperedException::class.java) {
                    MsoMdocVerifier(options(strictProfile)).verify(credential)
                }
                assertEquals(ERROR_CODE_LIKELY_TAMPERED, exception.errorCode, "strict=$strictProfile")
            }
        }
    }

    @Nested
    inner class `tampered Photo ID` {
        @Test
        fun `should report a changed element value as likely tampered`() {
            val credential = createPhotoIdCredential(tamperedElement = "family_name" to UnicodeString("Smith"))
            listOf(strict, relaxed).forEach { options ->
                val exception = assertThrows(LikelyTamperedException::class.java) {
                    MsoMdocVerifier(options).verify(credential)
                }
                assertEquals(ERROR_CODE_LIKELY_TAMPERED, exception.errorCode)
            }
        }
    }

    @Nested
    inner class `DS certificate KeyUsage and EKU` {
        @Test
        fun `should pass with a conformant DS certificate`() {
            assertTrue(MsoMdocVerifier(strict).verify(createPhotoIdCredential()))
        }

        @Test
        fun `should fail when KeyUsage is present without digitalSignature`() {
            val certificate = photoIdCertificate(keyUsage = KeyUsage.keyCertSign)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_KEY_USAGE,
                strict,
                createPhotoIdCredential(certificate = certificate),
            )
        }

        @Test
        fun `should fail when KeyUsage is not critical`() {
            val certificate = photoIdCertificate(keyUsageCritical = false)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_KEY_USAGE,
                strict,
                createPhotoIdCredential(certificate = certificate),
            )
        }

        @Test
        fun `should fail when EKU is not critical`() {
            val certificate = photoIdCertificate(ekuCritical = false)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                createPhotoIdCredential(certificate = certificate),
            )
        }

        @Test
        fun `should fail when EKU is missing`() {
            val certificate = photoIdCertificate(ekuOid = null)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                createPhotoIdCredential(certificate = certificate),
            )
        }

        @Test
        fun `should fail with the Photo ID message for a TLS server authentication EKU`() {
            val certificate = photoIdCertificate(ekuOid = "1.3.6.1.5.5.7.3.1")
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                createPhotoIdCredential(certificate = certificate),
                message = ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU,
            )
        }

        @Test
        fun `should fail with the Photo ID message for the mDL EKU`() {
            val certificate = photoIdCertificate(ekuOid = MdlEdgeCaseTestDataGenerator.MDL_DS_EKU)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                createPhotoIdCredential(certificate = certificate),
                message = ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU,
            )
        }

        @Test
        fun `should use different EKU messages for the Photo ID and the mDL, each naming its document`() {
            assertNotEquals(ERROR_MESSAGE_INVALID_DS_CERT_EKU, ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU)
            assertTrue(ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU.contains("Photo ID"))
            assertTrue(ERROR_MESSAGE_INVALID_DS_CERT_EKU.contains("mDL"))
        }

        @Test
        fun `should skip the profile check when strict profile is off`() {
            val certificate = photoIdCertificate(keyUsage = null, ekuOid = null)
            assertTrue(MsoMdocVerifier(relaxed).verify(createPhotoIdCredential(certificate = certificate)))
        }

        @Test
        fun `should skip the profile check when strict profile is off even for the wrong EKU`() {
            val certificate = photoIdCertificate(ekuOid = "1.3.6.1.5.5.7.3.1")
            assertTrue(MsoMdocVerifier(relaxed).verify(createPhotoIdCredential(certificate = certificate)))
        }
    }

    @Nested
    inner class `issuing_country vs DS certificate C` {
        private fun credentialWithCountry(country: String, certificate: X509Certificate = photoIdCertificate()) =
            createPhotoIdCredential(
                certificate = certificate,
                records = photoIdMandatoryRecords().map { (id, value) ->
                    if (id == ISSUING_COUNTRY_ELEMENT) id to UnicodeString(country) else id to value
                },
            )

        @Test
        fun `should pass when issuing_country is not disclosed`() {
            val items = photoIdMandatoryRecords().filterNot { it.first == ISSUING_COUNTRY_ELEMENT }.map { (id, valItem) ->
                DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.ZERO, id, valItem)
            }
            assertDoesNotThrow {
                PhotoIdVerifier.verify(items, CborMap(), photoIdCertificate(), strict)
            }
        }

        @Test
        fun `should pass when issuing_country matches`() {
            assertTrue(MsoMdocVerifier(strict).verify(credentialWithCountry("IN")))
        }

        @Test
        fun `should pass a mismatch with strict off and fail it with strict on`() {
            val credential = credentialWithCountry("US")
            assertTrue(MsoMdocVerifier(relaxed).verify(credential))
            assertVerifyFails(ERROR_CODE_INVALID_ISSUING_COUNTRY, strict, credential)
        }

        @Test
        fun `should fail when the DS certificate has no C in strict mode only`() {
            val certificate = photoIdCertificate(subject = "ST=KA,O=vc-verifier test")
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(ERROR_CODE_INVALID_ISSUING_COUNTRY, strict, credential)
            assertTrue(MsoMdocVerifier(relaxed).verify(credential))
        }

        @Test
        fun `should fail when a disclosed issuing_country is empty in strict mode only`() {
            val credential = credentialWithCountry("")
            assertVerifyFails(ERROR_CODE_INVALID_ISSUING_COUNTRY, strict, credential)
            assertTrue(MsoMdocVerifier(relaxed).verify(credential))
        }

        @Test
        fun `should match C inside a multi-valued RDN`() {
            val certificate = photoIdCertificate(subject = "O=vc-verifier test,ST=KA+C=IN")
            assertTrue(MsoMdocVerifier(strict).verify(createPhotoIdCredential(certificate = certificate)))
        }

        @Test
        fun `should ignore issuing_country disclosed only in another namespace`() {
            val items = listOf(
                DecodedIssuerSignedItem("org.example.ns", BigInteger.ZERO, ISSUING_COUNTRY_ELEMENT, UnicodeString("XX")),
            )
            assertDoesNotThrow {
                PhotoIdVerifier.verify(items, CborMap(), photoIdCertificate(subject = "C=IN,O=test"), strict)
            }
        }

        @Test
        fun `should fail with a certificate error when the subject is unreadable`() {
            val principal = mockk<X500Principal>()
            every { principal.encoded } returns byteArrayOf(0x01, 0x02)
            val certificate = mockk<X509Certificate>()
            every { certificate.subjectX500Principal } returns principal
            val items = listOf(
                DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.ZERO, ISSUING_COUNTRY_ELEMENT, UnicodeString("IN")),
            )
            val exception = assertThrows(ValidationException::class.java) {
                MsoMdocVerificationHelper.verifyIssuingCountry(certificate, items, PHOTO_ID_NAMESPACE)
            }
            assertEquals(ERROR_CODE_INVALID_DS_CERT_SUBJECT, exception.errorCode)
        }
    }

    @Nested
    inner class `Photo ID and mDL checks are kept apart` {
        private val photoIdOnlyCertificate = photoIdCertificate()

        @Test
        fun `should fail the mDL EKU check for an mDL signed with a Photo ID EKU certificate`() {
            val credential = factory.create(certificate = photoIdOnlyCertificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                credential,
                message = ERROR_MESSAGE_INVALID_DS_CERT_EKU,
            )
        }

        @Test
        fun `should not hold an mDL to the Photo ID rules`() {
            // A Photo ID element of the wrong type, carried inside an mDL, is not checked.
            val credential = factory.create(
                extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to listOf("portrait" to UnicodeString("not an image"))),
            )
            listOf(strict, relaxed).forEach { options ->
                assertEquals("", MsoMdocVerifiableCredential(options).validate(credential).validationErrorCode)
                assertTrue(MsoMdocVerifier(options).verify(credential))
            }
        }

        @Test
        fun `should fail the Photo ID EKU check for a Photo ID signed with the mDL EKU certificate`() {
            val certificate = photoIdCertificate(ekuOid = MdlEdgeCaseTestDataGenerator.MDL_DS_EKU)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                strict,
                createPhotoIdCredential(certificate = certificate),
                message = ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU,
            )
        }

        @Test
        fun `should not hold a Photo ID to the mDL rules`() {
            val now = Instant.now()
            // An mDL element of the wrong type, carried inside a Photo ID, is not checked.
            val credential = factory.create(
                now = now,
                validFrom = now,
                topLevelDocType = PHOTO_ID_DOCTYPE,
                msoDocType = PHOTO_ID_DOCTYPE,
                records = listOf("portrait" to UnicodeString("not an image")),
                extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to photoIdMandatoryRecords(now)),
                certificate = photoIdCertificate(),
            )
            listOf(strict, relaxed).forEach { options ->
                assertEquals("", MsoMdocVerifiableCredential(options).validate(credential).validationErrorCode)
                assertTrue(MsoMdocVerifier(options).verify(credential))
            }
        }
    }

    private fun createPhotoIdCredential(
        certificate: X509Certificate = photoIdCertificate(),
        records: List<Pair<String, DataItem>> = photoIdMandatoryRecords(),
        tamperedElement: Pair<String, DataItem>? = null,
    ): String = factory.create(
        topLevelDocType = PHOTO_ID_DOCTYPE,
        msoDocType = PHOTO_ID_DOCTYPE,
        records = emptyList(),
        extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to records),
        certificate = certificate,
        tamperedElement = tamperedElement,
    )

    private companion object {
        const val ISSUING_COUNTRY_ELEMENT = "issuing_country"
    }
}
