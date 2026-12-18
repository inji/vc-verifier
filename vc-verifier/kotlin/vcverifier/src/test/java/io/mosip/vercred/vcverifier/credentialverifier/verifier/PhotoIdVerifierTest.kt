package io.mosip.vercred.vcverifier.credentialverifier.verifier

import android.os.Build
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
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
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.MsoMdocVerifiableCredential
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.exception.ValidationException
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator
import io.mosip.vercred.vcverifier.utils.BuildConfig
import org.bouncycastle.asn1.x509.KeyUsage
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import testutils.readClasspathFile
import java.io.File
import java.math.BigInteger
import java.security.cert.X509Certificate
import java.time.Instant
import javax.security.auth.x500.X500Principal

class PhotoIdVerifierTest {

    private val factory = MdlEdgeCaseTestDataGenerator

    @BeforeEach
    fun setUp() {
        mockkObject(BuildConfig)
        every { BuildConfig.getVersionSDKInt() } returns Build.VERSION_CODES.O
    }

    @AfterEach
    fun tearDown() {
        clearAllMocks()
    }

    private fun assertVerifyFails(code: String, verifier: MsoMdocVerifier, credential: String) {
        val exception = assertThrows(ValidationException::class.java) { verifier.verify(credential) }
        assertEquals(code, exception.errorCode)
    }

    @Test
    fun printResourceFixtures() {
        val cert = factory.generateCertificate(ekuCritical = true)
        val now = Instant.parse("2026-11-16T00:00:00Z")
        val validFrom = now
        val validUntil = Instant.parse("2031-11-17T00:00:00Z")
        val records = photoIdMandatoryRecords(validFrom)
        val validA = factory.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.LATEST,
            now = now,
            validFrom = validFrom,
            validUntil = validUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to records),
            certificate = cert,
        )
        val validB = factory.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED,
            now = now,
            validFrom = validFrom,
            validUntil = validUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to records),
            certificate = cert,
        )
        val validC = factory.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.DOCUMENTS,
            now = now,
            validFrom = validFrom,
            validUntil = validUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to records),
            certificate = cert,
        )
        val expValidFrom = Instant.parse("2024-11-16T00:00:00Z")
        val expValidUntil = Instant.parse("2026-11-15T00:00:00Z")
        val expRecords = photoIdMandatoryRecords(expValidFrom)
        val expired = factory.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.LATEST,
            now = expValidFrom,
            signed = expValidFrom,
            validFrom = expValidFrom,
            validUntil = expValidUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to expRecords),
            certificate = cert,
        )
        File("src/test/resources/mso_mdoc/photoid-valid.b64url").writeText(validA)
        File("src/test/resources/mso_mdoc/photoid-shape-b.b64url").writeText(validB)
        File("src/test/resources/mso_mdoc/photoid-shape-c.b64url").writeText(validC)
        File("src/test/resources/mso_mdoc/photoid-expired.b64url").writeText(expired)
    }

    @Nested
    inner class StaticResourceFixtures {
        private val fixedNow = Instant.parse("2026-11-20T00:00:00Z")

        @Test
        fun `should pass valid Shape A Photo ID fixture from resources`() {
            val credential = readClasspathFile("mso_mdoc/photoid-valid.b64url").trim()
            val verifier = MsoMdocVerifier(
                MsoMdocVerificationOptions(strictMdlProfile = true, currentTimeMillis = { fixedNow.toEpochMilli() })
            )
            assertTrue(verifier.verify(credential))
        }

        @Test
        fun `should pass valid Shape B Photo ID fixture from resources`() {
            val credential = readClasspathFile("mso_mdoc/photoid-shape-b.b64url").trim()
            val verifier = MsoMdocVerifier(
                MsoMdocVerificationOptions(strictMdlProfile = true, currentTimeMillis = { fixedNow.toEpochMilli() })
            )
            assertTrue(verifier.verify(credential))
        }

        @Test
        fun `should pass valid Shape C Photo ID fixture from resources`() {
            val credential = readClasspathFile("mso_mdoc/photoid-shape-c.b64url").trim()
            val verifier = MsoMdocVerifier(
                MsoMdocVerificationOptions(strictMdlProfile = true, currentTimeMillis = { fixedNow.toEpochMilli() })
            )
            assertTrue(verifier.verify(credential))
        }

        @Test
        fun `should detect expired Photo ID fixture from resources`() {
            val credential = readClasspathFile("mso_mdoc/photoid-expired.b64url").trim()
            val status = MsoMdocVerifiableCredential(
                MsoMdocVerificationOptions(currentTimeMillis = { fixedNow.toEpochMilli() })
            ).validate(credential)
            assertEquals(CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED, status.validationErrorCode)
        }
    }

    @Nested
    inner class `DS certificate KeyUsage and EKU` {
        @Test
        fun `should pass with a conformant DS certificate`() {
            val credential = createPhotoIdCredential()
            assertTrue(MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)).verify(credential))
        }

        @Test
        fun `should fail when KeyUsage is present without digitalSignature`() {
            val certificate = factory.generateCertificate(keyUsage = KeyUsage.keyCertSign)
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_KEY_USAGE,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should fail when KeyUsage is not critical`() {
            val certificate = factory.generateCertificate(keyUsageCritical = false)
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_KEY_USAGE,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should fail when EKU is not critical`() {
            val certificate = factory.generateCertificate(ekuCritical = false)
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should fail when EKU is missing`() {
            val certificate = factory.generateCertificate(ekuOid = null)
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_DS_CERT_EKU,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should skip the profile check when strict profile is off`() {
            val certificate = factory.generateCertificate(keyUsage = null, ekuOid = null)
            val credential = createPhotoIdCredential(certificate = certificate)
            assertTrue(MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = false)).verify(credential))
        }
    }

    @Nested
    inner class `issuing_country vs DS certificate C` {
        @Test
        fun `should pass when issuing_country is not disclosed`() {
            val items = photoIdMandatoryRecords().filterNot { it.first == PHOTO_ID_ISSUING_COUNTRY }.map { (id, valItem) ->
                DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.ZERO, id, valItem)
            }
            assertDoesNotThrow {
                PhotoIdVerifier.verify(
                    items = items,
                    mso = CborMap(),
                    dsCertificate = factory.generateCertificate(),
                    options = MsoMdocVerificationOptions(strictMdlProfile = true),
                )
            }
        }

        @Test
        fun `should pass when issuing_country matches`() {
            val credential = createPhotoIdCredential()
            assertTrue(MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)).verify(credential))
        }

        @Test
        fun `should fail when the DS certificate has no C`() {
            val certificate = factory.generateCertificate(subject = "ST=KA,O=vc-verifier test")
            val credential = createPhotoIdCredential(certificate = certificate)
            assertVerifyFails(
                ERROR_CODE_INVALID_ISSUING_COUNTRY,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should fail when a disclosed issuing_country is empty`() {
            val records = photoIdMandatoryRecords().map { (id, value) ->
                if (id == PHOTO_ID_ISSUING_COUNTRY) id to UnicodeString("") else id to value
            }
            val credential = createPhotoIdCredential(records = records)
            assertVerifyFails(
                ERROR_CODE_INVALID_ISSUING_COUNTRY,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should fail when issuing_country mismatches DS certificate C`() {
            val records = photoIdMandatoryRecords().map { (id, value) ->
                if (id == PHOTO_ID_ISSUING_COUNTRY) id to UnicodeString("US") else id to value
            }
            val credential = createPhotoIdCredential(records = records)
            assertVerifyFails(
                ERROR_CODE_INVALID_ISSUING_COUNTRY,
                MsoMdocVerifier(MsoMdocVerificationOptions(strictMdlProfile = true)),
                credential,
            )
        }

        @Test
        fun `should ignore issuing_country disclosed only in another namespace`() {
            val items = listOf(
                DecodedIssuerSignedItem("org.example.ns", BigInteger.ZERO, PHOTO_ID_ISSUING_COUNTRY, UnicodeString("XX")),
            )
            assertDoesNotThrow {
                PhotoIdVerifier.verify(
                    items = items,
                    mso = CborMap(),
                    dsCertificate = factory.generateCertificate(subject = "C=IN,O=test"),
                    options = MsoMdocVerificationOptions(strictMdlProfile = true),
                )
            }
        }

        @Test
        fun `should fail with a certificate error when the subject is unreadable`() {
            val principal = mockk<X500Principal>()
            every { principal.encoded } returns byteArrayOf(0x01, 0x02)
            val certificate = mockk<X509Certificate>()
            every { certificate.subjectX500Principal } returns principal
            val exception = assertThrows(ValidationException::class.java) {
                PhotoIdVerifier.verify(
                    items = listOf(DecodedIssuerSignedItem(PHOTO_ID_NAMESPACE, BigInteger.ZERO, PHOTO_ID_ISSUING_COUNTRY, UnicodeString("IN"))),
                    mso = CborMap(),
                    dsCertificate = certificate,
                    options = MsoMdocVerificationOptions(strictMdlProfile = false),
                )
            }
            assertEquals(ERROR_CODE_INVALID_DS_CERT_SUBJECT, exception.errorCode)
        }
    }

    private fun photoIdMandatoryRecords(validFrom: Instant = Instant.now()): List<Pair<String, DataItem>> {
        val issueDate = validFrom.atZone(java.time.ZoneOffset.UTC).toLocalDate()
        val expiryDate = issueDate.plusYears(5)
        return listOf(
            "family_name" to UnicodeString("Doe"),
            "given_name" to UnicodeString("Jane"),
            "birth_date" to factory.fullDate("1990-01-01"),
            "portrait" to ByteString(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())),
            "issue_date" to factory.fullDate(issueDate.toString()),
            "expiry_date" to factory.fullDate(expiryDate.toString()),
            "issuing_authority" to UnicodeString("Test Authority"),
            "issuing_country" to UnicodeString("IN"),
            "age_over_18" to SimpleValue(SimpleValueType.TRUE),
        )
    }

    private fun createPhotoIdCredential(
        certificate: X509Certificate? = null,
        records: List<Pair<String, DataItem>> = photoIdMandatoryRecords(),
        discloseOnly: Set<String>? = null,
        extraNamespaces: Map<String, List<Pair<String, DataItem>>> = emptyMap(),
    ): String {
        val namespaces = mapOf(PHOTO_ID_NAMESPACE to records) + extraNamespaces
        return factory.create(
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = namespaces,
            certificate = certificate ?: factory.generateCertificate(),
            discloseOnly = discloseOnly,
        )
    }
}
