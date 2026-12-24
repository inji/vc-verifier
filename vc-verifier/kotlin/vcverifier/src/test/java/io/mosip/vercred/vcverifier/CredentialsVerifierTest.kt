package io.mosip.vercred.vcverifier

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.unmockkObject
import io.mosip.vercred.vcverifier.constants.CredentialFormat.DC_SD_JWT
import io.mosip.vercred.vcverifier.constants.CredentialFormat.LDP_VC
import io.mosip.vercred.vcverifier.constants.CredentialFormat.MSO_MDOC
import io.mosip.vercred.vcverifier.constants.CredentialFormat.VC_SD_JWT
import io.mosip.vercred.vcverifier.constants.CredentialFormat.JWT_VC_JSON
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.CONTEXT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_GENERIC
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_X5C_CERT_VALIDITY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_X5C_CERT_VALIDITY
import io.mosip.vercred.vcverifier.credentialverifier.types.SdJwtVerifiableCredential
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DOC_TYPE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_LIKELY_TAMPERED
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_MDL_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_PHOTO_ID_ELEMENT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_MISSING
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_MISSING_KB_JWT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_VC_EXPIRED
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ERROR_CODE_VERIFICATION_FAILED
import io.mosip.vercred.vcverifier.data.CredentialVerificationSummary
import io.mosip.vercred.vcverifier.networkManager.NetworkManagerClient
import io.mosip.vercred.vcverifier.testHelpers.MdlEdgeCaseTestDataGenerator
import io.mosip.vercred.vcverifier.utils.LocalDocumentLoader
import io.mosip.vercred.vcverifier.utils.DateUtils
import io.mosip.vercred.vcverifier.utils.Util
import org.json.JSONObject
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Disabled
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import org.threeten.bp.Clock
import org.threeten.bp.Instant
import org.threeten.bp.ZoneOffset
import testutils.mockHttpResponse
import testutils.readClasspathFile
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import java.util.Base64
import java.util.concurrent.TimeUnit
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.Map as CborMap

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CredentialsVerifierTest {
    val didDocumentUrl = "https://mosip.github.io/inji-config/qa-inji1/mock/did.json"
    val mockDidJson = readClasspathFile("ldp_vc/mockDid.json")

    @BeforeAll
    fun setup() {
        mockkObject(NetworkManagerClient.Companion)
        Util.documentLoader = LocalDocumentLoader
    }

    @AfterAll
    fun teardownAll() {
        Util.documentLoader = null
    }

    /**
     * Runs [block] with x5c certificate validity accepted. The SD-JWT fixtures here were captured
     * from issuers and cannot be re-issued locally, so their certificates and `exp` pass over time.
     * Tests that cover signature, key binding or key resolution rather than validity use this;
     * certificate validity is covered with always-expired fixtures below and with certificates
     * built at test time in SdJwtVerifierTest and CertificateValidityTest.
     *
     * [ignoreCredentialExpiry] holds the `exp` check open in the same way; expiry itself is
     * covered by DateUtils' own tests.
     */
    private fun <T> withFixtureValidityAccepted(
        ignoreCredentialExpiry: Boolean = false,
        block: () -> T
    ): T {
        mockkObject(Util)
        every { Util.validateCertificateValidity(any()) } just Runs
        if (ignoreCredentialExpiry) {
            mockkObject(DateUtils)
            every { DateUtils.isVCExpired(any()) } returns false
        }
        try {
            return block()
        } finally {
            unmockkObject(Util)
            if (ignoreCredentialExpiry) unmockkObject(DateUtils)
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true for valid credential validation success`() {
        val vc = readClasspathFile("ldp_vc/PS256SignedMosipVC.json")
        mockHttpResponse("https://api.collab.mosip.net/.well-known/ida-public-key.json",readClasspathFile("ldp_vc/public_key/idaPublicKey.json"))

        val verificationResult = CredentialsVerifier().verify(vc, LDP_VC)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return false for invalid credential validation failure`() {
        val vc = readClasspathFile("ldp_vc/invalidVC.json")

        val verificationResult = CredentialsVerifier().verify(vc, LDP_VC)

        assertFalse(verificationResult.verificationStatus)
        assertEquals(
            "${ERROR_CODE_MISSING}${CONTEXT.uppercase()}",
            verificationResult.verificationErrorCode
        )
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true for ES256 signed valid credential verification success`() {
        val vc = readClasspathFile("ldp_vc/ES256SignedVC.json")
        mockHttpResponse("https://868c-2405-201-1029-3025-a153-97e5-f47f-3b16.ngrok-free.app/.well-known/did.json",readClasspathFile("ldp_vc/public_key/didEcr1Key.json"))

        val verificationResult = CredentialsVerifier().verify(vc, LDP_VC)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true for valid credential verification success`() {
        val vc = readClasspathFile("ldp_vc/PS256SignedMosipVC.json")
        mockHttpResponse("https://api.collab.mosip.net/.well-known/ida-public-key.json",readClasspathFile("ldp_vc/public_key/idaPublicKey.json"))

        val verificationResult = CredentialsVerifier().verify(vc, LDP_VC)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    fun `should return true for valid credential verification success using ES256K`() {
        mockHttpResponse("https://vharsh.github.io/DID/echarsh/did.json",readClasspathFile("ldp_vc/public_key/didEck1Key.json"))
        val vc = readClasspathFile("ldp_vc/ES256KSignedMockVC.json")

        val verificationResult = CredentialsVerifier().verify(vc, LDP_VC)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return false for invalid credential verification failure`() {
        val vc = readClasspathFile("ldp_vc/tamperedVC.json")

        val verify = CredentialsVerifier().verify(vc, LDP_VC)

        assertFalse(verify.verificationStatus)
        assertEquals(ERROR_CODE_VERIFICATION_FAILED, verify.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify currently valid ISO conformant mDL through public API`() {
        val credential = MdlEdgeCaseTestDataGenerator.create()
        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertEquals("", result.verificationMessage)
        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    @Disabled("Needs a real Certify mDL with all mandatory elements and a DS certificate with the mDL EKU (1.0.18013.5.1.2).")
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true for valid credential validation success of msomdoc`() {
        val vc =
            "omdkb2NUeXBldW9yZy5pc28uMTgwMTMuNS4xLm1ETGxpc3N1ZXJTaWduZWSiamlzc3VlckF1dGiEQ6EBJqEYIVkCADCCAfwwggGjAhQF2zbegdWq1XHLmdrVZZIORS_efDAKBggqhkjOPQQDAjCBgDELMAkGA1UEBhMCSU4xCzAJBgNVBAgMAktBMRIwEAYDVQQHDAlCQU5HQUxPUkUxDjAMBgNVBAoMBUlJSVRCMQwwCgYDVQQLDANEQ1MxEDAOBgNVBAMMB0NFUlRJRlkxIDAeBgkqhkiG9w0BCQEWEW1vc2lwcWFAZ21haWwuY29tMB4XDTI1MDIxMjEyMzE1N1oXDTI2MDIxMjEyMzE1N1owgYAxCzAJBgNVBAYTAklOMQswCQYDVQQIDAJLQTESMBAGA1UEBwwJQkFOR0FMT1JFMQ4wDAYDVQQKDAVJSUlUQjEMMAoGA1UECwwDRENTMRAwDgYDVQQDDAdDRVJUSUZZMSAwHgYJKoZIhvcNAQkBFhFtb3NpcHFhQGdtYWlsLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAcZXrsgNSABzg9o_dNKu6S2pXuJ3hgYlX162Ex56IUGDJZP_IlRCrEQPHZSSl53DwlpL4iHisASqFaRQiXAtqkwCgYIKoZIzj0EAwIDRwAwRAIgGI6B63QccJQ4B84hRjRGlRURJ5SSNTuf74w-nE8zqRACIA3diiD3VCA5G6joGeTSX-Xx79shhDrCmUHuj3Lk5uL1WQJR2BhZAkymZ3ZlcnNpb25jMS4wb2RpZ2VzdEFsZ29yaXRobWdTSEEtMjU2Z2RvY1R5cGV1b3JnLmlzby4xODAxMy41LjEubURMbHZhbHVlRGlnZXN0c6Fxb3JnLmlzby4xODAxMy41LjGoAlgg0wUD4H9NcMyAaFkTm8IP92PVPQr7a3J6C02IwLRGew8GWCDRuejfllWTfV9wJqg97R2GFVOTF-IOSSsnPO111mNH0QNYIA70BDx6_PPBv9uAFebvtvmbAejRxebX5pPJPJOFF_rFAVgguGKEFEfGtGnthAl6bAry_RgA_GY6BmtWaNX4rhuSQpgEWCBeZlkW29iqUBLxAFlOfHrz5qXioXKKaoyEEYI96YyKvwBYIIlDF4uT1D3MLGPsLL-kVBP0SHyxAYcAVf9SLYLUJUUgB1ggFuI0cmV1WwSJGv5VxI5a7Dsm6fIqr2MeIDBmYjIlZ0oFWCA88kOo8KNGtCpl2XH5CXMcgoE6D_fag9xjmPoLUcpgpG1kZXZpY2VLZXlJbmZvoWlkZXZpY2VLZXmkAQIgASFYICcP06EJIfcIFncH9lEqN5pdXVn1GEQZPVbcbpSqsIlfIlgg9ua61JIJNq4Eing5E7kx5wPyYTb1gWY4HIRpZ_DwXXVsdmFsaWRpdHlJbmZvo2ZzaWduZWTAdDIwMjUtMTEtMDNUMTE6NTU6MjZaaXZhbGlkRnJvbcB0MjAyNS0xMS0wM1QxMTo1NToyNlpqdmFsaWRVbnRpbMB0MjAyNy0xMS0wM1QxMTo1NToyNlpYQNlOeRxWZT1tADenI0sbcs3CCGoFdol3uJmGb_DchKaXh7oScju6ImXgdSUc5xPcM3-rhaUd4aOwSuOWB2PKUzdqbmFtZVNwYWNlc6Fxb3JnLmlzby4xODAxMy41LjGI2BhYWKRoZGlnZXN0SUQCZnJhbmRvbVBthSy1vmphqpoMYRe9Z0PncWVsZW1lbnRJZGVudGlmaWVyamlzc3VlX2RhdGVsZWxlbWVudFZhbHVlajIwMjUtMTEtMDPYGFhZpGhkaWdlc3RJRAZmcmFuZG9tUNyXhXOZjmheiFyzYfhsl0ZxZWxlbWVudElkZW50aWZpZXJrZXhwaXJ5X2RhdGVsZWxlbWVudFZhbHVlajIwMzAtMTEtMDPYGFifpGhkaWdlc3RJRANmcmFuZG9tUCC-v7ARALJ2VFcYww9AbMhxZWxlbWVudElkZW50aWZpZXJyZHJpdmluZ19wcml2aWxlZ2VzbGVsZW1lbnRWYWx1ZXhIe2lzc3VlX2RhdGU9MjAyNS0xMS0wMywgdmVoaWNsZV9jYXRlZ29yeV9jb2RlPUEsIGV4cGlyeV9kYXRlPTIwMzAtMTEtMDN92BhYWqRoZGlnZXN0SUQBZnJhbmRvbVDjoYj_8RBZ62-85iZV371vcWVsZW1lbnRJZGVudGlmaWVyb2RvY3VtZW50X251bWJlcmxlbGVtZW50VmFsdWVnMTIzNDU2N9gYWFWkaGRpZ2VzdElEBGZyYW5kb21Qg7iWcNbZ-b9S2D3u3Av2YnFlbGVtZW50SWRlbnRpZmllcm9pc3N1aW5nX2NvdW50cnlsZWxlbWVudFZhbHVlYklO2BhYWKRoZGlnZXN0SUQAZnJhbmRvbVAFg1zMFq1oLYxHiib0UCeYcWVsZW1lbnRJZGVudGlmaWVyamJpcnRoX2RhdGVsZWxlbWVudFZhbHVlajE5OTQtMTEtMDbYGFhUpGhkaWdlc3RJRAdmcmFuZG9tUElZm1bdU7M1GlcrQPJ_ctNxZWxlbWVudElkZW50aWZpZXJqZ2l2ZW5fbmFtZWxlbGVtZW50VmFsdWVmSm9zZXBo2BhYVaRoZGlnZXN0SUQFZnJhbmRvbVB_NHtdmXkWLPqVnSgypGGWcWVsZW1lbnRJZGVudGlmaWVya2ZhbWlseV9uYW1lbGVsZW1lbnRWYWx1ZWZBZ2F0aGE="

        val verificationResult = CredentialsVerifier().verify(vc, MSO_MDOC)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return false for credential validation failure of msomdoc`() {
        val vc =
            "b2NUeXBldW9yZy5pc28uMTgwMTMuNS4xLm1ETGxpc3N1ZXJTaWduZWSiamlzc3VlckF1dGiEQ6EBJqEYIVkB2TCCAdUwggF7oAMCAQICFBRDWWSBLltTWt65yytaZ01baoM9MAoGCCqGSM49BAMCMFkxCzAJBgNVBAYTAk1LMQ4wDAYDVQQIDAVNSy1LQTENMAsGA1UEBwwETW9jazENMAsGA1UECgwETW9jazENMAsGA1UECwwETU9jazENMAsGA1UEAwwETW9jazAeFw0yNDEwMjEwNzU2MTBaFw0yNTEwMjEwNzU2MTBaMFkxCzAJBgNVBAYTAk1LMQ4wDAYDVQQIDAVNSy1LQTENMAsGA1UEBwwETW9jazENMAsGA1UECgwETW9jazENMAsGA1UECwwETU9jazENMAsGA1UEAwwETW9jazBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABA8PMic1jzZYunhb2Ymq3eH2qEudb5rBnGMk1RAmFuLbPYBgFhDjdhK7j3ciE16-XfCFHnVEX8cANHw1_XjU2nejITAfMB0GA1UdDgQWBBQmaVJHKU-6Y7m6g6qolUJ3p94yhjAKBggqhkjOPQQDAgNIADBFAiEAwXQgNSUrhHIlPE1N24u5UCRwBTqYKKpJqBlC0niZRHgCIFryTL85LV-hab5RL4YiDpDeNOL6_YyiS-STfjrv-OL4WQJR2BhZAkymZ3ZlcnNpb25jMS4wb2RpZ2VzdEFsZ29yaXRobWdTSEEtMjU2Z2RvY1R5cGV1b3JnLmlzby4xODAxMy41LjEubURMbHZhbHVlRGlnZXN0c6Fxb3JnLmlzby4xODAxMy41LjGoAlggahyUDZzWwyVz1oYQSOSTOl3XfzVAAVi-ILLpwP3DMtUGWCBJiBVoqzuOj8ZRrOsV7DNFe0QBWplIKWMU3aILs8y6lwNYILzO8fswbC_wn7rQYO8eq91XotAltVllVzYTwyYHHWYIAVggHp8Y6cV73O670tvfMiyCZoxGczcYyfOh43Q8ahKpxxcEWCC75BhZBjDE1I4S5NLZAsaUmBERMZM9rMgZPkAzl45VeABYIIlDF4uT1D3MLGPsLL-kVBP0SHyxAYcAVf9SLYLUJUUgB1ggFuI0cmV1WwSJGv5VxI5a7Dsm6fIqr2MeIDBmYjIlZ0oFWCA88kOo8KNGtCpl2XH5CXMcgoE6D_fag9xjmPoLUcpgpG1kZXZpY2VLZXlJbmZvoWlkZXZpY2VLZXmkAQIgASFYIOMdpjABg7S1sJBCgdC4D6V237Jk_oGhMl_LInX0CFnGIlggPdyNKVXrSZb4CYQmoK6lX7Zux0DIBcnhJ9-_a7ZlYtdsdmFsaWRpdHlJbmZvo2ZzaWduZWTAdDIwMjQtMTAtMjFUMDg6MTE6MTNaaXZhbGlkRnJvbcB0MjAyNC0xMC0yMVQwODoxMToxM1pqdmFsaWRVbnRpbMB0MjAyNS0xMC0yMVQwODoxMToxM1pYQBZJtQ6yPA--sITjOK29mGLGKeG2DEx3qDHQEw99esCHwUnPJtobUfLGHhfmM0nawMZai21LXq5ZEdInOkEDSNRqbmFtZVNwYWNlc6Fxb3JnLmlzby4xODAxMy41LjGI2BhYaqRoZGlnZXN0SUQCZnJhbmRvbVBthSy1vmphqpoMYRe9Z0PncWVsZW1lbnRJZGVudGlmaWVyamlzc3VlX2RhdGVsZWxlbWVudFZhbHVleBsyMDI0LTEwLTIxVDA4OjExOjEzLjQ5NTQ3OFrYGFhrpGhkaWdlc3RJRAZmcmFuZG9tUNyXhXOZjmheiFyzYfhsl0ZxZWxlbWVudElkZW50aWZpZXJrZXhwaXJ5X2RhdGVsZWxlbWVudFZhbHVleBsyMDI1LTEwLTIxVDA4OjExOjEzLjQ5NTQ3OFrYGFjBpGhkaWdlc3RJRANmcmFuZG9tUCC-v7ARALJ2VFcYww9AbMhxZWxlbWVudElkZW50aWZpZXJyZHJpdmluZ19wcml2aWxlZ2VzbGVsZW1lbnRWYWx1ZXhqe2lzc3VlX2RhdGU9MjAyNC0xMC0yMVQwODoxMToxMy40OTU0NzhaLCB2ZWhpY2xlX2NhdGVnb3J5X2NvZGU9QSwgZXhwaXJ5X2RhdGU9MjAyNS0xMC0yMVQwODoxMToxMy40OTU0NzhafdgYWFekaGRpZ2VzdElEAWZyYW5kb21Q46GI__EQWetvvOYmVd-9b3FlbGVtZW50SWRlbnRpZmllcm9kb2N1bWVudF9udW1iZXJsZWxlbWVudFZhbHVlZDEyMzPYGFhVpGhkaWdlc3RJRARmcmFuZG9tUIO4lnDW2fm_Utg97twL9mJxZWxlbWVudElkZW50aWZpZXJvaXNzdWluZ19jb3VudHJ5bGVsZW1lbnRWYWx1ZWJNS9gYWFikaGRpZ2VzdElEAGZyYW5kb21QBYNczBataC2MR4om9FAnmHFlbGVtZW50SWRlbnRpZmllcmpiaXJ0aF9kYXRlbGVsZW1lbnRWYWx1ZWoxOTk0LTExLTA22BhYVKRoZGlnZXN0SUQHZnJhbmRvbVBJWZtW3VOzNRpXK0Dyf3LTcWVsZW1lbnRJZGVudGlmaWVyamdpdmVuX25hbWVsZWxlbWVudFZhbHVlZkpvc2VwaNgYWFWkaGRpZ2VzdElEBWZyYW5kb21QfzR7XZl5Fiz6lZ0oMqRhlnFlbGVtZW50SWRlbnRpZmllcmtmYW1pbHlfbmFtZWxlbGVtZW50VmFsdWVmQWdhdGhh"

        val verificationResult = CredentialsVerifier().verify(vc, MSO_MDOC)

        assertFalse(verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_GENERIC, verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true with ERR_VC_EXPIRED for an expired mDL with a valid DS certificate and signature`() {
        // Factory DS certificate is valid until 2036; only the MSO validity window is in the past.
        val credential = expiredMdl()

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertTrue(result.verificationStatus)
        assertEquals(ERROR_CODE_VC_EXPIRED, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return the tamper code, not ERR_VC_EXPIRED, for an expired mDL changed after signing`() {
        val credential = expiredMdl(tamperedElement = "family_name" to UnicodeString("Smith"))

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_LIKELY_TAMPERED, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return the verification failed code, not ERR_VC_EXPIRED, for an expired mDL with a bad signature`() {
        val credential = expiredMdl(corruptSignature = true)

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_VERIFICATION_FAILED, result.verificationErrorCode)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("unsafeCborMdocCredentials")
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `unsafe CBOR in an mso_mdoc credential returns a failed result instead of crashing`(
        @Suppress("UNUSED_PARAMETER") name: String,
        credential: String,
    ) {
        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_GENERIC, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return the docType code, not ERR_VC_EXPIRED, for an expired mDL with a mismatched docType`() {
        val credential = expiredMdl(
            shape = MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED,
            topLevelDocType = "org.iso.18013.5.5.mDL",
        )

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DOC_TYPE, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return ERR_INVALID_DOC_TYPE for a shape B mDL without the outer docType`() {
        val credential = MdlEdgeCaseTestDataGenerator.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED,
            topLevelDocType = null,
        )

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_DOC_TYPE, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should still return ERR_VC_EXPIRED for an expired ldp_vc whose proof fails verification with an exception`() {
        // Only mso_mdoc drops the validation code when verification throws; other formats keep it.
        mockHttpResponse(
            "https://api.released.mosip.net/identity-service/02b073b8-aacd-472e-b63f-265bb7ccdd9f/did.json",
            readClasspathFile("ldp_vc/public_key/didMosipKey.json"),
        )
        val vc = JSONObject(readClasspathFile("ldp_vc/Ed25519Signature2020SignedSunbirdVC.json"))
        val proof = vc.getJSONObject("proof")
        val proofValue = proof.getString("proofValue")
        // "0OIl" are not base58 characters, so decoding the proof throws.
        proof.put("proofValue", proofValue.substring(0, 5) + "0OIl" + proofValue.substring(9))

        val result = CredentialsVerifier().verify(vc.toString(), LDP_VC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_VC_EXPIRED, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify a selectively disclosed mDL whose MSO digests every mandatory element`() {
        val credential = MdlEdgeCaseTestDataGenerator.create(discloseOnly = setOf("family_name", "birth_date"))

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify the same mDL when every element is disclosed`() {
        val result = CredentialsVerifier().verify(MdlEdgeCaseTestDataGenerator.create(), MSO_MDOC)

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should reject a fully disclosed mDL whose MSO never included a mandatory element`() {
        // portrait is absent from both the MSO and nameSpaces, so the mDL namespace is fully disclosed.
        val credential = MdlEdgeCaseTestDataGenerator.create(
            records = MdlEdgeCaseTestDataGenerator.recordsWithout("portrait")
        )

        val result = CredentialsVerifier().verify(credential, MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_MDL_ELEMENT, result.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should reject a wrongly typed mDL element whatever mdocStrictProfile is`() {
        // Text portrait, as Certify used to issue it. Element types are no longer relaxed.
        val credential = MdlEdgeCaseTestDataGenerator.create(
            records = MdlEdgeCaseTestDataGenerator.recordsWith("portrait", UnicodeString("base64-portrait"))
        )

        listOf(true, false).forEach { strict ->
            val result = CredentialsVerifier().verify(credential, MSO_MDOC, mdocStrictProfile = strict)
            assertFalse(result.verificationStatus, "strict=$strict")
            assertEquals(ERROR_CODE_INVALID_MDL_ELEMENT, result.verificationErrorCode, "strict=$strict")
        }
        // The default is the same as strict = false.
        val byDefault = CredentialsVerifier().verify(credential, MSO_MDOC)
        assertFalse(byDefault.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_MDL_ELEMENT, byDefault.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should enforce mDL element types, mandatory elements and Latin-1 text when mdocStrictProfile is false`() {
        // The flag skips only the DS KeyUsage/EKU check (and, for a Photo ID, the issuing_country match).
        val missingPortrait = MdlEdgeCaseTestDataGenerator.create(
            records = MdlEdgeCaseTestDataGenerator.recordsWithout("portrait")
        )
        val nonLatin1Name = MdlEdgeCaseTestDataGenerator.create(
            records = MdlEdgeCaseTestDataGenerator.recordsWith("family_name", UnicodeString("日本"))
        )

        listOf(missingPortrait, nonLatin1Name).forEach { credential ->
            val result = CredentialsVerifier().verify(credential, MSO_MDOC, mdocStrictProfile = false)
            assertFalse(result.verificationStatus)
            assertEquals(ERROR_CODE_INVALID_MDL_ELEMENT, result.verificationErrorCode)
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify signed mDLs of shapes A, B and C through the public API`() {
        MdlEdgeCaseTestDataGenerator.Shape.values().forEach { shape ->
            val result = CredentialsVerifier().verify(MdlEdgeCaseTestDataGenerator.create(shape = shape), MSO_MDOC)
            assertTrue(result.verificationStatus, "shape $shape")
            assertEquals("", result.verificationErrorCode, "shape $shape")
        }
    }

    private fun expiredMdl(
        tamperedElement: Pair<String, UnicodeString>? = null,
        corruptSignature: Boolean = false,
        shape: MdlEdgeCaseTestDataGenerator.Shape = MdlEdgeCaseTestDataGenerator.Shape.LATEST,
        topLevelDocType: String? = MdlEdgeCaseTestDataGenerator.MDL_DOC_TYPE,
    ): String {
        val now = java.time.Instant.now()
        val validFrom = now.minusSeconds(2 * 86400)
        return MdlEdgeCaseTestDataGenerator.create(
            signed = now.minusSeconds(3 * 86400),
            validFrom = validFrom,
            validUntil = now.minusSeconds(86400),
            records = MdlEdgeCaseTestDataGenerator.mandatoryRecords(validFrom),
            tamperedElement = tamperedElement,
            corruptSignature = corruptSignature,
            shape = shape,
            topLevelDocType = topLevelDocType,
        )
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should soft-continue past mso_mdoc ERR_VC_EXPIRED into cryptographic verify`() {
        // Both the MSO validUntil and the DS certificate are in the past. Soft expiry must not
        // short-circuit: verify() still runs and reports the DS certificate validity instead.
        val validFrom = java.time.Instant.parse("2024-06-01T00:00:00Z")
        val vc = MdlEdgeCaseTestDataGenerator.create(
            certificate = MdlEdgeCaseTestDataGenerator.generateCertificate(
                notBefore = java.time.Instant.parse("2024-01-01T00:00:00Z"),
                notAfter = java.time.Instant.parse("2025-06-01T00:00:00Z"),
            ),
            now = validFrom,
            signed = validFrom,
            validFrom = validFrom,
            validUntil = java.time.Instant.parse("2025-01-01T00:00:00Z"),
        )

        val verificationResult = CredentialsVerifier().verify(vc, MSO_MDOC)

        assertFalse(verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_X5C_CERT_VALIDITY, verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should report an mDL element of the wrong type before tampering`() {
        // mDL field checks run in validation, before the signature and digests, so a tampered
        // element of the wrong type is reported as ERR_INVALID_MDL_ELEMENT (as for LDP).
        val wrongTypeTampered = MdlEdgeCaseTestDataGenerator.create(
            tamperedElement = "portrait" to UnicodeString("base64-portrait"),
        )
        val result = CredentialsVerifier().verify(wrongTypeTampered, MSO_MDOC, mdocStrictProfile = true)
        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_MDL_ELEMENT, result.verificationErrorCode)

        val rightTypeTampered = MdlEdgeCaseTestDataGenerator.create(
            tamperedElement = "family_name" to UnicodeString("Smith"),
        )
        assertEquals(
            ERROR_CODE_LIKELY_TAMPERED,
            CredentialsVerifier().verify(rightTypeTampered, MSO_MDOC, mdocStrictProfile = true).verificationErrorCode,
        )
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify the static mDL samples through the public API`() {
        listOf(true, false).forEach { strict ->
            listOf("mdl-valid", "mdl-shape-b", "mdl-shape-c").forEach { sample ->
                val result = CredentialsVerifier().verify(
                    readClasspathFile("mso_mdoc/$sample.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
                )
                assertTrue(result.verificationStatus, "$sample, strict=$strict")
                assertEquals("", result.verificationErrorCode, "$sample, strict=$strict")
            }
            val expired = CredentialsVerifier().verify(
                readClasspathFile("mso_mdoc/mdl-expired.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
            )
            assertTrue(expired.verificationStatus, "mdl-expired, strict=$strict")
            assertEquals(ERROR_CODE_VC_EXPIRED, expired.verificationErrorCode, "mdl-expired, strict=$strict")
        }

    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify the static Photo ID samples through the public API`() {
        listOf(true, false).forEach { strict ->
            listOf("photoid-valid", "photoid-shape-b", "photoid-shape-c").forEach { sample ->
                val result = CredentialsVerifier().verify(
                    readClasspathFile("mso_mdoc/$sample.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
                )
                assertTrue(result.verificationStatus, "$sample, strict=$strict")
                assertEquals("", result.verificationErrorCode, "$sample, strict=$strict")
            }
            val expired = CredentialsVerifier().verify(
                readClasspathFile("mso_mdoc/photoid-expired.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
            )
            assertTrue(expired.verificationStatus, "photoid-expired, strict=$strict")
            assertEquals(ERROR_CODE_VC_EXPIRED, expired.verificationErrorCode, "photoid-expired, strict=$strict")
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should verify the JPEG 2000 Photo ID sample in both strict modes`() {
        listOf(true, false).forEach { strict ->
            val result = CredentialsVerifier().verify(
                readClasspathFile("mso_mdoc/photoid-jpeg2000.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
            )
            assertTrue(result.verificationStatus, "strict=$strict")
            assertEquals("", result.verificationErrorCode, "strict=$strict")
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should reject invalid Photo ID samples in both strict modes`() {
        mapOf(
            "photoid-missing-element" to ERROR_CODE_INVALID_PHOTO_ID_ELEMENT,
            "photoid-wrong-type" to ERROR_CODE_INVALID_PHOTO_ID_ELEMENT,
            "photoid-tampered" to ERROR_CODE_LIKELY_TAMPERED,
        ).forEach { (sample, errorCode) ->
            listOf(true, false).forEach { strict ->
                val result = CredentialsVerifier().verify(
                    readClasspathFile("mso_mdoc/$sample.b64url").trim(), MSO_MDOC, mdocStrictProfile = strict
                )
                assertFalse(result.verificationStatus, "$sample, strict=$strict")
                assertEquals(errorCode, result.verificationErrorCode, "$sample, strict=$strict")
            }
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should return true for valid sd-jwt with sha 384 algo credential validation success `() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtSha384Alg.txt")

        val verificationResult = withFixtureValidityAccepted {
            CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        }

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should return true for valid sd-jwt with sha 512 algo credential validation success `() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtSha512Alg.txt")

        val verificationResult = withFixtureValidityAccepted {
            CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        }

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should return x5c cert validity error code when sd-jwt x5c certificate is expired`() {
        // sdJwtWithExpiredX5c.txt: x5c notAfter is 2025-10-30, so it is always expired.
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithExpiredX5c.txt").trim()

        val verificationResult = CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)

        assertFalse(verificationResult.verificationStatus)
        assertEquals(
            ERROR_MESSAGE_INVALID_X5C_CERT_VALIDITY,
            verificationResult.verificationMessage
        )
        assertEquals(ERROR_CODE_INVALID_X5C_CERT_VALIDITY, verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should report invalid x5c cert validity rather than expired when both exp and x5c certificate have passed`() {
        // sdJwtWithKbJwtES256.txt: leaf x5c notAfter is 2026-05-02, so it is always expired, and it
        // carries an `exp` (sdJwtWithExpiredX5c.txt has none, so its expiry check never runs).
        // isVCExpired is stubbed so the expired `exp` does not depend on the wall clock.
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithKbJwtES256.txt")

        mockkObject(DateUtils)
        every { DateUtils.isVCExpired(any()) } returns true
        val (validationErrorCode, verificationResult) = try {
            SdJwtVerifiableCredential().validate(vc).validationErrorCode to
                    CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        } finally {
            unmockkObject(DateUtils)
        }

        assertEquals(ERROR_CODE_VC_EXPIRED, validationErrorCode)
        assertFalse(verificationResult.verificationStatus)
        assertEquals(ERROR_CODE_INVALID_X5C_CERT_VALIDITY, verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(20, unit = TimeUnit.SECONDS)
    fun `should return empty status list if VC fails verification`() {
        val vcJson = readClasspathFile("ldp_vc/tamperedVC.json")
        val format = LDP_VC

        val result: CredentialVerificationSummary =
            CredentialsVerifier().verifyAndGetCredentialStatus(vcJson, format, listOf("revocation"))

        assertFalse(result.verificationResult.verificationStatus)
        assertEquals(0, result.credentialStatus.size)
    }

    @Test
    @Timeout(20, unit = TimeUnit.SECONDS)
    fun `should verify VC and return StatusList for unrevoked VC`() {
        val mockStatusListJson = readClasspathFile("ldp_vc/mosipUnrevokedStatusList.json")
        val originalVCJson = readClasspathFile("ldp_vc/mosipUnrevokedVC.json")

        val realUrl =
            "https://injicertify-mock.qa-inji1.mosip.net/v1/certify/credentials/status-list/56622ad1-c304-4d7a-baf0-08836d63c2bf"

        mockkObject(NetworkManagerClient.Companion)

        mockHttpResponse(realUrl, mockStatusListJson)
        mockHttpResponse(didDocumentUrl, mockDidJson)

        val result: CredentialVerificationSummary =
            CredentialsVerifier().verifyAndGetCredentialStatus(
                originalVCJson,
                LDP_VC,
                listOf("revocation")
            )

        assertNotNull(result)
        assertEquals(1, result.credentialStatus.size)

        val revocationResult = result.credentialStatus["revocation"]
        assertNotNull(revocationResult)
        assertTrue(revocationResult!!.isValid)
        assertNull(revocationResult.error)

    }


    @Test
    @Timeout(20, unit = TimeUnit.SECONDS)
    fun `should verify VC and return StatusList for revoked VC`() {
        val mockStatusListJson = readClasspathFile("ldp_vc/mosipRevokedStatusList.json")
        val originalVCJson = readClasspathFile("ldp_vc/mosipRevokedVC.json")

        val realUrl =
            "https://injicertify-mock.qa-inji1.mosip.net/v1/certify/credentials/status-list/56622ad1-c304-4d7a-baf0-08836d63c2bf"

        mockHttpResponse(realUrl, mockStatusListJson)
        mockHttpResponse(didDocumentUrl, mockDidJson)
        val result: CredentialVerificationSummary =
            CredentialsVerifier().verifyAndGetCredentialStatus(
                originalVCJson,
                LDP_VC,
                listOf("revocation")
            )

        assertNotNull(result)
        assertEquals(1, result.credentialStatus.size)

        val revocationResult = result.credentialStatus["revocation"]
        assertNotNull(revocationResult)
        assertFalse(revocationResult!!.isValid)
        assertNull(revocationResult.error)

    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should verify plain SD-JWT when holder binding is not required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRootLevelSdNestedPayload.txt")

        val verificationResult = withFixtureValidityAccepted {
            CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        }

        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationMessage)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should reject plain SD-JWT when holder binding is required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRootLevelSdNestedPayload.txt")

        val verificationResult = CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = true)

        assertFalse(verificationResult.verificationStatus)
        assertEquals("Missing Key Binding JWT", verificationResult.verificationMessage)
        assertEquals(ERROR_CODE_MISSING_KB_JWT, verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should verify SD-JWT with ES256 KB JWT when holder binding is not required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithKbJwtES256.txt")

        val verificationResult = withFixtureValidityAccepted(ignoreCredentialExpiry = true) {
            CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        }

        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationMessage)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should verify SD-JWT with ES256 KB JWT via verifyAndGetCredentialStatus when holder binding is required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithKbJwtES256.txt")

        val result = withFixtureValidityAccepted(ignoreCredentialExpiry = true) {
            CredentialsVerifier().verifyAndGetCredentialStatus(vc, VC_SD_JWT, validateKeyBindingJwt = true)
        }

        assertTrue(result.verificationResult.verificationStatus)
        assertEquals("", result.verificationResult.verificationMessage)
        assertEquals("", result.verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should verify RS256 SD-JWT with EdDSA KB JWT when holder binding is not required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRs256IssuerAndKbJwtEdDSA.txt")

        val verificationResult = withFixtureValidityAccepted {
            CredentialsVerifier().verify(vc, VC_SD_JWT, validateKeyBindingJwt = false)
        }

        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationMessage)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `should verify RS256 SD-JWT with EdDSA KB JWT via verifyAndGetCredentialStatus when holder binding is required`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRs256IssuerAndKbJwtEdDSA.txt")

        val result = withFixtureValidityAccepted {
            CredentialsVerifier().verifyAndGetCredentialStatus(vc, VC_SD_JWT, validateKeyBindingJwt = true)
        }

        assertTrue(result.verificationResult.verificationStatus)
        assertEquals("", result.verificationResult.verificationMessage)
        assertEquals("", result.verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `should return true for valid jwt vc credential verification success`() {
        val vc = readClasspathFile("jwt_vc/validJwt.txt")

        val verificationResult = CredentialsVerifier().verify(vc, JWT_VC_JSON)

        assertEquals("", verificationResult.verificationMessage)
        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `verify SD-JWT without flag defaults to false and succeeds without KB-JWT`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRootLevelSdNestedPayload.txt")

        val verificationResult = withFixtureValidityAccepted { CredentialsVerifier().verify(vc, VC_SD_JWT) }

        assertTrue(verificationResult.verificationStatus)
        assertEquals("", verificationResult.verificationMessage)
        assertEquals("", verificationResult.verificationErrorCode)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `verifyAndGetCredentialStatus SD-JWT without flag defaults to false and succeeds without KB-JWT`() {
        val vc = readClasspathFile("sd-jwt_vc/sdJwtWithRootLevelSdNestedPayload.txt")

        val result = withFixtureValidityAccepted { CredentialsVerifier().verifyAndGetCredentialStatus(vc, VC_SD_JWT) }

        assertTrue(result.verificationResult.verificationStatus)
        assertEquals("", result.verificationResult.verificationMessage)
        assertEquals("", result.verificationResult.verificationErrorCode)
    }
    
    /** Fixtures and their x5c certs overlap only between 2026-08-25 and 2026-09-24. */
    private val realCredentialsFrozenAt: Instant = Instant.parse("2026-09-01T00:00:00Z")

    private fun <T> withFrozenTime(at: Instant, block: () -> T): T {
        val original = DateUtils.clock
        DateUtils.clock = Clock.fixed(at, ZoneOffset.UTC)
        try {
            return block()
        } finally {
            DateUtils.clock = original
        }
    }

    /**
     * Credentials captured from live external issuers; see `sd-jwt_vc/FIXTURES.md` for provenance.
     * Between them they cover both Issuer Signature Mechanisms the verifier supports — an `x5c`
     * certificate across four certificate shapes, and a `kid` resolved against a DID in `iss`.
     * None requires a network call: the key is either embedded in the certificate or derived from
     * the self-certifying DID.
     */
    private fun verifyRealCredential(name: String) =
        withFrozenTime(realCredentialsFrozenAt) {
            CredentialsVerifier().verify(readClasspathFile("sd-jwt_vc/$name").trim(), DC_SD_JWT)
        }

    @Test
    fun `should verify a real credential whose x5c certificate has a SAN matching iss`() {
        val result = verifyRealCredential("sdJwtVcWithX5cSanMatchingIss.txt")

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    fun `should verify a real credential whose x5c certificate carries no SAN`() {
        val result = verifyRealCredential("sdJwtVcWithX5cNoSan.txt")

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    fun `should verify a real credential whose x5c certificate carries several SANs`() {
        val result = verifyRealCredential("sdJwtVcWithX5cMultipleSans.txt")

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    fun `should verify a real credential resolvable by either mechanism, through its x5c`() {
        val result = verifyRealCredential("sdJwtVcResolvableByX5cAndKid.txt")

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    @Test
    fun `should verify a real credential whose issuer key comes from a did-key in iss`() {
        val result = verifyRealCredential("sdJwtVcWithDidKeyIssuer.txt")

        assertTrue(result.verificationStatus)
        assertEquals("", result.verificationErrorCode)
    }

    // nameSpaces is optional in ISO 18013-5 IssuerSigned

    @ParameterizedTest
    @ValueSource(strings = ["LATEST", "ISSUER_SIGNED", "DOCUMENTS"])
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `mDL without nameSpaces verifies in every shape`(shape: String) {
        val result = CredentialsVerifier().verify(mdlWithNameSpaces(MdlEdgeCaseTestDataGenerator.Shape.valueOf(shape), nameSpaces = null), MSO_MDOC)

        assertTrue(result.verificationStatus, result.verificationMessage)
        assertEquals("", result.verificationErrorCode)
    }

    @ParameterizedTest
    @ValueSource(strings = ["LATEST", "ISSUER_SIGNED", "DOCUMENTS"])
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `mDL with empty nameSpaces verifies in every shape`(shape: String) {
        val result = CredentialsVerifier().verify(mdlWithNameSpaces(MdlEdgeCaseTestDataGenerator.Shape.valueOf(shape), nameSpaces = CborMap()), MSO_MDOC)

        assertTrue(result.verificationStatus, result.verificationMessage)
        assertEquals("", result.verificationErrorCode)
    }

    @ParameterizedTest
    @ValueSource(strings = ["LATEST", "ISSUER_SIGNED", "DOCUMENTS"])
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `mDL whose nameSpaces is not a map fails in every shape`(shape: String) {
        val result = CredentialsVerifier().verify(mdlWithNameSpaces(MdlEdgeCaseTestDataGenerator.Shape.valueOf(shape), nameSpaces = UnsignedInteger(0)), MSO_MDOC)

        assertFalse(result.verificationStatus)
        assertEquals(ERROR_CODE_GENERIC, result.verificationErrorCode)
    }

    /** A valid mDL of [shape] whose IssuerSigned `nameSpaces` is replaced by [nameSpaces], or removed when null. */
    private fun mdlWithNameSpaces(shape: MdlEdgeCaseTestDataGenerator.Shape, nameSpaces: DataItem?): String {
        val credential = MdlEdgeCaseTestDataGenerator.create(shape = shape)
        val decoded = CborDataItemUtils.fromByteArray(Base64.getUrlDecoder().decode(credential)) as CborMap
        val issuerSigned = when (shape) {
            MdlEdgeCaseTestDataGenerator.Shape.LATEST -> decoded
            MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED -> decoded.get(UnicodeString("issuerSigned")) as CborMap
            MdlEdgeCaseTestDataGenerator.Shape.DOCUMENTS ->
                ((decoded.get(UnicodeString("documents")) as CborArray).dataItems[0] as CborMap)
                    .get(UnicodeString("issuerSigned")) as CborMap
        }
        issuerSigned.remove(UnicodeString("nameSpaces"))
        if (nameSpaces != null) issuerSigned.put(UnicodeString("nameSpaces"), nameSpaces)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(CborDataItemUtils.toByteArray(decoded))
    }

    /**
     * Shape A credentials whose `issuerAuth` cbor-java alone cannot decode safely: it recurses once per
     * nesting level and allocates from the declared length, which ends in an Error, not an Exception.
     */
    fun unsafeCborMdocCredentials(): List<Arguments> {
        val issuerAuthKey = byteArrayOf(0x6a) + "issuerAuth".toByteArray()
        fun credential(issuerAuth: ByteArray) =
            Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(0xa1.toByte()) + issuerAuthKey + issuerAuth)
        val nesting = 100_000
        return listOf(
            Arguments.of("deeply nested", credential(ByteArray(nesting) { 0x81.toByte() } + 0x00)),
            // A byte string that declares 2^31 - 1 bytes and carries none.
            Arguments.of("huge declared length", credential(byteArrayOf(0x5a, 0x7f, 0xff.toByte(), 0xff.toByte(), 0xff.toByte()))),
        )
    }
}
