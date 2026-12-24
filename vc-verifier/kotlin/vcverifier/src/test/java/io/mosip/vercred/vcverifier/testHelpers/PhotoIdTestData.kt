package io.mosip.vercred.vcverifier.testHelpers

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import org.bouncycastle.asn1.x509.KeyUsage
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.MDOC_DS_EKU
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.ZoneOffset

/** Tiny real 48x64 portraits (a drawn face), so a viewer can actually display them. */
internal object PhotoIdPortraits {
    val JPEG: ByteArray = load("photoid-portrait.jpg")

    /** JP2 container (starts with the 12-byte JP2 signature box). */
    val JPEG2000_CONTAINER: ByteArray = load("photoid-portrait.jp2")

    /** Raw JPEG 2000 codestream (starts with FF 4F FF 51). */
    val JPEG2000_CODESTREAM: ByteArray = load("photoid-portrait.j2k")

    private fun load(name: String): ByteArray =
        PhotoIdPortraits::class.java.classLoader!!.getResourceAsStream("mso_mdoc/$name")!!.use { it.readBytes() }
}

internal fun photoIdMandatoryRecords(
    validFrom: Instant = Instant.now(),
    portrait: ByteArray = PhotoIdPortraits.JPEG,
): List<Pair<String, DataItem>> {
    val issueDate = validFrom.atZone(ZoneOffset.UTC).toLocalDate()
    val expiryDate = issueDate.plusYears(5)
    return listOf(
        "family_name" to UnicodeString("Doe"),
        "given_name" to UnicodeString("Jane"),
        "birth_date" to MdlEdgeCaseTestDataGenerator.fullDate("1990-01-01"),
        "portrait" to ByteString(portrait),
        "issue_date" to MdlEdgeCaseTestDataGenerator.fullDate(issueDate.toString()),
        "expiry_date" to MdlEdgeCaseTestDataGenerator.fullDate(expiryDate.toString()),
        "issuing_authority" to UnicodeString("Test Authority"),
        "issuing_country" to UnicodeString("IN"),
        "age_over_18" to SimpleValue(SimpleValueType.TRUE),
    )
}

/** DS certificate with the Photo ID EKU by default; override to build a non-conformant one. */
internal fun photoIdCertificate(
    keyUsage: Int? = KeyUsage.digitalSignature,
    keyUsageCritical: Boolean = true,
    ekuOid: String? = MDOC_DS_EKU,
    ekuCritical: Boolean = true,
    subject: String = MdlEdgeCaseTestDataGenerator.DEFAULT_SUBJECT,
): X509Certificate = MdlEdgeCaseTestDataGenerator.generateCertificate(
    keyUsage = keyUsage,
    keyUsageCritical = keyUsageCritical,
    ekuOid = ekuOid,
    ekuCritical = ekuCritical,
    subject = subject,
)
