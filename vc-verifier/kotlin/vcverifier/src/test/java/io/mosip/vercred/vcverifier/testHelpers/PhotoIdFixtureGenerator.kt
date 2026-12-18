package io.mosip.vercred.vcverifier.testHelpers

import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.io.File
import java.time.Instant
import java.time.ZoneOffset

internal fun photoIdMandatoryRecords(validFrom: Instant = Instant.now()): List<Pair<String, DataItem>> {
    val issueDate = validFrom.atZone(ZoneOffset.UTC).toLocalDate()
    val expiryDate = issueDate.plusYears(5)
    return listOf(
        "family_name" to UnicodeString("Doe"),
        "given_name" to UnicodeString("Jane"),
        "birth_date" to MdlEdgeCaseTestDataGenerator.fullDate("1990-01-01"),
        "portrait" to ByteString(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())),
        "issue_date" to MdlEdgeCaseTestDataGenerator.fullDate(issueDate.toString()),
        "expiry_date" to MdlEdgeCaseTestDataGenerator.fullDate(expiryDate.toString()),
        "issuing_authority" to UnicodeString("Test Authority"),
        "issuing_country" to UnicodeString("IN"),
        "age_over_18" to SimpleValue(SimpleValueType.TRUE),
    )
}

/**
 * Regenerates the Photo ID fixtures under `src/test/resources/mso_mdoc/`.
 * Skipped unless explicitly requested, so regular test runs never modify tracked resources:
 *
 *     $env:GENERATE_PHOTO_ID_FIXTURES = "true"
 *     ./gradlew :vcverifier:testDebugUnitTest --tests "*PhotoIdFixtureGenerator*"
 */
@EnabledIfEnvironmentVariable(named = "GENERATE_PHOTO_ID_FIXTURES", matches = "true")
class PhotoIdFixtureGenerator {

    private val factory = MdlEdgeCaseTestDataGenerator

    @Test
    fun generateResourceFixtures() {
        val cert = factory.generateCertificate(ekuCritical = true)
        val now = Instant.parse("2026-11-16T00:00:00Z")
        val validFrom = now
        val validUntil = Instant.parse("2031-11-17T00:00:00Z")
        val records = photoIdMandatoryRecords(validFrom)

        fun valid(shape: MdlEdgeCaseTestDataGenerator.Shape) = factory.create(
            shape = shape,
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
        val expired = factory.create(
            shape = MdlEdgeCaseTestDataGenerator.Shape.LATEST,
            now = expValidFrom,
            signed = expValidFrom,
            validFrom = expValidFrom,
            validUntil = expValidUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to photoIdMandatoryRecords(expValidFrom)),
            certificate = cert,
        )

        File("src/test/resources/mso_mdoc/photoid-valid.b64url")
            .writeText(valid(MdlEdgeCaseTestDataGenerator.Shape.LATEST))
        File("src/test/resources/mso_mdoc/photoid-shape-b.b64url")
            .writeText(valid(MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED))
        File("src/test/resources/mso_mdoc/photoid-shape-c.b64url")
            .writeText(valid(MdlEdgeCaseTestDataGenerator.Shape.DOCUMENTS))
        File("src/test/resources/mso_mdoc/photoid-expired.b64url").writeText(expired)
    }
}
