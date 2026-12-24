package io.mosip.vercred.vcverifier.testHelpers

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.UnicodeString
import org.junit.jupiter.api.Test
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.io.File
import java.time.Instant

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
        val cert = photoIdCertificate()
        val now = Instant.parse("2026-11-16T00:00:00Z")
        val validFrom = now
        val validUntil = Instant.parse("2031-11-17T00:00:00Z")

        fun create(
            records: List<Pair<String, DataItem>> = photoIdMandatoryRecords(validFrom),
            shape: MdlEdgeCaseTestDataGenerator.Shape = MdlEdgeCaseTestDataGenerator.Shape.LATEST,
            tamperedElement: Pair<String, DataItem>? = null,
        ) = factory.create(
            shape = shape,
            now = now,
            validFrom = validFrom,
            validUntil = validUntil,
            topLevelDocType = PHOTO_ID_DOCTYPE,
            msoDocType = PHOTO_ID_DOCTYPE,
            records = emptyList(),
            extraNamespaces = mapOf(PHOTO_ID_NAMESPACE to records),
            certificate = cert,
            tamperedElement = tamperedElement,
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

        write("photoid-valid", create())
        write("photoid-shape-b", create(shape = MdlEdgeCaseTestDataGenerator.Shape.ISSUER_SIGNED))
        write("photoid-shape-c", create(shape = MdlEdgeCaseTestDataGenerator.Shape.DOCUMENTS))
        write("photoid-expired", expired)
        write(
            "photoid-jpeg2000",
            create(records = photoIdMandatoryRecords(validFrom, PhotoIdPortraits.JPEG2000_CONTAINER)),
        )
        // age_over_18 is left out of both the nameSpaces and the MSO, so the namespace counts as fully disclosed.
        write(
            "photoid-missing-element",
            create(records = photoIdMandatoryRecords(validFrom).filterNot { it.first == "age_over_18" }),
        )
        write(
            "photoid-wrong-type",
            create(
                records = photoIdMandatoryRecords(validFrom).map { (id, value) ->
                    if (id == "portrait") id to UnicodeString("base64-portrait") else id to value
                },
            ),
        )
        // The tampered value has the right type, so it is caught by the digest check, not the type check.
        write("photoid-tampered", create(tamperedElement = "family_name" to UnicodeString("Smith")))
    }

    private fun write(name: String, credential: String) {
        File("src/test/resources/mso_mdoc/$name.b64url").writeText(credential)
    }
}
