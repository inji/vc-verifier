package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc

/**
 * Options for mso_mdoc verification.
 *
 * [strictMdlProfile] (default false): false skips the DS certificate checks of the docType: the
 * KeyUsage and extended key usage checks for mDL and Photo ID and, for the Photo ID only, the
 * issuing_country vs certificate C match. Element types, mandatory elements and the other
 * cross-checks always run. Temporary, until IACA and CRL support in Certify is fixed.
 *
 * [currentTimeMillis] supplies "now" for every mdoc time check (DS certificate validity,
 * validFrom / signed not in the future, validUntil expiry). Injectable so tests can pin the clock.
 */
data class MsoMdocVerificationOptions(
    val strictMdlProfile: Boolean = false,
    val currentTimeMillis: () -> Long = System::currentTimeMillis,
)

/** Clock-skew tolerance applied leniently to every mdoc comparison against "now". */
internal const val MDOC_CLOCK_SKEW_TOLERANCE_MS = 3000L

internal object MsoMdocClock {
    /** True when [instantMillis] is in the future beyond the tolerance (now + tol < instant). */
    fun isAfterNow(instantMillis: Long, nowMillis: Long): Boolean =
        nowMillis + MDOC_CLOCK_SKEW_TOLERANCE_MS < instantMillis

    /** True when [instantMillis] is in the past beyond the tolerance (now - tol > instant). */
    fun isBeforeNow(instantMillis: Long, nowMillis: Long): Boolean =
        nowMillis - MDOC_CLOCK_SKEW_TOLERANCE_MS > instantMillis
}
