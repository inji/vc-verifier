package io.mosip.vercred.vcverifier.constants

import org.bouncycastle.asn1.x509.Extension
import java.math.BigInteger

internal object MsoMdocConstants {
    const val DOCUMENTS = "documents"
    const val X5C = 33L
    const val COSE_ALG_HEADER_LABEL = 1L
    /** COSE algorithm identifier for ES256 (RFC 9053). */
    const val COSE_ALG_ES256 = -7L
    /**
     * ES256 only: the COSE signature is checked by identity-credential's coseSign1CheckSignature,
     * which supports ES256 only. ES384 / ES512 / EdDSA are not supported yet.
     */
    val SUPPORTED_COSE_ALGS = setOf(BigInteger.valueOf(COSE_ALG_ES256))
    const val DOC_TYPE = "docType"
    const val VERSION = "version"
    const val DIGEST_ALGORITHM = "digestAlgorithm"
    const val DIGEST_ID = "digestID"
    const val RANDOM = "random"
    const val ELEMENT_IDENTIFIER = "elementIdentifier"
    const val ELEMENT_VALUE = "elementValue"
    const val VALUE_DIGESTS = "valueDigests"
    const val NAME_SPACES = "nameSpaces"
    val KEY_USAGE_OID: String = Extension.keyUsage.id
    val EXTENDED_KEY_USAGE_OID: String = Extension.extendedKeyUsage.id
    /** Index of the digitalSignature bit in [java.security.cert.X509Certificate.getKeyUsage]. */
    const val KEY_USAGE_DIGITAL_SIGNATURE = 0
    const val VALIDITY_INFO = "validityInfo"
    const val SIGNED = "signed"
    const val EXPECTED_UPDATE = "expectedUpdate"
    /** ISO 18013-5: digestID values must be less than 2^31. */
    val DIGEST_ID_MAX_EXCLUSIVE: BigInteger = BigInteger.valueOf(1L shl 31)
    const val MIN_DIGEST_SALT_BYTES = 16
    /** MSO and DeviceResponse version: major 1, any minor (e.g. "1.0", "1.1"). */
    val MDOC_VERSION_PATTERN = Regex("""^1\.\d+$""")
    val SUPPORTED_DIGEST_ALGORITHMS = setOf("SHA-256", "SHA-384", "SHA-512")
    const val TAG_ENCODED_CBOR = 24L
    const val ISSUER_SIGNED = "issuerSigned"
    const val ISSUER_AUTH = "issuerAuth"
    const val MSO_DEVICE_KEY_INFO = "deviceKeyInfo"

    /** Element identifiers shared by the mDL and the Photo ID. */
    const val ISSUING_COUNTRY = "issuing_country"
    const val ISSUE_DATE = "issue_date"

    /** CBOR tag 1004: full-date (RFC 8943). */
    const val FULL_DATE_TAG = 1004L

    /** CBOR tag 0: tdate, a date-time string (RFC 8949 / RFC 3339). */
    const val DATE_TAG = 0L
}
