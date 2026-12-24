package io.mosip.vercred.vcverifier.credentialverifier.verifier

import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_SUBJECT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_SUBJECT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.MdocConstants.ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.EXTENDED_KEY_USAGE_OID
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_DIGITAL_SIGNATURE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_OID
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.elementText
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.logging.Logger
import javax.security.auth.x500.X500Principal

/** DS certificate and issuer checks shared by the docType verifiers (mDL, Photo ID). */
internal object MdocVerificationHelper {

    private val logger = Logger.getLogger(MdocVerificationHelper::class.java.name)

    /** KeyUsage must be critical and include digitalSignature. */
    fun verifyKeyUsage(dsCertificate: X509Certificate) {
        val criticalOids = dsCertificate.criticalExtensionOIDs ?: emptySet()
        val keyUsage = dsCertificate.keyUsage
        if (keyUsage == null ||
            keyUsage.size <= KEY_USAGE_DIGITAL_SIGNATURE ||
            !keyUsage[KEY_USAGE_DIGITAL_SIGNATURE] ||
            !criticalOids.contains(KEY_USAGE_OID)
        ) {
            throw ValidationException(
                ERROR_MESSAGE_INVALID_DS_CERT_KEY_USAGE,
                ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
            )
        }
    }

    /** The EKU extension must be critical and list [requiredEku]. */
    fun verifyExtendedKeyUsage(dsCertificate: X509Certificate, requiredEku: String, errorMessage: String) {
        val criticalOids = dsCertificate.criticalExtensionOIDs ?: emptySet()
        val extendedKeyUsage = try {
            dsCertificate.extendedKeyUsage
        } catch (exception: CertificateParsingException) {
            logger.severe("Unable to parse DS certificate extended key usage: ${exception.message}")
            null
        }
        if (extendedKeyUsage == null ||
            !extendedKeyUsage.contains(requiredEku) ||
            !criticalOids.contains(EXTENDED_KEY_USAGE_OID)
        ) {
            throw ValidationException(errorMessage, ERROR_CODE_INVALID_DS_CERT_EKU)
        }
    }

    /** issuing_country of [namespace] must equal the DS certificate C; skipped when not disclosed. */
    fun verifyIssuingCountry(
        dsCertificate: X509Certificate,
        items: List<DecodedIssuerSignedItem>,
        namespace: String,
    ) {
        // Only an undisclosed element is skipped; a disclosed "" must still match the cert.
        val issuingCountry = items.elementText(ISSUING_COUNTRY, namespace) ?: return
        val countryName = extractDnAttribute(dsCertificate.subjectX500Principal, BCStyle.C)
            ?: throw ValidationException(
                ERROR_MESSAGE_INVALID_ISSUING_COUNTRY,
                ERROR_CODE_INVALID_ISSUING_COUNTRY
            )
        if (issuingCountry != countryName) {
            throw ValidationException(
                ERROR_MESSAGE_INVALID_ISSUING_COUNTRY,
                ERROR_CODE_INVALID_ISSUING_COUNTRY
            )
        }
    }

    /**
     * Returns the raw (unescaped) value of the first [oid] RDN in [principal], or null when the
     * attribute is absent. An unparseable subject is a certificate error, not "absent".
     * Handles a multi-valued RDN by looking at every attribute of the RDN.
     */
    fun extractDnAttribute(
        principal: X500Principal,
        oid: ASN1ObjectIdentifier,
    ): String? {
        val subject = try {
            X500Name.getInstance(principal.encoded)
        } catch (exception: Exception) {
            logger.severe("Unable to parse DS certificate subject: ${exception.message}")
            throw ValidationException(
                ERROR_MESSAGE_INVALID_DS_CERT_SUBJECT,
                ERROR_CODE_INVALID_DS_CERT_SUBJECT
            )
        }
        val rdns = subject.getRDNs(oid)
        if (rdns.isEmpty()) {
            return null
        }
        val attribute = rdns[0].typesAndValues.firstOrNull { it.type == oid }
        return (attribute?.value as? ASN1String)?.string
            ?: throw ValidationException(
                ERROR_MESSAGE_INVALID_DS_CERT_SUBJECT,
                ERROR_CODE_INVALID_DS_CERT_SUBJECT
            )
    }
}
