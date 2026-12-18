package io.mosip.vercred.vcverifier.credentialverifier.verifier

import co.nstant.`in`.cbor.model.Map
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_DS_CERT_SUBJECT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_KEY_USAGE
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_SUBJECT
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.EXTENDED_KEY_USAGE_OID
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_DIGITAL_SIGNATURE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_OID
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_ISSUING_COUNTRY
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.elementText
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.logging.Logger
import javax.security.auth.x500.X500Principal

/**
 * Photo ID checks that run during verification, after the COSE signature and the value digests:
 * - DS certificate KeyUsage digitalSignature and a critical extendedKeyUsage extension (strict
 *   profile only)
 * - issuing_country vs the DS certificate C
 *
 * Runs only for docType org.iso.23220.photoid.1 (chosen by MsoMdocDocTypes).
 */
internal object PhotoIdVerifier : MsoMdocDocTypeVerifier {

    private val logger = Logger.getLogger(PhotoIdVerifier::class.java.name)

    override fun verify(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        dsCertificate: X509Certificate,
        options: MsoMdocVerificationOptions,
    ) {
        // Certify's IACA and CRL support must be fixed before enforcing this by default.
        if (options.strictMdlProfile) {
            verifyDsCertificateProfile(dsCertificate)
        }
        verifyIssuingCountry(dsCertificate, items)
    }

    private fun verifyDsCertificateProfile(dsCertificate: X509Certificate) {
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

        val extendedKeyUsage = try {
            dsCertificate.extendedKeyUsage
        } catch (exception: CertificateParsingException) {
            logger.severe("Unable to parse DS certificate extended key usage: ${exception.message}")
            null
        }
        val hasEku = !extendedKeyUsage.isNullOrEmpty() || hasBouncyCastleEku(dsCertificate)
        if (!hasEku ||
            !criticalOids.contains(EXTENDED_KEY_USAGE_OID)
        ) {
            throw ValidationException(
                ERROR_MESSAGE_INVALID_DS_CERT_EKU,
                ERROR_CODE_INVALID_DS_CERT_EKU
            )
        }
    }

    private fun hasBouncyCastleEku(dsCertificate: X509Certificate): Boolean {
        val extensionBytes = dsCertificate.getExtensionValue(Extension.extendedKeyUsage.id) ?: return false
        return try {
            val octets = ASN1OctetString.getInstance(extensionBytes).octets
            val eku = ExtendedKeyUsage.getInstance(octets)
            eku.size() > 0
        } catch (_: Exception) {
            false
        }
    }

    private fun verifyIssuingCountry(
        dsCertificate: X509Certificate,
        items: List<DecodedIssuerSignedItem>,
    ) {
        // Only an undisclosed element is skipped; a disclosed "" must still match the cert.
        val issuingCountry = items.elementText(PHOTO_ID_ISSUING_COUNTRY, PHOTO_ID_NAMESPACE) ?: return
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
     */
    private fun extractDnAttribute(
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


