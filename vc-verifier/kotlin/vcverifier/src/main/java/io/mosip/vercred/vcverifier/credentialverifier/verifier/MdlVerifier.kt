package io.mosip.vercred.vcverifier.credentialverifier.verifier

import co.nstant.`in`.cbor.model.Map
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_CODE_INVALID_ISSUING_JURISDICTION
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_ISSUING_JURISDICTION
import io.mosip.vercred.vcverifier.constants.MdlConstants.ISSUING_JURISDICTION
import io.mosip.vercred.vcverifier.constants.MdlConstants.MDL_DS_EKU
import io.mosip.vercred.vcverifier.constants.MdlConstants.MDL_NAMESPACE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.EXTENDED_KEY_USAGE_OID
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_DIGITAL_SIGNATURE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.KEY_USAGE_OID
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.elementText
import io.mosip.vercred.vcverifier.exception.ValidationException
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.cert.X509Certificate

/**
 * mDL checks that run during verification, after the COSE signature and the value digests:
 * - DS certificate KeyUsage digitalSignature and the mDL EKU, both critical (ISO 18013-5 Table B.3;
 *   strict mDL profile only)
 * - issuing_country vs the DS certificate C, issuing_jurisdiction vs the DS certificate ST
 *
 * Runs only for docType org.iso.18013.5.1.mDL (chosen by MsoMdocDocTypes).
 */
internal object MdlVerifier : MsoMdocDocTypeVerifier {

    override fun verify(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        dsCertificate: X509Certificate,
        options: MsoMdocVerificationOptions,
    ) {
        // TODO: always run this check (ISO 18013-5 Table B.3) once issuers' DS certificates
        //  include KeyUsage/EKU.
        if (options.strictMdlProfile) {
            MdocVerificationHelper.verifyKeyUsage(dsCertificate)
            MdocVerificationHelper.verifyExtendedKeyUsage(
                dsCertificate,
                MDL_DS_EKU,
                ERROR_MESSAGE_INVALID_DS_CERT_EKU,
            )
        }
        MdocVerificationHelper.verifyIssuingCountry(dsCertificate, items, MDL_NAMESPACE)
        verifyIssuingJurisdiction(dsCertificate, items)
    }

    private fun verifyIssuingJurisdiction(
        dsCertificate: X509Certificate,
        items: List<DecodedIssuerSignedItem>,
    ) {
        val stateOrProvinceName =
            MdocVerificationHelper.extractDnAttribute(dsCertificate.subjectX500Principal, BCStyle.ST)
                ?: return
        val issuingJurisdiction = items.elementText(ISSUING_JURISDICTION, MDL_NAMESPACE) ?: return

        if (issuingJurisdiction != stateOrProvinceName) {
            throw ValidationException(
                ERROR_MESSAGE_INVALID_ISSUING_JURISDICTION,
                ERROR_CODE_INVALID_ISSUING_JURISDICTION
            )
        }
    }
}
