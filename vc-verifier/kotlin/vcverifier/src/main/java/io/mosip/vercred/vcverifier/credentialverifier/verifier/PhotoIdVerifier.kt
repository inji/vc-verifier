package io.mosip.vercred.vcverifier.credentialverifier.verifier

import co.nstant.`in`.cbor.model.Map
import io.mosip.vercred.vcverifier.constants.CredentialValidatorConstants.ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.MDOC_DS_EKU
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_NAMESPACE
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import io.mosip.vercred.vcverifier.utils.MsoMdocVerificationHelper
import java.security.cert.X509Certificate

/**
 * Photo ID checks that run during verification, after the COSE signature and the value digests.
 * All of them are strict profile only:
 * - DS certificate KeyUsage digitalSignature and the generic mdoc document signer EKU
 *   [MDOC_DS_EKU], both critical
 * - issuing_country vs the DS certificate C
 *
 * Runs only for docType org.iso.23220.photoid.1 (chosen by MsoMdocDocTypes).
 */
internal object PhotoIdVerifier : MsoMdocDocTypeVerifier {

    override fun verify(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        dsCertificate: X509Certificate,
        options: MsoMdocVerificationOptions,
    ) {
        // Certify's IACA and CRL support must be fixed before enforcing this by default.
        if (options.strictMdlProfile) {
            MsoMdocVerificationHelper.verifyKeyUsage(dsCertificate)
            MsoMdocVerificationHelper.verifyExtendedKeyUsage(
                dsCertificate,
                MDOC_DS_EKU,
                ERROR_MESSAGE_INVALID_PHOTO_ID_DS_CERT_EKU,
            )
            // TODO: confirm against ISO/IEC TS 23220-4 that a Photo ID issuing_country must match
            //  the DS certificate C. This is an mDL rule (ISO 18013-5).
            MsoMdocVerificationHelper.verifyIssuingCountry(dsCertificate, items, PHOTO_ID_NAMESPACE)
        }
    }
}


