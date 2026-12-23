package io.mosip.vercred.vcverifier.credentialverifier.verifier

import co.nstant.`in`.cbor.model.Map
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions
import java.security.cert.X509Certificate

/**
 * Checks for one mdoc docType that run during verification, after the signature and digests.
 * Generic mdoc checks stay in MsoMdocVerifier.
 */
internal interface MsoMdocDocTypeVerifier {
    fun verify(
        items: List<DecodedIssuerSignedItem>,
        mso: Map,
        dsCertificate: X509Certificate,
        options: MsoMdocVerificationOptions,
    )
}
