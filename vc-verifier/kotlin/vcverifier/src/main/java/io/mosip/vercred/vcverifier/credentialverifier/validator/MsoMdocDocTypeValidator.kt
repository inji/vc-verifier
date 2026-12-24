package io.mosip.vercred.vcverifier.credentialverifier.validator

import co.nstant.`in`.cbor.model.Map
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.DecodedIssuerSignedItem
import io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.MsoMdocVerificationOptions

/**
 * Checks for one mdoc docType that run during validation, before the signature is checked.
 * Generic mdoc checks stay in MsoMdocValidator.
 */
internal interface MsoMdocDocTypeValidator {
    fun validate(items: List<DecodedIssuerSignedItem>, mso: Map, options: MsoMdocVerificationOptions)
}
