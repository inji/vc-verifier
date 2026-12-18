package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc

import co.nstant.`in`.cbor.model.Map
import co.nstant.`in`.cbor.model.UnicodeString
import io.mosip.vercred.vcverifier.constants.MdlConstants.MDL_DOCTYPE
import io.mosip.vercred.vcverifier.constants.MsoMdocConstants.DOC_TYPE
import io.mosip.vercred.vcverifier.constants.PhotoIdConstants.PHOTO_ID_DOCTYPE
import io.mosip.vercred.vcverifier.credentialverifier.validator.MdlValidator
import io.mosip.vercred.vcverifier.credentialverifier.validator.MsoMdocDocTypeValidator
import io.mosip.vercred.vcverifier.credentialverifier.validator.PhotoIdValidator
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MdlVerifier
import io.mosip.vercred.vcverifier.credentialverifier.verifier.MsoMdocDocTypeVerifier
import io.mosip.vercred.vcverifier.credentialverifier.verifier.PhotoIdVerifier
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils.getOrNull

/**
 * Picks the docType checks by the MSO `docType`. To support another docType, add its validator
 * and verifier here. A docType with no entry gets only the generic mdoc checks.
 */
internal object MsoMdocDocTypes {
    private val validators: kotlin.collections.Map<String, MsoMdocDocTypeValidator> =
        mapOf(
            MDL_DOCTYPE to MdlValidator,
            PHOTO_ID_DOCTYPE to PhotoIdValidator,
        )
    private val verifiers: kotlin.collections.Map<String, MsoMdocDocTypeVerifier> =
        mapOf(
            MDL_DOCTYPE to MdlVerifier,
            PHOTO_ID_DOCTYPE to PhotoIdVerifier,
        )

    fun validatorFor(mso: Map): MsoMdocDocTypeValidator? = docTypeOf(mso)?.let { validators[it] }

    fun verifierFor(mso: Map): MsoMdocDocTypeVerifier? = docTypeOf(mso)?.let { verifiers[it] }

    private fun docTypeOf(mso: Map): String? = (mso.getOrNull(DOC_TYPE) as? UnicodeString)?.string
}
