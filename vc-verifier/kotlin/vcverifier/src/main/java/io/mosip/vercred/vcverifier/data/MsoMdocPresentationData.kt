package io.mosip.vercred.vcverifier.data

/**
 * Result of verifying one `mso_mdoc` presentation: one ISO 18013-5 `DeviceResponse`, i.e. one
 * `vp_token` entry of an OpenID4VP 1.0 response.
 *
 * @param verificationResult the overall result. It is successful only when the DeviceResponse
 *   itself is valid (structure, `version`, `status` 0, at least one document) and every document
 *   verified. Otherwise it carries the response-level error, or the first failing document's error.
 *   As with credential verification, an expired mDL that otherwise verifies is successful with
 *   `ERR_VC_EXPIRED`.
 * @param documentResults one entry per `documents[]` element, in order. Empty when the
 *   DeviceResponse could not be read.
 */
data class MsoMdocPresentationVerificationResult(
    val verificationResult: VerificationResult,
    val documentResults: List<MsoMdocDocumentVerificationResult>,
)

/**
 * Result for one `Document` of a DeviceResponse.
 *
 * @param docType `Document.docType` as received, or null when it is missing.
 * @param verificationResult the combined result: the first of the structure, issuer proof,
 *   docType and holder proof checks that failed, otherwise the issuer proof result (which may carry
 *   `ERR_VC_EXPIRED`).
 * @param issuerProofResult the `issuerSigned` checks (MSO signature, DS certificate, digests, mDL
 *   checks), the same as credential verification of `mso_mdoc`. Null when not run.
 * @param holderProofResult the `deviceSigned` checks (deviceSignature over the OpenID4VP
 *   SessionTranscript, keyAuthorizations). Null when not run, which happens when the issuer proof or
 *   the docType check failed.
 * @param issuerSignedClaims the issuer-signed elements, as `{ namespace: { element: value } }`.
 *   Filled only when [verificationResult] is successful. Values are plain Kotlin types: String,
 *   Long or BigInteger, Boolean, Double, ByteArray, List, Map, or null. Dates (tag 0 / 1004) are
 *   returned as their text.
 * @param deviceSignedClaims the device-signed elements (`deviceSigned.nameSpaces`), in the same
 *   form. These are attested by the wallet only, not by the issuer. Filled only when
 *   [verificationResult] is successful; usually empty.
 */
data class MsoMdocDocumentVerificationResult(
    val docType: String?,
    val verificationResult: VerificationResult,
    val issuerProofResult: VerificationResult?,
    val holderProofResult: VerificationResult?,
    val issuerSignedClaims: Map<String, Map<String, Any?>> = emptyMap(),
    val deviceSignedClaims: Map<String, Map<String, Any?>> = emptyMap(),
)
