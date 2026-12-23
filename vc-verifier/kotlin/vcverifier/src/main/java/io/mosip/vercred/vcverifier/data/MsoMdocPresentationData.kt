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
 *   A successful issuer proof means the mdoc was signed by the certificate it carries. That
 *   certificate is not checked against a trusted issuer (IACA) root yet, so success alone does not
 *   show that a genuine authority issued it.
 * @param documentResults one entry per `documents[]` element, in order. Empty when the
 *   DeviceResponse could not be read. Several documents are accepted: a caller whose profile allows
 *   one per `vp_token` entry (HAIP 1.0, or DCQL `multiple: false`) must reject a size above 1.
 * @param documentErrors the `documentErrors` of the DeviceResponse: documents the wallet could not
 *   return. Sent by the wallet unsigned, so use it for diagnosis only. Returned whenever the
 *   DeviceResponse could be decoded, also when it is rejected.
 */
data class MsoMdocPresentationVerificationResult(
    val verificationResult: VerificationResult,
    val documentResults: List<MsoMdocDocumentVerificationResult>,
    val documentErrors: List<MsoMdocDocumentError> = emptyList(),
)

/** One `documentErrors` entry: a requested document the wallet did not return, and its ISO 18013-5 error code. */
data class MsoMdocDocumentError(val docType: String, val errorCode: Long)

/**
 * [MsoMdocPresentationVerificationResult] with the status list result of each document.
 *
 * [verificationResult] does not include the status: a revoked mDL whose proofs verify is still
 * successful here, so check [MsoMdocDocumentResultWithCredentialStatus.credentialStatus] too.
 */
data class MsoMdocPresentationResultWithCredentialStatus(
    val verificationResult: VerificationResult,
    val documentResults: List<MsoMdocDocumentResultWithCredentialStatus>,
    val documentErrors: List<MsoMdocDocumentError> = emptyList(),
)

/**
 * @param credentialStatus status per purpose, as returned by `CredentialsVerifier.getCredentialStatus`.
 *   Empty when the document did not verify (the status is not checked) or its MSO has no status list.
 */
data class MsoMdocDocumentResultWithCredentialStatus(
    val documentResult: MsoMdocDocumentVerificationResult,
    val credentialStatus: Map<String, CredentialStatusResult>,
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
 *   [verificationResult] is successful; usually empty. An element may appear here and in
 *   [issuerSignedClaims]: the issuer-signed value takes precedence, so do not let a merge of the two
 *   overwrite it.
 * @param elementErrors the `errors` of the document, as `{ namespace: { element: error code } }`:
 *   elements the wallet could not return. Unsigned, so use it for diagnosis only. Returned for a
 *   failed document too, whenever the document could be read.
 */
data class MsoMdocDocumentVerificationResult(
    val docType: String?,
    val verificationResult: VerificationResult,
    val issuerProofResult: VerificationResult?,
    val holderProofResult: VerificationResult?,
    val issuerSignedClaims: Map<String, Map<String, Any?>> = emptyMap(),
    val deviceSignedClaims: Map<String, Map<String, Any?>> = emptyMap(),
    val elementErrors: Map<String, Map<String, Long>> = emptyMap(),
)
