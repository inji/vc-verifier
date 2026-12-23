# mso_mdoc (mDL) presentation verification

vc-verifier checks an `mso_mdoc` presentation received over **OpenID4VP 1.0**: one `vp_token`
entry for an `mso_mdoc` DCQL query, which is a base64url-encoded ISO/IEC 18013-5 `DeviceResponse`.
Checks on the credential itself are in [mso-mdoc-verification-support.md](mso-mdoc-verification-support.md).

## API

```kotlin
val result: MsoMdocPresentationVerificationResult = PresentationVerifier().verifyDeviceResponse(
    deviceResponse = vpTokenEntry,                         // base64url CBOR DeviceResponse
    clientId = "x509_san_dns:verifier.example.com",       // as sent, including the prefix
    nonce = requestNonce,
    jwkThumbprint = encryptionKeyThumbprint,               // RFC 7638 SHA-256; null if not encrypted
    responseUri = "https://verifier.example.com/response", // or redirect_uri for redirect modes
    mdocStrictProfile = false,                             // same meaning as for credentials
)
```

Pass the values **from the verifier's own request**, never values read from the wallet's response.
Call it once per `vp_token` entry. With DCQL `multiple: true`, each mDL arrives as its own entry.

The caller still matches the result against its DCQL query (`doctype_value` and requested claims).
vc-verifier does not see the query.

`jwkThumbprint` is the 32-byte digest, not its base64url text. The verifier owns its response-encryption
key, so it computes the thumbprint itself, for example with Nimbus JOSE + JWT:

```kotlin
val encryptionKeyThumbprint: ByteArray = JWK.parse(jwkJson).computeThumbprint().decode()
```

When the verifier publishes several encryption keys, thumbprint the one the wallet used, matched by the JWE `kid`.
A blank `clientId`, `nonce` or `responseUri`, or a thumbprint that is not 32 bytes, throws
`IllegalArgumentException`: these are mistakes in the calling verifier, so catch it in the integration and do
not let it surface as a server error.

### With credential status

`verifyDeviceResponseAndGetCredentialStatus(...)` takes the same values plus an optional
`statusPurposeList`, and also checks the MSO status list of each document that verified. HAIP 1.0 verifiers
need this. The status does **not** change `verificationResult`: a revoked mDL whose proofs verify is still
`true`, so check each document's `credentialStatus` too. An empty `credentialStatus` means no status list
was checked (the document failed, or its MSO has no status list); it does not mean the status is valid, so
handle it as your status policy requires.

## What the caller must still check

- **Issuer trust.** The DS certificate is not checked against a trusted issuer (IACA) root yet. Success means
  "signed by the certificate in the mdoc", and **anyone can create such a certificate**. Do not show a
  presentation as coming from a genuine authority on this result alone.
- **Number of documents.** Every document in a `DeviceResponse` is verified and returned. HAIP 1.0 sends each
  mdoc in its own `DeviceResponse`, and DCQL `multiple: false` allows one presentation per `vp_token` entry. In both cases
  reject a result with `documentResults.size > 1`.
- **Who signed an element.** One element can be both issuer-signed and device-signed (with
  `keyAuthorizations`). The issuer-signed value takes precedence. If you merge the two maps, never let
  `deviceSignedClaims` overwrite `issuerSignedClaims`.
- **Removed elements.** `deviceSignature` does not cover `issuerSigned`, so an issuer-signed element removed
  after signing cannot be detected: it looks like an element the holder chose not to disclose. Check that every
  element you requested is in the result. For an element that must be attested by the issuer, check
  `issuerSignedClaims` only: the same element in `deviceSignedClaims` is attested by the wallet alone.
- **Expiry and status.** See [Result](#result) and [With credential status](#with-credential-status).

## Checks

**DeviceResponse**

| Check | Rule | Code |
|---|---|---|
| Encoding | base64url, one CBOR map, definite-length, at most 64 nesting levels; no repeated keys in the DeviceResponse map | `ERR_INVALID_DEVICE_RESPONSE` |
| `version` | major version 1 (`1.x`), as for the MSO | `ERR_INVALID_DEVICE_RESPONSE` |
| `status` | `0` | `ERR_DEVICE_RESPONSE_STATUS` |
| `documents` | present and not empty; **every** document is verified | `ERR_DEVICE_RESPONSE_STATUS` |
| Document | text `docType`, `issuerSigned` map, `deviceSigned` map; no repeated keys in the document, `issuerSigned` or `deviceSigned` | `ERR_INVALID_DEVICE_RESPONSE` |

**Issuer proof (each document)**

| Check | Rule | Code |
|---|---|---|
| `issuerSigned` | Exactly `{ issuerAuth, ? nameSpaces }`. The wrapper shapes accepted for credentials are not accepted here | `ERR_INVALID_DEVICE_RESPONSE` |
| `issuerSigned` | `CredentialsVerifier.verify` for `MSO_MDOC` on the bytes as received (MSO signature, DS certificate, digests, mDL rules), so an expired mDL is still `true` with `ERR_VC_EXPIRED`. Hidden elements are fine | as for credentials |
| `docType` | `Document.docType` equals the MSO `docType` | `ERR_INVALID_DOC_TYPE` |

**Holder proof (each document, only after the issuer proof passes)**

| Check | Rule | Code |
|---|---|---|
| Device key | MSO `deviceKeyInfo.deviceKey` is an EC2 P-256 COSE_Key on the curve | `ERR_INVALID_DEVICE_KEY` |
| `deviceAuth` | `deviceMac` only | `ERR_UNSUPPORTED_DEVICE_AUTH` |
| `deviceAuth` | exactly one of `deviceSignature` / `deviceMac` | `ERR_INVALID_DEVICE_AUTH` |
| `deviceSignature` | COSE_Sign1, `alg` ES256 in the protected header, payload null (detached); `crit`, if present, is in the protected header and lists only `alg` | `ERR_INVALID_DEVICE_AUTH` |
| Signature | verifies with the device key over `DeviceAuthenticationBytes` (below) | `ERR_INVALID_DEVICE_SIGNATURE` |
| `deviceSigned.nameSpaces` | tag-24 `DeviceNameSpaces`, at least one element per namespace, no repeated keys | `ERR_INVALID_DEVICE_RESPONSE` |
| Device-signed elements | each allowed by MSO `keyAuthorizations` (whole namespace, or the element) | `ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT` |
| Element values | each converts to a plain type (below). Checked after both proofs pass, which keep their `true` results | `ERR_UNSUPPORTED_ELEMENT_VALUE` |

The signed message (OpenID4VP 1.0 Appendix B.2.6.1, ISO 18013-5 §9.1.3.4):

```
OpenID4VPHandoverInfo    = [ clientId, nonce, jwkThumbprint / null, responseUri ]
SessionTranscript        = [ null, null, [ "OpenID4VPHandover", SHA-256(CBOR(OpenID4VPHandoverInfo)) ] ]
DeviceAuthenticationBytes = #6.24(bstr .cbor [ "DeviceAuthentication", SessionTranscript, docType, DeviceNameSpacesBytes ])
```

`DeviceNameSpacesBytes` is used exactly as received; `docType` is plain text, so it is encoded again. A response made for another
request (different `nonce`, `clientId`, `responseUri` or encryption key) or by another wallet fails
with `ERR_INVALID_DEVICE_SIGNATURE`.

## Result

`MsoMdocPresentationVerificationResult`:

| Field | Meaning |
|---|---|
| `verificationResult` | Overall. `true` only if the DeviceResponse is valid and every document verified; otherwise the response error or the first failing document's error |
| `documentResults` | One `MsoMdocDocumentVerificationResult` per document, in order |
| `documentErrors` | Documents the wallet could not return, with their ISO error code. Unsigned: for diagnosis only |

`MsoMdocDocumentVerificationResult`:

| Field | Meaning |
|---|---|
| `docType` | `Document.docType` |
| `verificationResult` | Combined result for the document |
| `issuerProofResult` | Issuer proof, including the docType check. `null` if the document was malformed |
| `holderProofResult` | Holder proof. `null` if not run (issuer proof or docType failed) |
| `issuerSignedClaims` | `{ namespace: { element: value } }`, only when the document verified |
| `deviceSignedClaims` | Same form, wallet-attested only (not by the issuer); only when the document verified |
| `elementErrors` | `{ namespace: { element: error code } }`: elements the wallet could not return, also for a document that failed. Unsigned: for diagnosis only |

Claim values are plain types: `String` (dates as their text), `Long`/`BigInteger`, `Boolean`,
`Double`, `ByteArray` (e.g. `portrait`), `List`, `Map`, or `null`.

As for credentials, `true` with `ERR_VC_EXPIRED` means the mDL is expired, not valid.

## Not supported

- `deviceMac` holder proof (ISO 18013-5 requires verifiers to support it; HAIP 1.0 does not use it)
- Algorithms other than ES256 for the device signature, and device keys other than P-256
- DC API (`dc_api` / `dc_api.jwt`, `OpenID4VPDCAPIHandover`)
- ISO 18013-7:2024 (draft 18) `OID4VPHandover` with a wallet-generated nonce
- In-person (proximity) presentation
- IACA trust chain check (see [What the caller must still check](#what-the-caller-must-still-check))
