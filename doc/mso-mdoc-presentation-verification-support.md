# mso_mdoc (mDL) presentation verification

vc-verifier checks an `mso_mdoc` presentation received over **OpenID4VP 1.0**: one `vp_token`
entry for an `mso_mdoc` DCQL query, which is a base64url-encoded ISO/IEC 18013-5 `DeviceResponse`.
Checks on the credential itself are in [mso-mdoc-verification-support.md](mso-mdoc-verification-support.md).

## API

```kotlin
val result: MsoMdocPresentationVerificationResult = PresentationVerifier().verifyMsoMdocPresentation(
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

## Checks

**DeviceResponse**

| Check | Rule | Code |
|---|---|---|
| Encoding | base64url, one CBOR map, definite-length, no repeated keys on the hashed/signed path, at most 64 nesting levels | `ERR_INVALID_DEVICE_RESPONSE` |
| `version` | `1.0` | `ERR_INVALID_DEVICE_RESPONSE` |
| `status` | `0` | `ERR_DEVICE_RESPONSE_STATUS` |
| `documents` | present and not empty; **every** document is verified | `ERR_DEVICE_RESPONSE_STATUS` |
| Document | text `docType`, `issuerSigned` map, `deviceSigned` map | `ERR_INVALID_DEVICE_RESPONSE` |

**Issuer proof (each document)**

| Check | Rule | Code |
|---|---|---|
| `issuerSigned` | All credential checks, on the bytes as received (MSO signature, DS certificate, digests, mDL rules). Hidden elements are fine | as for credentials |
| `docType` | `Document.docType` equals the MSO `docType` | `ERR_INVALID_DOC_TYPE` |

**Holder proof (each document, only after the issuer proof passes)**

| Check | Rule | Code |
|---|---|---|
| Device key | MSO `deviceKeyInfo.deviceKey` is an EC2 P-256 COSE_Key on the curve | `ERR_INVALID_DEVICE_KEY` |
| `deviceAuth` | `deviceMac` only | `ERR_UNSUPPORTED_DEVICE_AUTH` |
| `deviceAuth` | exactly one of `deviceSignature` / `deviceMac` | `ERR_INVALID_DEVICE_SIGNATURE` |
| `deviceSignature` | COSE_Sign1, `alg` ES256 in the protected header, payload null (detached) | `ERR_INVALID_DEVICE_SIGNATURE` |
| Signature | verifies with the device key over `DeviceAuthenticationBytes` (below) | `ERR_INVALID_DEVICE_SIGNATURE` |
| `deviceSigned.nameSpaces` | tag-24 `DeviceNameSpaces` | `ERR_INVALID_DEVICE_RESPONSE` |
| Device-signed elements | each allowed by MSO `keyAuthorizations` (whole namespace, or the element) | `ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT` |

The signed message (OpenID4VP 1.0 Appendix B.2.6.1, ISO 18013-5 §9.1.3.4):

```
OpenID4VPHandoverInfo    = [ clientId, nonce, jwkThumbprint / null, responseUri ]
SessionTranscript        = [ null, null, [ "OpenID4VPHandover", SHA-256(CBOR(OpenID4VPHandoverInfo)) ] ]
DeviceAuthenticationBytes = #6.24(bstr .cbor [ "DeviceAuthentication", SessionTranscript, docType, DeviceNameSpacesBytes ])
```

`docType` and `DeviceNameSpacesBytes` are used exactly as received. A response made for another
request (different `nonce`, `clientId`, `responseUri` or encryption key) or by another wallet fails
with `ERR_INVALID_DEVICE_SIGNATURE`.

## Result

`MsoMdocPresentationVerificationResult`:

| Field | Meaning |
|---|---|
| `verificationResult` | Overall. `true` only if the DeviceResponse is valid and every document verified; otherwise the response error or the first failing document's error |
| `documentResults` | One `MsoMdocDocumentVerificationResult` per document, in order |

`MsoMdocDocumentVerificationResult`:

| Field | Meaning |
|---|---|
| `docType` | `Document.docType` |
| `verificationResult` | Combined result for the document |
| `issuerProofResult` | Issuer proof, including the docType check. `null` if the document was malformed |
| `holderProofResult` | Holder proof. `null` if not run (issuer proof or docType failed) |
| `issuerSignedClaims` | `{ namespace: { element: value } }`, only when the document verified |
| `deviceSignedClaims` | Same form, wallet-attested only (not by the issuer); only when the document verified |

Claim values are plain types: `String` (dates as their text), `Long`/`BigInteger`, `Boolean`,
`Double`, `ByteArray` (e.g. `portrait`), `List`, `Map`, or `null`.

As for credentials, `true` with `ERR_VC_EXPIRED` means the mDL is expired, not valid.

## Not supported

- `deviceMac` holder proof (ISO 18013-5 requires verifiers to support it; HAIP 1.0 does not use it)
- Algorithms other than ES256 for the device signature, and device keys other than P-256
- DC API (`dc_api` / `dc_api.jwt`, `OpenID4VPDCAPIHandover`)
- ISO 18013-7:2024 (draft 18) `OID4VPHandover` with a wallet-generated nonce
- In-person (proximity) presentation
- Status list check for presented mDLs
