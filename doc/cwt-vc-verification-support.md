# Support for IETF CWT Verifiable Credential (CWT-VC)

This document provides a comprehensive overview of validating and verifying **CWT-based Verifiable Credentials (cwt-vc)** encoded using **CBOR Web Token (CWT)** and **COSE_Sign1**, as defined by IETF standards.

---

## Public key resolution support

- **`x5u` (COSE header label 35)**
    - Downloads the issuer X.509 certificate and uses its public key.
    - Takes precedence over issuer-based resolution. There is no fallback when `x5u` is present.
    - May be in the protected or the unprotected header (RFC 9360), but always requires a protected `x5t`. An `x5u` without a protected `x5t` is rejected by validation and verification before any download.
    - Must be an `https` URL on the same host as `iss`, no user info, at most 2048 characters, and the certificate must be within its validity period.
    - The link must return one of the response types listed under [x5u response requirements](#x5u-response-requirements).
- **`x5t` (COSE header label 34, protected header, mandatory with `x5u`)**
    - Binds the downloaded `x5u` certificate to the signed header. Only SHA-256 (`-16` or `"sha-256"`) is supported.
- **HTTP / HTTPS Issuer**
    - Retrieves issuer public key from `/.well-known/jwks.json` when `iss` is an HTTP(S) URL.
- **DID Issuer**
    - Resolves the public key when `iss` is a `did:web`, `did:key` or `did:jwk` URI.
    - For `did:web`, `kid` may be a bare fragment, `#fragment`, the issuer DID, or a DID URL under `iss`; any other DID or URL is rejected.

### Rejected key headers

Claim 169 v1.2.1 lets an issuer carry the signer key in `x5bag` (32), `x5chain` (33), `x5t` (34) or `x5u` (35). Only `x5u` pinned by a protected `x5t` is supported. The other combinations fail validation and verification up front instead of falling back to the issuer JWKS:

| Header combination | Result |
|---|---|
| `x5chain` or `x5bag`, in either header | Rejected: `x5chain/x5bag are not supported` |
| `x5t` without `x5u` | Rejected: `x5t without x5u is not supported` |
| `x5u` without a protected `x5t` (including an `x5t` only in the unprotected header) | Rejected: `x5u requires a protected x5t header` |
| `x5u` with a protected `x5t` | Supported |
| None of the four | Issuer JWKS or DID resolution |

Embedded certificates stay unsupported until trust anchors are available: they are not tied to any host, so without trust anchors any QR could carry its own certificate and verify.

### x5u response requirements

The `x5u` link is fetched once and must satisfy all of the following, otherwise the key is not resolved. Issuers such as Certify must serve the certificate accordingly.

- `Content-Type` is one of:
    - `application/pkix-cert`: a single DER certificate. A PEM body is refused.
    - `application/pkcs7-mime; smime-type=certs-only`
    - `application/cose-x509`
- At most 10 certificates, and the certificate matching the `x5t` thumbprint is used.
- Response body of at most 64 KB, received within 10 seconds.
- No redirects are followed.

---

## Steps Involved

1. Added the enum value `CWT_VC("cwt-vc")` to `CredentialFormat`.
2. Created a new class `CwtVerifiableCredential` that implemented the `VerifiableCredential` interface.
    - The `validate` method validated the credential structure and claims.
    - The `verify` method verified the cryptographic signature.
3. Created a `CwtValidator` class to validate the credential structure and claims.
4. Created a `CwtVerifier` class to verify the credential signature.
5. Implemented validation checks for COSE, headers, claims, and numeric date fields.
6. Implemented signature verification using the issuer’s public key.
7. Registered `CwtVerifiableCredential` in `CredentialVerifierFactory`.
8. Added `X5uPublicKeyResolver` and `X5tCertificateMatcher` for COSE based key resolution.
9. Centralised the `iss` rule in `Util.parseFullyQualifiedIssuer`, shared by `CwtValidator` and `CwtVerifier`.

---

## Sequence diagram – validate and verify `cwt-vc` credential

```mermaid
sequenceDiagram
   Wallet->>CredentialsVerifier: verify credential
   CredentialsVerifier->>CredentialVerifierFactory: Create verifier
   CredentialVerifierFactory->>CwtVerifiableCredential: Create instance
   CredentialsVerifier->>CwtVerifiableCredential: Validate
   CwtVerifiableCredential->>CwtValidator: Validate
   CredentialsVerifier->>CwtVerifiableCredential: Verify
   CwtVerifiableCredential->>CwtVerifier: Verify
   CwtVerifier-->>CwtVerifiableCredential: Result
   CwtVerifiableCredential-->>CredentialsVerifier: Result
```

### Sequence diagram - validation process

```mermaid
sequenceDiagram

    CwtVerifiableCredential->>CwtValidator: Validate CWT Credential
    CwtValidator->>CwtValidator: Validate input is non-empty hex string
    CwtValidator->>CwtValidator: Decode hex to CBOR
    CwtValidator->>CwtValidator: Validate COSE_Sign1 structure
    Note over CwtValidator: COSE_Sign1 must be a CBOR array of size 4

    CwtValidator->>CwtValidator: Decode protected header
    CwtValidator->>CwtValidator: Validate protected header
    Note over CwtValidator: alg must be present and must be an integer

    CwtValidator->>CwtValidator: Validate key headers
    Note over CwtValidator: x5chain/x5bag rejected, x5t without x5u rejected, x5u requires a protected x5t

    CwtValidator->>CwtValidator: Validate critical headers (crit)
    Note over CwtValidator: crit only in the protected header, a non-empty array, every label present and supported

    CwtValidator->>CwtValidator: Decode CWT claims
    CwtValidator->>CwtValidator: Validate CWT claims structure
    Note over CwtValidator: CWT payload must be a CBOR map

    CwtValidator->>CwtValidator: Validate issuer (iss)
    Note over CwtValidator: iss must be a fully qualified did: or http(s) URI

    CwtValidator->>CwtValidator: Validate numeric date claims
    Note over CwtValidator: exp, nbf, iat are optional numeric dates

    alt exp present and expired
        CwtValidator-->>CwtVerifiableCredential: Return Validation Result as False (VC expired)
    else nbf present and in future
        CwtValidator-->>CwtVerifiableCredential: Return Validation Result as False (Not Before violation)
    else iat present and in future
        CwtValidator-->>CwtVerifiableCredential: Return Validation Result as False (Invalid iat)
    else Validation Success
        CwtValidator-->>CwtVerifiableCredential: Return Validation Result as True
    end
```

### Sequence diagram - verification process

```mermaid
sequenceDiagram

   CwtVerifiableCredential->>CwtVerifier: Verify CWT Credential
   CwtVerifier->>CwtVerifier: Decode hex to CBOR
   CwtVerifier->>CwtVerifier: Validate CBOR Tag 61 (CWT)
   alt Missing or invalid tag
      CwtVerifier-->>CwtVerifiableCredential: Return Verification Result as False
   else Valid CWT
      CwtVerifier->>CwtVerifier: Extract COSE_Sign1 object
      CwtVerifier->>CwtVerifier: Validate COSE_Sign1 structure (tag 18, array of 4)
      CwtVerifier->>CwtVerifier: Validate key headers
      Note over CwtVerifier: x5chain/x5bag, x5t without x5u and x5u without a protected x5t are rejected
      CwtVerifier->>CwtVerifier: Extract CWT claims
      CwtVerifier->>CwtVerifier: Extract issuer (iss)
      CwtVerifier->>CwtVerifier: Extract kid from protected or unprotected header
      CwtVerifier->>CwtVerifier: Extract x5t (protected) and x5u
      alt x5u present
         CwtVerifier->>X5uPublicKeyResolver: Resolve public key using x5u, issuer and x5t
         Note over X5uPublicKeyResolver: https only, same host as iss, certificate valid, x5t matches
      else no x5u
         CwtVerifier->>PublicKeyResolverFactory: Resolve public key using issuer and kid
      end
      CwtVerifier->>CwtVerifier: Verify COSE_Sign1 signature
      alt Signature Invalid
         CwtVerifier-->>CwtVerifiableCredential: Return Verification Result as False
      else Signature Valid
         CwtVerifier-->>CwtVerifiableCredential: Return Verification Result as True
      end
   end


```
---

## Key Validation Rules Summary

### COSE Structure
- Must be a CBOR array of exactly 4 elements.
- Verification requires the COSE_Sign1 tag `18` inside the CWT tag `61`.

### Protected Header
- `alg` MUST be present and an integer.

### Key Headers
- `x5chain` and `x5bag` are rejected in either header.
- `x5t` without `x5u` is rejected.
- `x5u` requires a protected `x5t`.

### Critical Headers (`crit`)
- `crit` MUST be in the protected header, never in the unprotected header (RFC 9052 section 3.1).
- `crit` MUST be a non-empty array.
- Every label in `crit` MUST be present in the protected header and be a label the verifier supports (`alg`, `kid`, `x5t`, `x5u`).

### CWT Claims
- Payload MUST be a CBOR map.
- `iss`, `exp`, `nbf`, `iat` validated as per spec.

### Issuer
- `iss` MUST be a fully qualified `did:` or `http(s)` URI.

### Public Key Resolution
- `x5u` present: resolved from the certificate, no fallback to JWKS or DID.
- Malformed `x5u` or `x5t` fails verification.
- `x5u` MUST be `https` and on the same host as `iss`.
- Certificate MUST be within its validity period and match the SHA-256 thumbprint in `x5t`. `x5u` without a protected `x5t` MUST fail validation and verification.

### Cryptographic Verification
- CBOR tag `61` (CWT) and COSE_Sign1 tag `18` required.
- Signature verified using COSE_Sign1.

---

## Known limitations

- **No issuer trust check.** "Same host as `iss`" is not a trust check. A successful result only means that the host named in `iss` signed the QR. Callers MUST check `iss` against their own list of trusted issuers ([TODO(R15)](https://github.com/inji/vc-verifier/pull/314#pullrequestreview-6255454834))
- **Outbound requests are chosen by the QR.** The verifier fetches the `x5u` URL and the JWKS URL built from `iss`. On a server this can reach internal hosts, and network errors are returned in `VerificationResult.message`. Server deployments should restrict outbound traffic.
- Embedded certificates (`x5chain`, `x5bag`) are not supported, see [Rejected key headers](#rejected-key-headers).

---