# VC Verifier (Kotlin)

## Table of Contents

1. [Overview](#1-overview)
2. [Supported Formats](#2-supported-formats)
    - 2.1 [Verifiable Credential (VC) Formats](#21-verifiable-credential-vc-formats)
    - 2.2 [Verifiable Presentation (VP) Format](#22-verifiable-presentation-vp-format)
3. [Validation Flow](#3-validation-flow)
    - 3.1 [LDP VC Validation](#31-ldp-vc-validation)
    - 3.2 [MSO MDOC Validation](#32-mso-mdoc-validation)
    - 3.3 [SD-JWT VC Validation](#33-sd-jwt-vc-validation)
    - 3.4 [CWT VC Validation](#34-cwt-vc-validation)
    - 3.5 [JWT VC JSON Validation](#35-jwt-vc-json-validation)
4. [Verification Flow](#4-verification-flow)
    - 4.1 [Supported VC Formats and Signature Mechanisms](#41-supported-vc-formats-and-signature-mechanisms)
    - 4.2 [Verifiable Presentation (VP) Verification](#42-verifiable-presentation-vp-verification)
5. [Credential Status Check](#5-credential-status-check)
6. [API Overview](#6-api-overview)
    - 6.1 [Credential Verifier](#61-credential-verifier)
    - 6.2 [Presentation Verifier](#62-presentation-verifier)
7. [Public Key Extraction](#public-key-extraction)
8. [Error Codes](#error-codes)

---

## 1. Overview

The VC Verifier Kotlin Module is designed to validate, verify, and check the status of Verifiable
Credentials (VCs) and Verifiable Presentations (VPs) across multiple formats. It ensures conformance
to open standards (W3C, IETF, ISO) and provides granular error codes to help consuming systems
handle trust decisions reliably.

## 2. Supported Formats

### 2.1 Verifiable Credential (VC) Formats

The verifier supports multiple VC formats in alignment with global standards:

| Format                   | Description                                                                                                                                        |
|--------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------|
| `ldp_vc`                 | W3C Linked Data Proof Verifiable Credentials [(v2.0)](https://www.w3.org/TR/vc-data-model-2.0/) ([v1.1](https://www.w3.org/TR/vc-data-model-1.1/)) |
| `mso_mdoc`               | ISO/IEC 18013-5 compliant mobile documents                                                                                                         |
| `vc+sd-jwt`, `dc+sd-jwt` | [IETF SD-JWT based Verifiable Credentials](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/10/)                                        |
| `cwt_vc`                 | [IETF CBOR Web Token (CWT)](https://datatracker.ietf.org/doc/html/rfc8392)                                                                         |
| `jwt_vc_json`            | JSON Web Signature (JWS) with issuer-based key resolution                                                                                          | PS256, RS256, ES256, ES256K, EdDSA (Ed25519) | RFC 7515 JWS — key resolved via embedded JWK, `jku`, `kid`, or `iss` DID/HTTPS endpoint   |


🔸 Each format includes validation and cryptographic verification logic tailored to its respective
data model and proof structure.

### 2.2 Verifiable Presentation (VP) Format

Supported presentations:

* `ldp_vc`: JSON-LD Verifiable Presentations. The verifier processes both the VP proof and each embedded VC.
* `mso_mdoc`: an ISO 18013-5 `DeviceResponse` received over OpenID4VP 1.0, verified with
  `PresentationVerifier.verifyDeviceResponse` (issuer proof and `deviceSignature` holder proof; exactly one
  document per `DeviceResponse`). See [`doc/mso-mdoc-presentation-verification-support.md`](../../doc/mso-mdoc-presentation-verification-support.md).
* Support for presentations containing other VC formats (e.g., `vc+sd-jwt`,`cwt_vc` ) is planned for future
  versions.

## 2.3 Limitations
* RSA-based algorithms (e.g., RS256 / PS256) are not supported for CWT verification due to limitations in the currently used COSE cryptographic library, which does not provide RSA signature verification support for COSE_Sign1.
* **CWT: no issuer trust check.** "Same host as `iss`" is not a trust check. A `true` result only means that the host named in `iss` signed the QR, so callers must check `iss` against their own list of trusted issuers (`TODO(R15)`).
* **CWT: outbound requests are chosen by the QR.** The verifier fetches the `x5u` URL and the JWKS URL built from `iss`. On a server this can reach internal hosts, and network errors are returned in `VerificationResult.message`, so server deployments should restrict outbound traffic.
* **CWT: embedded certificates are not supported.** `x5chain` / `x5bag`, and `x5t` without `x5u`, are rejected. Only `x5u` pinned by a protected `x5t` is supported. See [CWT VC support](../../doc/cwt-vc-verification-support.md).


## 3. Validation Flow

Validation is the first step in verifying a Verifiable Credential (VC). It is performed based on the
credential's format and ensures structural integrity, temporal correctness, and conformance to data
model specifications before signature verification begins.

Each format has a dedicated validator:

* `LdpValidator` for LDP VC
* `MsoMdocValidator` for MSO MDOC
* `SdJwtValidator` for SD-JWT VC/DC
* `CwtValidator` for CWT VC
* `JwtValidator` for JWT VC JSON

⚠️ **Note:** The details below summarize major validation flows. These are not exhaustive. Please
refer to the implementation classes for complete rules.

### 3.1 LDP VC Validation

* **Context-based routing:** Uses `@context` to determine if the VC follows Data Model 1.1 or 2.0
* **Mandatory field checks:**
    * Common: `@context`, `type`, `credentialSubject`, `issuer`, `proof`
    * v1.1 specific: `issuanceDate`
    * v2.0 specific: `validUntil`, plus additional semantic fields like `name`, `description`
* **Nested field validations:**
    * Fields like `credentialStatus`, `credentialSchema`, `refreshService`, and `termsOfUse` are
      validated for structure and presence of `id`, `type`
* **Proof validation:** Structure and supported algorithms checked via
  `validationHelper.validateProof(...)`
* **Temporal checks:** Validates future `issuanceDate`, expired `expirationDate`, and `validFrom`/
  `validUntil` logic via `DateUtils`
* **Validation class:** `LdpValidator`

### 3.2 MSO MDOC Validation

* Input must be **base64url**-encoded CBOR (Base45 / QR transport is not accepted)
* Parses CBOR using `MsoMdocVerifiableCredential().parse(...)` for shapes:
    * **A (latest / OpenID4VCI 1.0):** `{ issuerAuth, nameSpaces }`
    * **B (legacy):** `{ docType, issuerSigned: { issuerAuth, nameSpaces } }`
    * **C (legacy):** `{ documents: [ { docType, issuerSigned } ] }` (uses `documents[0]`)
* **MSO structure:**
    * `version` must be `1.<minor>` (e.g. `"1.0"`, `"1.1"`)
    * `digestAlgorithm` must be `SHA-256`, `SHA-384`, or `SHA-512`
    * MSO payload must be wrapped in CBOR tag 24 (all shapes)
* **Validates the `validityInfo` block:**
    * Dates must have no fractional seconds and end in `Z`
    * `validFrom` should not be in the future (3s skew)
    * `validUntil` in the past → `ERR_VC_EXPIRED` (soft fail; reported after the mDL field checks)
    * `validUntil > validFrom` must hold
    * `signed` required; `validFrom` must not be before `signed` (all shapes)
* **mDL field checks (`MdlValidator`)**, before the signature: mandatory elements, element types,
  `driving_privileges`, printable Latin-1 text (no control characters), age claims,
  `issue_date` not after `validFrom`
* **Photo ID field checks (`PhotoIdValidator`)**, before the signature, for docType
  `org.iso.23220.photoid.1`: the 9 mandatory elements (when the namespace is fully shared), element
  types, and `issue_date` not after `validFrom`. Mandatory-element and type failures use
  `ERR_INVALID_PHOTO_ID_ELEMENT`; an issue date after `validFrom` uses `ERR_INVALID_ISSUE_DATE`
* Field access uses a CBOR helper operator `DataItem["validFrom"]`
* Exceptions thrown for any date inconsistencies
* **Validation class:** `MsoMdocValidator`
* **Verification (`MsoMdocVerifier`)** adds ISO 18013-5 checks: COSE `alg`, DS cert validity,
  MSO `signed` within DS validity, the COSE signature and IssuerSignedItemBytes digests (tag-24
  records, selective disclosure allowed). Then **`MdlVerifier`**: mDL EKU `1.0.18013.5.1.2` /
  critical KeyUsage `digitalSignature` (strict profile only), `issuing_country` / optional
  `issuing_jurisdiction` vs the DS certificate. For a Photo ID, **`PhotoIdVerifier`** (strict
  profile only): EKU `1.0.23220.4.1.2` / critical KeyUsage `digitalSignature`, and
  `issuing_country` vs the DS certificate `C`
* For shapes B and C the outer `docType` is read from where `issuerSigned` was taken (`documents[0]`
  for shape C) and must match the MSO `docType`
* A COSE signature failure returns `false` with `ERR_SIGNATURE_VERIFICATION_FAILED`, and a missing or
  mismatched outer `docType` returns `false` with `ERR_INVALID_DOC_TYPE`, also when the credential is expired
* Details: [`doc/mso-mdoc-verification-support.md`](../../doc/mso-mdoc-verification-support.md)

### 3.3 SD-JWT VC Validation

* Parses SD-JWT using `SDJWT.parse(...)`, extracting:
    * Credential JWT
    * Disclosures
    * Key Binding JWT (KB-JWT) if present
* **JWT Header validation:**
    * Validates `alg` (no "none", must be supported)
    * Validates `typ` as one of `vc+sd-jwt` or `dc+sd-jwt`
* **Payload validation:**
    * Required claims: `vct`, `iss`, `_sd_alg`
    * Temporal claims: `iat`, `nbf`, `exp`
    * URI fields: `aud`, `nonce`
    * Confirmation (`cnf`) must contain valid `jwk` or `kid` (but not both)
* **Disclosure validation:**
    * Validates structure and formats
    * Confirms hash of each disclosure matches `_sd` array
* **Key Binding JWT validation:**
    * Verifies header format (`alg`, `typ`)
    * Validates and matches `sd_hash`
    * Verifies signature using resolved key from `cnf`
* **Validation class:** `SdJwtValidator`

### 3.4 CWT VC Validation

CWT VC validation handles CBOR-encoded Verifiable Credentials encapsulated in a `COSE_Sign1` structure,
as defined by the IETF CWT and COSE specifications.

* **Input validation:**

    * Rejects empty credentials
    * Validates that the credential is a well-formed hexadecimal string

* **COSE decoding:**

    * Decodes the hex input into CBOR bytes
    * Parses the credential as a `COSE_Sign1` object

* **COSE structure validation:**

    * Ensures the decoded object is a CBOR array
    * Validates that the array has exactly 4 elements:

        1. Protected header (bstr)
        2. Unprotected header (map)
        3. Payload (bstr)
        4. Signature (bstr)

* **Protected header validation:**

    * Decodes the protected header byte string
    * Ensures it resolves to a CBOR map
    * Validates presence of mandatory `alg` header
    * Ensures `alg` is a numeric COSE algorithm identifier

* **Key header validation:**

    * Rejects `x5chain` and `x5bag` in either header
    * Rejects `x5t` without `x5u`
    * Requires a protected `x5t` whenever `x5u` is present

* **Critical header (`crit`) validation (RFC 9052 section 3.1):**

    * Rejects `crit` in the unprotected header
    * Requires `crit` to be a non-empty array
    * Requires every `crit` label to be present in the protected header and supported (`alg`, `kid`, `x5t`, `x5u`)

* **CWT payload validation:**

    * Decodes the payload into a CBOR map containing CWT claims
    * Rejects non-map payload structures

* **Issuer (`iss`) validation:**

    * `iss` must be present and a fully qualified `did:` or `http(s)` URI
    * Bare hostnames and malformed URIs are rejected

* **Numeric date validation (RFC 8392):**

    * Validates standard CWT temporal claims:

        * `exp` (Expiration Time)
        * `nbf` (Not Before)
        * `iat` (Issued At)
    * Ensures:

        * `exp` is not in the past
        * `nbf` is not in the future
        * `iat` is not set in the future

* **Error handling:**

    * Returns structured validation errors for:

        * Missing or invalid fields
        * Expired credentials
        * Invalid CBOR / COSE structures
        * Temporal inconsistencies
    * Unexpected errors are mapped to a generic validation error

* **Validation class:** `CwtValidator`

### 3.5 JWT VC JSON Validation

JWT VC JSON validation handles W3C Verifiable Credentials encoded as signed JSON Web Tokens (JWTs),
as defined by the [W3C VC Data Model v1.1](https://www.w3.org/TR/2022/REC-vc-data-model-20220303/#json-web-token).

* **Input validation:**

    * Rejects credentials with an empty or blank string
    * Validates that the credential is a well-formed, three-part JWT (`header.payload.signature`)

* **Header validation:**

    * Decodes the JWT header and checks for the `alg` claim
    * Rejects credentials that use the `none` algorithm
    * If present, validates `typ` — must be `"JWT"`

* **Payload validation:**

    * Parses the JWT payload and validates required claims:
        * `iss` (Issuer): must be present and non-blank
        * `vc` (Verifiable Credential): must be present and contain a `credentialSubject`
    * **Claim consistency checks:**
        * If both `sub` and `vc.credentialSubject.id` are present, they must match
        * If both `jti` and `vc.id` are present, they must match

* **Temporal validation:**

    * `exp` (Expiration Time): if present, the credential must not be expired
    * `nbf` (Not Before): if present, the current time must not be before this value

* **Error handling:**

    * Returns structured validation errors for:
        * Missing or invalid JWT format
        * Disallowed `alg: none`
        * Missing or mismatched required claims
        * Expired credentials
        * Not-yet-valid credentials
    * Unexpected errors are mapped to an `INVALID_JWT` error code

* **Validation class:** `JwtValidator`

## 4. Verification Flow

Verification confirms that the credential or presentation was cryptographically signed by the issuer
or holder, ensuring data integrity and authenticity. The process varies for Verifiable Credentials (
VCs) and Verifiable Presentations (VPs).

### 4.1 Supported VC Formats and Signature Mechanisms

The VC Verifier supports multiple credential formats, each with its own signature mechanism,
cryptographic algorithm set, and proof suite. These formats align with major specifications
including [W3C Verifiable Credentials](https://www.w3.org/TR/vc-data-model-2.0/), ISO/IEC 18013-5,
and [IETF SD-JWT](https://datatracker.ietf.org/doc/draft-ietf-oauth-selective-disclosure-jwt/).

#### Supported VC Formats and Their Signature Mechanisms

| VC format     | Issuer Signature Mechanism                                             | Verification Algorithms                      | Signature Suites / Proof Types                                                            |
|---------------|------------------------------------------------------------------------|----------------------------------------------|-------------------------------------------------------------------------------------------|
| `ldp_vc`      | Linked Data Proof                                                      | PS256, RS256, EdDSA (Ed25519), ES256, ES256K | RsaSignature2018, Ed25519Signature2018, Ed25519Signature2020, EcdsaSecp256k1Signature2019 |
| `mso_mdoc`    | COSE (CBOR Object Signing and Encryption)                              | ES256                                        | Uses COSE_Sign1                                                                           |
| `vc+sd-jwt`   | X.509 Certificate, JWT VC Issuer Metadata/JWKS, DID `kid` | PS256, RS256, EdDSA (Ed25519), ES256, ES256K | -                                                                                         |
| `dc+sd-jwt`   | X.509 Certificate, JWT VC Issuer Metadata/JWKS, DID `kid` | PS256, RS256, EdDSA (Ed25519), ES256, ES256K | -                                                                                         |
| `cwt_vc`      | X.509 Certificate (`x5u` + `x5t`), Issuer JWKS, DID                    | ES256, EdDSA (COSE alg based)                | COSE_Sign1                                                                                |
| `jwt_vc_json` | JSON Web Signature (JWS) with issuer-based key resolution              | PS256, RS256, ES256, ES256K, EdDSA (Ed25519) | RFC 7515 JWS — key resolved via embedded JWK, `jku`, `kid`, or `iss` DID/HTTPS endpoint   |

### 4.2 Verifiable Presentation (VP) Verification

Verifiable Presentations (VPs) are structured containers through which holders present one or more
Verifiable Credentials (VCs), optionally signed with their own DID-based proof of control.

This module supports VPs containing `ldp_vc` credentials, following
the [W3C Verifiable Credentials specification](https://www.w3.org/TR/vc-data-model-2.0/).

### Supported Features

| Feature                  | Support Status                                                       |
|--------------------------|----------------------------------------------------------------------|
| VP credential format     | `ldp_vc` only                                                        |
| VP proof types           | `Ed25519Signature2018` `Ed25519Signature2020` `JsonWebSignature2020` |
| Supported DID methods    | `did:web`, `did:key`, `did:jwk`                                      |
| Embedded VC verification | Full validation, credential status check and signature verification  |

### Verification Flow

1. **Top-level Proof Verification**

* The VP's `proof` is validated using the holder's DID verification method.
* Signature type and algorithm must be supported.

2. **Embedded VC Processing**

* Each credential inside the VP is processed using the VC validation + verification pipeline.
* Only `ldp_vc` credentials are currently supported inside VPs.

3. **Result Aggregation**

* Returns a combined result with:
    * VP-level proof verification status
    * Per-VC signature verification status results (`valid`, `invalid`, `expired`)
    * Status check results if applicable

📌 Refer to the Public API for method usage and detailed response schema.

⚠️ **Note:** Due to the removal of `presentation_submission` from OpenID4VP drafts, the verifier
returns the entire VC string in the response. Referencing VCs by ID is not currently feasible.

## 5. Credential Status Check

The VC Verifier library performs status verification on Verifiable Credentials (VCs) using
the [W3C StatusList2021 specification](https://www.w3.org/TR/vc-status-list/). It currently supports
BitstringStatusListEntry-based status entries, enabling decentralized revocation and suspension.

### ✅ Supported Status Format

* ✅ `type: BitstringStatusListEntry`
* ✅ `encodedList` in GZIP + Base64URL
* ✅ Multi-bit support (`statusSize` > 1)

### ⚙️ Status Check Flow

For each `credentialStatus` entry:

1. **Purpose Filtering**

* Only entries matching the requested `statusPurpose` are evaluated.

2. **Input Field Validation**

* Checks for presence and validity of:
    * `statusListCredential` (must be a valid URL)
    * `statusListIndex` (≥ 0)
    * `statusSize` (optional, defaults to 1)

3. **Status List Retrieval**

* Downloads and verifies the referenced `statusListCredential` VC:
    * Validates signature and VC structure
    * Ensures VC is within `validFrom` and `validUntil` range

4. **Bit Extraction**

* Decodes `encodedList` and extracts `statusSize` number of bits starting from `statusListIndex`
* Computes integer value:
    * `0` → ✅ Valid
    * `> 0` → ❌ Not valid for the given purpose

### Result Structure

The result is a map of status check summaries per purpose:

```kotlin
Map<String, CredentialStatusResult>
```

Where `CredentialStatusResult` is defined as:

```kotlin

data class CredentialStatusResult(
    val isValid: Boolean,
    val error: StatusCheckException?
)
```

| Purpose      | Use Case        | `isValid` | `error`                           | Meaning                                  |
|--------------|-----------------|-----------|-----------------------------------|------------------------------------------|
| `revocation` | ✅ Valid         | `true`    | `null`                            | Credential has not been revoked          |
| `revocation` | ❌ Invalid       | `false`   | `null`                            | Credential is revoked                    |
| `revocation` | ⚠️ Check Failed | `false`   | `StatusCheckException` or similar | Failed due to some error in status check |

## 6. API Overview

### 6.1 Credential Verifier

The `CredentialVerifier` class provides methods to verify Verifiable Credentials (VCs) across
multiple formats, including LDP VC, MSO MDOC, and SD-JWT. It supports signature verification, schema
validation, and credential status checks based on the StatusList2021 specification.

**Verify and Obtain Credential status**

```kotlin
fun verifyAndGetCredentialStatus(
    credential: String,
    credentialFormat: CredentialFormat,
    statusPurposeList: List<String> = emptyList()
): CredentialVerificationSummary
```

* **Purpose:** Performs schema validation and signature verification for the input credential along
  with checks revocation/suspension status based on status purpose list (StatusList2021).
* **Parameters:**
    * `credential`: Verifiable Credential as a string (e.g., JWT, LDP JSON, or CBOR)
    * `credentialFormat`: Enum — one of `LDP_VC`,
      `VC_SD_JWT`,
      `DC_SD_JWT`,
      `MSO_MDOC`,
      `CWT_VC`,
      `JWT_VC_JSON`
    * `statusPurposeList`: List of purposes such as `"revocation"`, `"suspension"` (optional)

* **Returns:**
    * `CredentialVerificationSummary` — see [CredentialVerificationSummary Breakdown](#credentialverificationsummary-breakdown) below for structure.

---

**Verify Credential**

```kotlin
fun verify(
    credential: String,
    credentialFormat: CredentialFormat,
    validateKeyBindingJwt: Boolean = false,
    mdocStrictProfile: Boolean = false
): VerificationResult
```

* **Purpose:** Performs schema validation and signature verification for the input credential.

* **Parameters:**
    * `credential`: Verifiable Credential as a string (e.g., JWT, LDP JSON, or CBOR)
    * `credentialFormat`: Enum — one of `LDP_VC`,
      `VC_SD_JWT`,
      `DC_SD_JWT`,
      `MSO_MDOC`,
      `CWT_VC`,
      `JWT_VC_JSON`
    * `mdocStrictProfile`: `mso_mdoc` only. `false` skips the DS certificate KeyUsage/EKU check for
      the mDL and the Photo ID and, for the Photo ID only, the `issuing_country` vs certificate `C`
      match. Element type checks and every other check always run. Defaults to `false`.
      **Behaviour change:** mDLs with wrongly typed elements (for example a text `portrait`) now
      fail with `ERR_INVALID_MDL_ELEMENT` by default; before, they passed unless
      `mdocStrictProfile = true`
* **Returns:** `VerificationResult` with:
    * `verificationStatus`: `true` if valid; otherwise `false`
    * `verificationMessage`: details of validation/syntax errors
    * `verificationErrorCode`: standardized error code (e.g., `VC_EXPIRED`, `SIGNATURE_INVALID`,
      etc.)
* **Error codes from the verification step (changed in 1.11.0):**
    * A `ValidationException` or `LikelyTamperedException` thrown while verifying now returns its
      own error code (for example `ERR_LIKELY_TAMPERED`, `ERR_INVALID_X5C_CERT_VALIDITY`) for
      **every format**. Before, it returned the validation step's code if there was one (such as
      `ERR_VC_EXPIRED`), otherwise `ERR_VERIFICATION_FAILED`. Today only `mso_mdoc` throws these
      during verification.
    * Any other exception while verifying still returns the validation step's code if there was
      one, otherwise `ERR_VERIFICATION_FAILED`, except for `mso_mdoc`, which always returns
      `ERR_VERIFICATION_FAILED`, so an expired mDL that fails verification never reports
      `ERR_VC_EXPIRED`.

---

**Get Credential Status**

```kotlin
fun getCredentialStatus(
    credential: String,
    credentialFormat: CredentialFormat,
    statusPurposeList: List<String> = emptyList()
): Map<String, CredentialStatusResult>
```

* **Purpose:** Checks revocation/suspension status based on status purpose list (StatusList2021).
* **Parameters:**
    * `credential`: Verifiable Credential as a string (e.g., JWT, LDP JSON, or CBOR)
    * `credentialFormat`: Enum — one of `LDP_VC`,
      `VC_SD_JWT`,
      `DC_SD_JWT`,
      `MSO_MDOC`,
      `CWT_VC`
    * `statusPurposeList`: List of purposes such as `"revocation"`, `"suspension"` (optional)
* **Returns:** A map of `CredentialStatusResult`, one per purpose, each containing:
    * `purpose`: status purpose (e.g., `"revocation"`)
    * `result`: `CredentialStatusResult`
        * `isValid = true`: credential is not revoked/suspended
        * `isValid = false`: credential is revoked/suspended
        * `error`: populated if status check failed

---

**Deprecated Verify Credentials Method**

```kotlin
@Deprecated
fun verifyCredentials(credentials: String?): Boolean
```

* **⚠️ Deprecated:** Only works for `LDP_VC` format.
* **Use Instead:** `verify(credential, credentialFormat)`

---

### CredentialVerificationSummary Breakdown

| Field                    | Type                                  | Description                                                            |
|--------------------------|---------------------------------------|------------------------------------------------------------------------|
| `verificationResult`     | `VerificationResult`                  | Overall result of VC verification (signature, expiry, structure, etc.) |
| `credentialStatus`       | `Map<String, CredentialStatusResult>` | Status check results for each purpose (e.g., revocation, suspension)   |
| `CredentialStatusResult` | `object`                              | Wrapper containing `isValid` and error (if any)                        |

---

#### `VerificationResult`

| Field                   | Type      | Description                                               |
|-------------------------|-----------|-----------------------------------------------------------|
| `verificationStatus`    | `Boolean` | `true` if credential is valid, `false` if invalid         |
| `verificationMessage`   | `String`  | Optional message (e.g., "VC is expired")                  |
| `verificationErrorCode` | `String`  | Error code (e.g., `ERROR_VC_EXPIRED`, `ERROR_VC_INVALID`) |

---

#### `CredentialStatusResult`

| Field     | Type     | Description                               |
|-----------|----------|-------------------------------------------|
| `isValid` | `Boolean` | `true` if status is valid for the purpose |
| `error`   | `StatusCheckException`      | Exception if check failed                 |

---

### Example JSON Response for CredentialVerificationSummary

```json
{
  "verificationResult": {
    "verificationStatus": true,
    "verificationMessage": "",
    "verificationErrorCode": ""
  },
  "credentialStatus": {
    "revocation": {
      "isValid": true,
      "error": null
    }
  }
}

```

The VC is valid and not revoked.

```json
{
  "verificationResult": {
    "verificationStatus": true,
    "verificationMessage": "VC is expired",
    "verificationErrorCode": ""
  },
  "credentialStatus": {
    "revocation": {
      "isValid": false,
      "error": null
    }
  }
}

```

The VC is expired and revoked.

```json
{
  "verificationResult": {
    "verificationStatus": true,
    "verificationMessage": "",
    "verificationErrorCode": ""
  },
  "credentialStatus": {
    "revocation": {
      "isValid": false,
      "error": {
        "message": "Failed to fetch status list",
        "code": "STATUS_RETRIEVAL_ERROR"
      }
    }
  }
}

```

The VC is valid but the status check failed due to a network error.

```json
{
  "verificationResult": {
    "verificationStatus": false,
    "verificationMessage": "Signature verification failed",
    "verificationErrorCode": "ERROR_SIGNATURE_INVALID"
  },
  "credentialStatus": {}
}
```

The VC signature is invalid; status check was not performed.

```json
{
  "verificationResult": {
    "verificationStatus": true,
    "verificationMessage": "",
    "verificationErrorCode": ""
  },
  "credentialStatus": {
    "revocation": {
      "isValid": false,
      "error": null
    }
  }
}

```

The VC is valid but revoked.

```json
 {
  "verificationResult": {
    "verificationStatus": true,
    "verificationMessage": "",
    "verificationErrorCode": ""
  },
  "credentialStatus": {
    "revocation": {
      "isValid": true,
      "error": null
    },
    "suspension": {
      "isValid": false,
      "error": null
    }
  }
}

```

The VC is valid, not revoked, but suspended.

### 6.2 Presentation Verifier

The `PresentationVerifier` class is responsible for verifying a Verifiable Presentation (VP) object.
It checks both the proof on the presentation and the integrity of all embedded Verifiable
Credentials (VCs).

**Verify Presentation**

```kotlin
fun verify(presentation: String): PresentationVerificationResult
```

* **Parameters:**
    * presentation: String — The Verifiable Presentation in JSON-LD string format.


- **Returns**:
  -`PresentationVerificationResult`, containing:
- `proofVerificationStatus`: `VALID` | `INVALID`
- `vcVerificationResults`: List of `VCResult` (each VC's raw string + individual
  verification status)

---

#### Output Structure – PresentationVerificationResult

| Field                     | Type                   | Description                                         |
|---------------------------|------------------------|-----------------------------------------------------|
| `proofVerificationStatus` | `VPVerificationStatus` | Signature validity of the presentation itself       |
| `vcVerificationResults`   | `List<VCResult>`       | Result of verifying all VCs inside the presentation |

Each `VCResult` contains:

- `vc`: String – the raw VC as it appeared in the input VP
- `verificationStatus`: Enum (`SUCCESS`, `INVALID`, `EXPIRED`) from internal VC verification

---

#### Purpose

- Validates the proof of the Verifiable Presentation (VP).
- Independently verifies each VC embedded inside the VP.
- Ensures conformance to supported proof types (Ed25519 2018, 2020, JsonWebProof 2020).
- Throws specific errors (e.g., `PresentationNotSupportedException`,
  `SignatureVerificationException`) for invalid inputs.

---

### Example JSON Response for PresentationVerificationResult

```json
{
  "proofVerificationStatus": "VALID",
  "vcResults": [
    {
      "vc": "{...full VC string...}",
      "status": "SUCCESS"
    },
    {
      "vc": "{...full VC string...}",
      "status": "SUCCESS"
    }
  ]
}
```
The VP proof is valid, and both embedded VCs are valid.

```json
{
  "proofVerificationStatus": "INVALID",
  "vcResults": [
    {
      "vc": "{...full VC string...}",
      "status": "SUCCESS"
    },
    {
      "vc": "{...full VC string...}",
      "status": "INVALID"
    }
  ]
}
```
The VP proof is invalid, the first VC is valid, and the second VC is invalid.

```json
{
  "proofVerificationStatus": "VALID",
  "vcResults": [
    {
      "vc": "{...full VC string...}",
      "status": "EXPIRED"
    },
    {
      "vc": "{...full VC string...}",
      "status": "EXPIRED"
    }
  ]
}
```
The VP proof is valid, the VCs are expired.

---

**Verify Presentation with Credential Status**

```kotlin
fun verifyAndGetCredentialStatus(
    presentation: String,
    statusPurposeList: List<String> = emptyList()
): PresentationResultWithCredentialStatus 
```

* **Purpose:** Verifies the VP proof and each embedded VC, along with status checks for each VC.
* **Parameters:**
    * `presentation`: Verifiable Presentation as a JSON-LD string
    * `statusPurposeList`: List of purposes such as `"revocation"`, `"suspension"` (optional)
* **Returns:** `PresentationResultWithCredentialStatus`, containing:
    * `proofVerificationStatus`: VP proof verification status
    * `vcResults`: List of `VCResultWithCredentialStatus`, each containing:
        * `vc`: raw VC string
        * `status`: VC signature verification status
            * `credentialStatus`: Map of status check results per purpose
---

### Output Structure – PresentationResultWithCredentialStatus

| Field                     | Type                                 | Description                                         |
|---------------------------|--------------------------------------|-----------------------------------------------------|
| `proofVerificationStatus` | `VPVerificationStatus`               | Signature validity of the presentation itself       |
| `vcResults`               | `List<VCResultWithCredentialStatus>` | Result of verifying all VCs inside the presentation |

Each `VCResultWithCredentialStatus` contains:

| Field              | Type                                  | Description                                                          |
|--------------------|---------------------------------------|----------------------------------------------------------------------|
| `vc`               | `String`                              | The raw VC as it appeared in the input VP                            |
| `status`           | `VCVerificationStatus`                | Verification status of the VC (`SUCCESS`, `INVALID`, `EXPIRED`)      |
| `credentialStatus` | `Map<String, CredentialStatusResult>` | Status check results for each purpose (e.g., revocation, suspension) |
---

### Example JSON Response for PresentationResultWithCredentialStatus

```json
{
  "proofVerificationStatus": "VALID",
  "vcResults": [
    {
      "vc": "{...full VC string...}",
      "status": "SUCCESS",
      "credentialStatus": {
        "revocation": {
          "isValid": true,
          "error": null
        }
      }
    },
    {
      "vc": "{...full VC string...}",
      "status": "EXPIRED",
      "credentialStatus": {
        "revocation": {
          "isValid": false,
          "error": null
        }
      }
    }
  ]
}
```
The VP proof is valid. The first VC is valid and not revoked; the second VC is expired and revoked.

```json
{
  "proofVerificationStatus": "INVALID",
  "vcResults": [
    {
      "vc": "{...full VC string...}",
      "status": "SUCCESS",
      "credentialStatus": {
        "revocation": {
          "isValid": true,
          "error": null
        }
      }
    },
    {
      "vc": "{...full VC string...}",
      "status": "INVALID",
      "credentialStatus": {
        "revocation": {
          "isValid": false,
          "error": {
            "message": "Failed to fetch status list",
            "code": "STATUS_RETRIEVAL_ERROR"
          }
        }
      }
    }
  ]
}
```
The VP proof is invalid. The first VC is valid and not revoked; the second VC is invalid and the status check failed due to a network error.

**Verify an mso_mdoc DeviceResponse (OpenID4VP 1.0)**

```kotlin
fun verifyDeviceResponse(
    deviceResponse: String,
    clientId: String,
    nonce: String,
    jwkThumbprint: ByteArray?,
    responseUri: String,
    mdocStrictProfile: Boolean = false,
): PresentationVerificationResultV2
```

* **Parameters:**
    * `deviceResponse`: the base64url `DeviceResponse`, one `vp_token` entry for an `mso_mdoc` DCQL query.
    * `clientId`, `nonce`, `responseUri`: the values of the authorization request, for the SessionTranscript.
    * `jwkThumbprint`: the SHA-256 JWK thumbprint of the verifier's response encryption key, or `null` when
      the response was not encrypted.
    * `mdocStrictProfile`: as for `CredentialsVerifier.verify`.
* **Returns** `PresentationVerificationResultV2`, as for an `ldp_vc` presentation:
    * `vcResults`: one entry. `vc` is the document's `issuerSigned` as a base64url `mso_mdoc` credential,
      and `verificationResult` is its issuer proof (including the docType check).
    * `proofVerificationResult`: the holder proof. When the issuer proof failed, the holder proof cannot be
      checked, so it is `false` with `ERR_HOLDER_PROOF_NOT_CHECKED`. When the DeviceResponse is rejected, it carries that error and
      `vcResults` is empty.

  The `DeviceResponse` must hold exactly one document, as in OpenID4VP; more than one is rejected with
  `ERR_INVALID_DEVICE_RESPONSE`. Claims are not returned: read them from `vc`. Wallet-signed elements are checked but not returned.
  Check the `docType` in the MSO against your request.

`verifyDeviceResponseAndGetCredentialStatus(...)` takes the same values plus `statusPurposeList`, and returns
`PresentationResultWithCredentialStatusV2`, with the status list result when the issuer proof verified.

See [`doc/mso-mdoc-presentation-verification-support.md`](../../doc/mso-mdoc-presentation-verification-support.md)
for the checks, the result fields and what the caller must still check.

### Supported Features Summary

#### VC Format v/s features

| Format                    | Validation | Signature Verification | Status Check | VP Support |
|---------------------------|------------|------------------------|--------------|------------|
| `ldp_vc`                  | ✔️         | ✔️                     | ✔️           | ✔️         |
| `mso_mdoc`                | ✔️         | ✔️                     | ✔️           | ✔️ (OpenID4VP DeviceResponse) |
| `vc+sd-jwt` / `dc+sd-jwt` | ✔️         | ✔️                     | ❌            | ❌          |
| `cwt_vc`                  | ✔️         | ✔️                     | ❌            | ❌          |
| `jwt_vc_json`             | ✔️         | ✔️                     | ❌            | ❌          |

#### API operations matrix

| API Method                                               | Validation | Signature Verification | Status Check |
|----------------------------------------------------------|------------|------------------------|--------------|
| `verify(credential, credentialFormat)`                   | ✔️         | ✔️                     | ❌            |
| `getCredentialStatus(...)`                               | ❌          | ❌                      | ✔️           |
| `verifyAndGetCredentialStatus(...)`                      | ✔️         | ✔️                     | ✔️           |
| `verifyCredentials(...)` (Deprecated)                    | ❌          | ✔️                     | ❌            |
| `PresentationVerifier.verify(presentation)`              | ✔️         | ✔️                     | ❌            |
| `PresentationVerifier.verifyAndGetCredentialStatus(...)` | ✔️         | ✔️                     | ✔️           |
| `PresentationVerifier.verifyDeviceResponse(...)`    | ✔️         | ✔️ (issuer + holder)   | ❌            |
| `PresentationVerifier.verifyDeviceResponseAndGetCredentialStatus(...)` | ✔️ | ✔️ (issuer + holder) | ✔️ |

## Public Key Extraction

The verifier extracts the public key differently based on the credential format.
- For LDP-VCs and Verifiable Presentations, the key is resolved from the proof’s verificationMethod, which may point to a DID URL (did:web, did:key, did:jwk) or an HTTPS endpoint containing a JWK/PEM/Multibase/HEX key. The verifier dereferences this URL, loads the corresponding document, and extracts the public key using the appropriate encoding.
- For SD-JWT and DC-SD-JWT credentials, the issuer's public key is not resolved through verificationMethod; instead, it comes from the cnf (confirmation) claim inside the SD-JWT payload—either cnf.jwk or a cnf.kid mapping to a JWKS. This provides the public key required to verify the optional key-binding proof.
- For JWT VC JSON (`jwt_vc_json`) credentials, the public key is resolved from the JWT header and payload using the following priority order:
    1. **Embedded JWK** (`jwk` header parameter) — the public key is directly extracted from the header.
    2. **JKU + KID** (`jku` header parameter) — the JWK Set URI is fetched and the key matching `kid` is used.
    3. **KID as DID/HTTP URL** — if `kid` starts with `did:` or `http`, it is resolved directly as a URI.
    4. **Issuer DID + KID fragment** — if `kid` is a fragment (e.g., `#key-1`) and `iss` is a DID, they are combined into a full DID URL for resolution.
    5. **Issuer URI** (`iss`) — used as a fallback when no other key hint is present.

### Resolution Mechanisms

| Resolution Type             | Description                                                  | Supported Key Formats    |
|-----------------------------|--------------------------------------------------------------|--------------------------|
| DID (key, web)              | Uses DID Document resolution to extract verification method. | JWK, HEX, PEM, Multibase |
| HTTPS-based (JWK, key, web) | Uses HTTP endpoint to resolve  a public key document.        | JWK, HEX, PEM, Multibase |

| Source    | Variant | Where is the key?        | If document: key format | Supported Key Types           |
|-----------|---------|--------------------------|-------------------------|-------------------------------|
| DID/HTTPS | JWK     | **In-line with the URL** | —                       | ED25519, ECCR1, ECCK1, RSA256 |
| DID/HTTPS | KEY     | **In-line with the URL** | —                       | ED25519                       |
| DID/HTTPS | WEB     | **DID Document**         | **JWK**                 | ED25519, ECCR1, ECCK1, RSA256 |
|           |         |                          | **HEX**                 | ECCK1, ED25519                |
|           |         |                          | **PEM**                 | ED25519, RSA256               |
|           |         |                          | **Multi-base**          | ED25519, RSA256               |

## Error Codes

Consumer can use these Error codes to handle different error scenarios based on the requirements.
Error codes mapped to fields in VC are listed below:

**ldp_vc Error Codes**

| Field             | Error Code                         |
|-------------------|------------------------------------|
| credential        | ERR_EMPTY_VC                       |
| context           | ERR_MISSING_CONTEXT                |
|                   | ERR_INVALID_CONTEXT                |
| type              | ERR_MISSING_TYPE                   |
|                   | ERR_INVALID_TYPE                   |
| id                | ERR_INVALID_ID                     |
| credentialSubject | ERR_MISSING_CREDENTIALSUBJECT      |
|                   | ERR_INVALID_CREDENTIALSUBJECT      |
| issuer            | ERR_MISSING_ISSUER                 |
|                   | ERR_INVALID_ISSUER                 |
| proof             | ERR_MISSING_PROOF                  |
|                   | ERR_MISSING_PROOF_TYPE             |
|                   | ERR_INVALID_PROOF_TYPE             |
|                   | ERR_INVALID_ALGORITHM              |
| issuanceDate      | ERR_MISSING_ISSUANCEDATE           |
|                   | ERR_INVALID_ISSUANCEDATE           |
|                   | ERR_ISSUANCE_DATE_IS_FUTURE_DATE   |
| expirationDate    | ERR_INVALID_EXPIRATIONDATE         |
|                   | ERR_VC_EXPIRED                     |
| validFrom         | ERR_INVALID_VALIDFROM              |
|                   | ERR_CURRENT_DATE_BEFORE_VALID_FROM |
| validUntil        | ERR_INVALID_VALIDUNTIL             |
|                   | ERR_VC_EXPIRED                     |
| name              | ERR_INVALID_NAME                   |
| description       | ERR_INVALID_DESCRIPTION            |
| credentialStatus  | ERR_MISSING_CREDENTIALSTATUS       |
|                   | ERR_INVALID_CREDENTIALSTATUS       |
| evidence          | ERR_MISSING_EVIDENCE               |
|                   | ERR_INVALID_EVIDENCE               |
| termsOfUse        | ERR_MISSING_TERMSOFUSE_TYPE        |
| refreshService    | ERR_MISSING_REFRESHSERVICE_TYPE    |
|                   | ERR_MISSING_REFRESHSERVICE_ID      |
|                   | ERR_INVALID_REFRESHSERVICE_ID      |
| credentialSchema  | ERR_MISSING_CREDENTIALSCHEMA_TYPE  |
|                   | ERR_MISSING_CREDENTIALSCHEMA_ID    |
|                   | ERR_INVALID_CREDENTIALSCHEMA_ID    |

For other unknown exceptions, error code will be `ERR_GENERIC`

**mso_mdoc Format VC Error Codes**

| Field / check                         | Error Code                      |
|---------------------------------------|---------------------------------|
| validFrom / validUntil structural     | ERR_INVALID_DATE_MSO            |
| validFrom invalid                     | ERR_INVALID_VALID_FROM_MSO      |
| validUntil invalid                    | ERR_INVALID_VALID_UNTIL_MSO     |
| validityInfo dates format (no frac / Z) | ERR_INVALID_MSO_DATE_FORMAT   |
| validFrom in the future               | ERR_VALID_FROM_IS_FUTURE_DATE   |
| validUntil in the past (expired)      | ERR_VC_EXPIRED                  |
| MSO version                           | ERR_INVALID_MSO_VERSION         |
| digestAlgorithm                       | ERR_INVALID_DIGEST_ALGORITHM    |
| MSO / issuerAuth payload              | ERR_INVALID_MSO                 |
| DS certificate validity               | ERR_INVALID_X5C_CERT_VALIDITY    |
| DS certificate EKU (mDL or Photo ID)  | ERR_INVALID_DS_CERT_EKU         |
| DS certificate KeyUsage               | ERR_INVALID_DS_CERT_KEY_USAGE   |
| MSO signed outside DS cert            | ERR_INVALID_SIGNED_OUTSIDE_DS_CERT |
| issuing_country (mDL, or Photo ID in strict mode) | ERR_INVALID_ISSUING_COUNTRY |
| issuing_jurisdiction                  | ERR_INVALID_ISSUING_JURISDICTION |
| valueDigests structure (not ISO layout) | ERR_INVALID_MSO               |
| nameSpaces bytes unavailable           | ERR_INVALID_VALUE_DIGESTS       |
| digest mismatch / namespace or digestID not in MSO | ERR_LIKELY_TAMPERED |
| duplicate elementIdentifier / undecodable nameSpaces | ERR_INVALID_ISSUER_SIGNED_ITEM |
| DS certificate subject unparseable    | ERR_INVALID_DS_CERT_SUBJECT     |
| MSO signed missing / invalid / future | ERR_INVALID_VALIDITY_INFO_MSO   |
| duplicate digestID                    | ERR_INVALID_DIGEST_ID           |
| nameSpaces record not tag-24          | ERR_INVALID_ISSUER_SIGNED_ITEM  |
| COSE protected `alg` missing          | ERR_MISSING_ALG                 |
| COSE protected header malformed       | ERR_INVALID_PROTECTED_HEADER    |
| COSE protected `alg` not ES256 / DS key not P-256 | ERR_INVALID_ALG     |
| digestID ≥ 2^31 or missing            | ERR_INVALID_DIGEST_ID           |
| salt (`random`) &lt; 16 bytes           | ERR_INVALID_DIGEST_SALT         |
| mDL field type/structure/mandatory/age | ERR_INVALID_MDL_ELEMENT        |
| Photo ID mandatory element / element type | ERR_INVALID_PHOTO_ID_ELEMENT |
| issue_date after validFrom (UTC date) / invalid date | ERR_INVALID_ISSUE_DATE |
| COSE signature invalid                 | ERR_SIGNATURE_VERIFICATION_FAILED |
| outer docType missing or mismatched (shapes B, C) | ERR_INVALID_DOC_TYPE  |

For other unknown exceptions, error code will be `ERR_GENERIC`

**vc+sd-jwt/dc+sd-jwt Format VC Error Codes**

| Field                     | Error Code                         |
|---------------------------|------------------------------------|
| credential empty          | ERR_EMPTY_VC                       |
| JWT                       | ERR_INVALID_JWT_FORMAT             |
| alg in header             | ERR_INVALID_ALG                    |
| typ in header             | ERR_INVALID_TYP                    |
| vct in payload            | ERR_INVALID_VCT                    |
| vct in payload            | ERR_INVALID_VCT_URI                |
| iss in payload            | ERR_INVALID_ISS                    |
| _sd_alg in payload        | ERR_INVALID_SD_ALG                 |
| iat in payload            | ERR_ISSUANCE_DATE_IS_FUTURE_DATE   |
| nbf in payload            | ERR_PROCESSING_DATE_IS_FUTURE_DATE |
| exp in payload            | ERR_VC_EXPIRED                     |
| aud in payload            | ERR_INVALID_AUD                    |
| cnf in payload            | ERR_INVALID_CNF                    |
| disclosure format         | ERR_INVALID_DISCLOSURE_FORMAT      |
| disclosure json length    | ERR_INVALID_DISCLOSURE_STRUCTURE   |
| disclosure claim          | ERR_INVALID_DISCLOSURE_CLAIM_NAME  |
| disclosure hash length    | ERR_INVALID_ALG                    |
| disclosure digest empty   | ERR_INVALID_DIGEST                 |
| KB JWT                    | ERR_INVALID_KB_JWT_FORMAT          |
| KB JWT header             | ERR_INVALID_KB_JWT_HEADER          |
| KB JWT header             | ERR_INVALID_KB_JWT_HEADER          |
| alg in KB JWT header      | ERR_MISSING_KB_JWT_ALG             |
| alg in KB JWT header      | ERR_INVALID_KB_JWT_ALG             |
| typ in KB JWT header      | ERR_INVALID_KB_JWT_TYP             |
| cnf in KB JWT header      | ERR_INVALID_CNF                    |
| cnf in KB JWT header      | ERR_INVALID_CNF_TYPE               |
| cnf in KB JWT header      | ERR_INVALID_KB_SIGNATURE           |
| aud in KB JWT payload     | ERR_MISSING_AUD                    |
| nonce in KB JWT payload   | ERR_MISSING_NONCE                  |
| sd_hash in KB JWT payload | ERR_MISSING_SD_HASH                |
| iat in KB JWT payload     | ERR_MISSING_IAT                    |
| aud in KB JWT payload     | ERR_INVALID_AUD                    |
| nonce in KB JWT payload   | ERR_INVALID_NONCE                  |
| iat in KB JWT payload     | ERR_INVALID_KB_JWT_IAT             |
| sd_hash in KB JWT payload | ERR_INVALID_SD_HASH                |
| x5c certificate validity  | ERR_INVALID_X5C_CERT_VALIDITY      |

**cwt_vc Format VC Error Codes**

| Validation Area        | Error Code                              |
| ---------------------- | --------------------------------------- |
| credential empty       | ERR_INVALID_EMPTY                       |
| credential hex format  | ERR_INVALID_HEX                         |
| COSE structure         | ERR_INVALID_COSE_STRUCTURE              |
| protected header       | ERR_INVALID_PROTECTED_HEADER            |
| alg missing            | ERR_MISSING_ALG                         |
| alg invalid            | ERR_INVALID_ALG                         |
| CWT payload structure  | ERR_INVALID_CWT_STRUCTURE               |
| exp (expiration)       | ERR_VC_EXPIRED                          |
| nbf (not before)       | ERR_CURRENT_DATE_BEFORE_PROCESSING_DATE |
| iat (issued at)        | ERR_INVALID_IAT                         |
| CBOR decode failure    | ERR_INVALID_CBOR                        |
| COSE tag missing       | ERR_INVALID_CWT_TAG                     |
| issuer (iss) missing   | ERR_MISSING_ISS                         |
| issuer (iss) invalid   | ERR_INVALID_ISS                         |
| key headers            | ERR_INVALID_KEY_HEADERS                 |
| critical headers       | ERR_INVALID_CRIT                        |
| public key not found   | ERR_PUBLIC_KEY_NOT_FOUND                |
| signature verification | ERR_INVALID_SIGNATURE                   |

For other unknown exceptions, error code will be `ERR_GENERIC`

**jwt_vc_json Format VC Error Codes**

| Field / Validation Area     | Error Code                    | Description                                                         |
|-----------------------------|-------------------------------|---------------------------------------------------------------------|
| JWT structure               | `MALFORMED_INPUT`             | The structure of a valid JWT is not followed                        |
| alg in header (`none`)      | `INVALID_ALGORITHM`           | Algorithm `none` is not permitted                                   |
| typ in header               | `INVALID_HEADER`              | `typ` must be `"JWT"` when present                                  |
| iss in payload              | `INVALID_VC_FORMAT`           | `iss` claim is missing or blank                                     |
| vc / credentialSubject      | `INVALID_VC_FORMAT`           | `vc` claim is absent or `credentialSubject` is missing inside `vc`  |
| sub vs credentialSubject.id | `INVALID_VC_FORMAT`           | `sub` claim must match `credentialSubject.id` when both are present |
| jti vs vc.id                | `INVALID_VC_FORMAT`           | `jti` claim must match `vc.id` when both are present                |
| exp (expiration)            | `ERROR_CODE_VC_EXPIRED`       | Credential has expired (current time > `exp` + clock skew)          |
| nbf (not before)            | `ERROR_CODE_VC_NOT_YET_VALID` | Credential is not yet valid (current time < `nbf` - clock skew)     |
| JWT parse failure           | `INVALID_JWT`                 | JWT cannot be parsed (malformed base64url or JSON)                  |

For other unknown exceptions, error code will be `ERR_GENERIC`


**mso_mdoc presentation (DeviceResponse) Error Codes**

The issuer proof of the document returns the mso_mdoc VC error codes above in
`vcResults[].verificationResult`, plus `ERR_INVALID_DOC_TYPE` when `Document.docType` differs from the MSO
`docType`. The DeviceResponse and the holder proof return, in `proofVerificationResult`:

| Check                                                         | Error Code                              |
|---------------------------------------------------------------|-----------------------------------------|
| DeviceResponse or document cannot be read, more than one document, `version` not 1.x, `issuerSigned` not `{ issuerAuth, ? nameSpaces }`, invalid `deviceSigned.nameSpaces` | ERR_INVALID_DEVICE_RESPONSE |
| `status` not 0, or no documents                               | ERR_DEVICE_RESPONSE_STATUS              |
| MSO device key not an EC2 P-256 COSE_Key                      | ERR_INVALID_DEVICE_KEY                  |
| `deviceAuth` or `deviceSignature` malformed, alg not ES256, unsupported `crit` | ERR_INVALID_DEVICE_AUTH |
| `deviceMac` (not supported yet)                               | ERR_UNSUPPORTED_DEVICE_AUTH             |
| `deviceSignature` does not verify for this session            | ERR_INVALID_DEVICE_SIGNATURE            |
| device-signed element not allowed by `keyAuthorizations`      | ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT  |
| holder proof not checked, because the issuer proof of the document failed | ERR_HOLDER_PROOF_NOT_CHECKED |

For other unexpected exceptions, error code will be `ERR_SIGNATURE_VERIFICATION_FAILED`

See [`doc/mso-mdoc-presentation-verification-support.md`](../../doc/mso-mdoc-presentation-verification-support.md#checks)
for each check.

**Status Check Error Codes**

| Error Code                | Description                                   |
|---------------------------|-----------------------------------------------|
| RANGE_ERROR               | Bit position is out range                     |
| STATUS_VERIFICATION_ERROR | Error during status list VC verification      |
| STATUS_RETRIEVAL_ERROR    | Failed to retrieve the status list VC         |
| INVALID_PURPOSE           | Status purpose is invalid                     |
| INVALID_CREDENTIAL_STATUS | No valid credential status entry is found     |
| INVALID_INDEX             | Status list index is invalid or missing       |
| ENCODED_LIST_MISSING      | Encoded status list is missing                |
| BASE64_DECODE_FAILED      | Failed to decode Base64-encoded status list   |
| GZIP_DECOMPRESS_FAILED    | Failed to decompress GZIP-encoded status list |
| UNKNOWN_ERROR             | Unknown error occurred during status check    |

For other unknown exceptions, error code will be `ERR_INVALID_UNKNOWN`
