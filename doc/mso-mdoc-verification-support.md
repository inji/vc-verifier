# mso_mdoc (mDL and Photo ID) verification

vc-verifier checks issuer-signed `mso_mdoc` credentials (ISO/IEC 18013-5 mDL and ISO/IEC 23220
Photo ID) given as base64url CBOR. Base45 (QR transport) is not accepted.

## Accepted shapes

| Shape | Structure |
|---|---|
| A | `{ issuerAuth, ? nameSpaces }` |
| B | `{ docType, issuerSigned: { issuerAuth, ? nameSpaces } }` |
| C | `{ documents: [ { docType, issuerSigned } ] }`, only `documents[0]` is used |

All checks run for every shape. `nameSpaces` is optional (ISO 18013-5): when it is missing, no
issuer-signed element is disclosed. If a namespace is repeated, the last one is used.

An `IssuerSignedItem` that repeats a key is rejected with `ERR_INVALID_ISSUER_SIGNED_ITEM`, because
its decoded value could differ from the bytes that were hashed.

The CBOR is checked before it is decoded: nesting deeper than 64 levels (arrays, maps, tags and
indefinite-length strings each count as one level), or a length beyond the data, is rejected. The
credential then returns a failed result instead of exhausting memory or the stack. The error code
depends on where the problem is: usually `ERR_GENERIC`, but `ERR_INVALID_ISSUER_SIGNED_ITEM` for a
field, `ERR_INVALID_MSO` for the `issuerAuth` payload, and `ERR_INVALID_PROTECTED_HEADER` for the
protected header.

## Checks

**Validation (before the signature)**

| Check | Rule |
|---|---|
| MSO | Tag 24; `version` is `1.x`; `digestAlgorithm` is SHA-256, SHA-384 or SHA-512; `valueDigests`, `deviceKeyInfo`, `docType`, `validityInfo` present |
| Dates | `signed`, `validFrom`, `validUntil` are tag 0, `YYYY-MM-DDThh:mm:ssZ`, no fractional seconds |
| Validity | `signed` and `validFrom` not in the future; `validFrom` ≥ `signed`; `validUntil` > `validFrom` |
| Expiry | `validUntil` in the past gives the soft error `ERR_VC_EXPIRED`, reported after all other validation checks |

**Verification**

| Check | Rule |
|---|---|
| Algorithm | `alg` is ES256 in the protected header; DS key is EC P-256 |
| DS certificate | Valid now; `signed` falls inside its validity period |
| Signature | COSE signature verifies with the DS certificate key |
| Digests | Each received item is tag 24, has `digestID` < 2³¹ and `random` ≥ 16 bytes, and its bytes as received match the MSO digest. No duplicate `digestID` or `elementIdentifier` in a namespace. Items the holder did not share are fine |
| docType | Shapes B and C: the outer `docType` matches the MSO `docType` |

**mDL only** (`docType` = `org.iso.18013.5.1.mDL`)

| Check | Rule | Strict only |
|---|---|---|
| Mandatory elements | All 11 present, when the whole mDL namespace is shared | |
| `driving_privileges` | ISO structure | |
| Text elements | Printable Latin-1 (no control characters), at most 150 characters | |
| Age claims | Agree with `birth_date` at `signed` or `validFrom` | |
| `issue_date` | Not after the UTC date of `validFrom` | |
| Element types | ISO Table 5 | |
| DS certificate profile | Critical KeyUsage `digitalSignature` and EKU `1.0.18013.5.1.2` | Yes |
| Issuer | `issuing_country` = certificate `C`; `issuing_jurisdiction` = `ST` when both exist | |

**Photo ID only** (`docType` = `org.iso.23220.photoid.1`, namespace `org.iso.23220.1`)

| Check | Rule | Strict only |
|---|---|---|
| Mandatory elements | All 9 present (`family_name`, `given_name`, `birth_date`, `portrait`, `issue_date`, `expiry_date`, `issuing_authority`, `issuing_country`, `age_over_18`), when the whole Photo ID namespace is shared. Error `ERR_INVALID_PHOTO_ID_ELEMENT` | |
| Element types | `family_name`, `given_name`, `issuing_authority`, `issuing_country`: text. `birth_date`: full-date (tag 1004) or a map with `birth_date` and an optional `approximate_mask` (8-character binary string containing only `0` and `1`) and no other keys. `issue_date`, `expiry_date`: full-date (tag 1004). `portrait`: JPEG, JPEG 2000 codestream or JP2 container bytes. `sex`: 0, 1 or 2. `age_in_years`, `age_birth_year`: unsigned integer. `age_over_NN`: boolean. `portrait_capture_date`: tdate (tag 0, RFC 3339, time offset and fractional seconds allowed). Error `ERR_INVALID_PHOTO_ID_ELEMENT` | |
| `issue_date` | Not after the UTC date of `validFrom` | |
| DS certificate profile | Critical KeyUsage `digitalSignature` and EKU `1.0.23220.4.1.2` (still to be confirmed against ISO/IEC TS 23220-4) | Yes |
| Issuer | `issuing_country` = certificate `C` (still to be confirmed against ISO/IEC TS 23220-4) | Yes |

The Photo ID does not get the mDL age checks against `birth_date`.

## Result

| Case | `verificationStatus` | Code |
|---|---|---|
| All checks pass | `true` | none |
| Expired, everything else passes | `true` | `ERR_VC_EXPIRED` |
| Any other check fails | `false` | that check's code |

Treat `true` with `ERR_VC_EXPIRED` as expired, not valid. Error codes are listed in
[`vc-verifier/kotlin/README.md`](../vc-verifier/kotlin/README.md).

Time comparisons against "now" allow 3 seconds of clock difference.

## Strict mode

`CredentialsVerifier.verify(..., mdocStrictProfile = true)` turns on the checks marked
"Strict only" above: the DS certificate KeyUsage/EKU check for the mDL and the Photo ID, and the
`issuing_country` match for the Photo ID only. Everything else always runs, including element
types. The flag defaults to `false` and is temporary, until Inji Certify issues DS certificates
with the required KeyUsage/EKU.

Element types are no longer relaxed by default. An mDL with a wrongly typed element (for example a
text `portrait`) now fails with `ERR_INVALID_MDL_ELEMENT`, with or without the flag.

## Not checked

- IACA trust chain and CRL: the DS certificate is not validated against a trusted root
- ES384, ES512, EdDSA
- Device authentication (holder binding): done for presentations, see
  [mso-mdoc-presentation-verification-support.md](mso-mdoc-presentation-verification-support.md)
- Field rules for docTypes other than mDL and Photo ID
