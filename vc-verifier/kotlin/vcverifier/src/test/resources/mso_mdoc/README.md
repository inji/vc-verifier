# mso_mdoc test data

## Static Photo ID samples

Each `photoid-*.b64url` file holds one base64url string (no padding). All data is fictional. The
DS certificate carries the Photo ID EKU `1.0.23220.4.1.2` (critical) and a critical KeyUsage
`digitalSignature`. The portrait is a small real 48x64 image (`photoid-portrait.jpg`), so a viewer
such as Inji Verify can display it.

| File | What it is | Expected result |
|---|---|---|
| `photoid-valid.b64url` | Shape A `{issuerAuth, nameSpaces}` with the mandatory Photo ID elements | Passes |
| `photoid-shape-b.b64url` | Shape B `{docType, issuerSigned}`, same content | Passes |
| `photoid-shape-c.b64url` | Shape C `{documents: [ … ]}`, same content | Passes |
| `photoid-expired.b64url` | `signed` = `validFrom` 2024-11-16, `validUntil` 2026-11-15, `issue_date` 2024-11-16 | `true` + `ERR_VC_EXPIRED` |
| `photoid-jpeg2000.b64url` | Same content, portrait is a JPEG 2000 (JP2 container) image | Passes |
| `photoid-missing-element.b64url` | `age_over_18` missing from the namespace and the MSO | `ERR_INVALID_PHOTO_ID_ELEMENT` |
| `photoid-wrong-type.b64url` | `portrait` is text instead of a byte string | `ERR_INVALID_PHOTO_ID_ELEMENT` |
| `photoid-tampered.b64url` | `family_name` changed after signing (right type, so the digest check catches it) | `ERR_LIKELY_TAMPERED` |

Portrait images, used by the tests and the generator: `photoid-portrait.jpg` (JPEG),
`photoid-portrait.jp2` (JPEG 2000 JP2 container) and `photoid-portrait.j2k` (raw JPEG 2000
codestream). JPEG 2000 may not render in every browser, because it depends on the viewer's decoder.

### Regenerate the Photo ID samples

`PhotoIdFixtureGenerator` rewrites the eight `photoid-*.b64url` files. It is skipped unless the
`GENERATE_PHOTO_ID_FIXTURES` environment variable is `true`, so normal test runs never modify these
tracked files. Run it from `vc-verifier/kotlin`:

```powershell
$env:GENERATE_PHOTO_ID_FIXTURES = "true"
./gradlew :vcverifier:testDebugUnitTest --tests "*PhotoIdFixtureGenerator*"
```

Afterwards, run `PhotoIdVerifierTest` (the `StaticResourceFixtures` tests) and `CredentialsVerifierTest`
to check the regenerated files, and unset the variable (`Remove-Item Env:GENERATE_PHOTO_ID_FIXTURES`).

## Static mDL samples (passing cases)

Each `mdl-*.b64url` file holds one base64url string (no padding). All data is fictional.

| File | What it is | Expected result |
|---|---|---|
| `mdl-valid.b64url` | Shape A `{issuerAuth, nameSpaces}` with the 11 mandatory mDL elements | Passes |
| `mdl-shape-b.b64url` | Shape B `{docType, issuerSigned}`, same content | Passes |
| `mdl-shape-c.b64url` | Shape C `{documents: [ … ]}`, same content | Passes |
| `mdl-expired.b64url` | `signed` = `validFrom` 2024-11-16, `validUntil` 2026-11-15, `issue_date` 2024-11-16 | `true` + `ERR_VC_EXPIRED` |
| `mdl-missing-ds-eku.b64url` | Real Certify mDL; DS certificate lacks the mDL EKU, mandatory elements missing | Fails |

Dates of the passing samples: `signed` = `validFrom` = 2026-11-16T00:00:00Z, `validUntil` =
2031-11-17T00:00:00Z, `issue_date` = 2026-11-16 (the UTC date of `validFrom`). **Regenerate the set
before 2031-11-17.** `birth_date`, `issue_date`, `expiry_date` and the `driving_privileges` dates are
ISO full-dates, tagged `#6.1004(tstr)`. The Photo ID samples above use the same dates.

All samples except `mdl-missing-ds-eku` are signed with the test key `test_ds_key_pkcs8.pem`. The DS
certificate is in `mdl-sample-ds-cert.pem`:

- Subject `C=IN, ST=KA, O=vc-verifier test, CN=vc-verifier TEST Document Signer - NOT FOR PRODUCTION`
- EC P-256, ES256, valid 2024-01-01 to 2036-01-01
- KeyUsage `digitalSignature` and EKU `1.0.18013.5.1.2`, both critical

### Regenerate

The samples are generated outside the tests and committed as static files; no generator script is
kept in the repo. Regenerate and re-sign them as a set (for example with a throwaway test that calls
`MdlEdgeCaseTestDataGenerator.create(...)` with a fixed clock, then deleted). Before committing, check
that `mdl-valid`, `mdl-shape-b` and `mdl-shape-c` pass and `mdl-expired` returns `ERR_VC_EXPIRED`
through `CredentialsVerifier.verify` in both strict and relaxed mode.

These samples follow the layout of the inji-verify `verify-core/src/test/resources/mdl-samples` set.
That set could not be used as-is: its `issue_date` is a day after `validFrom`, and the expired sample's
`signed` is before the DS certificate's `notBefore`, so both fail checks this library makes.

## Presentation samples (`presentation/*.b64url`)

`MsoMdocPresentationSamplesTest` runs every sample through `PresentationVerifier.verifyDeviceResponse`.
Each failing sample is a valid `DeviceResponse` with **one** change, so it fails only the validation it is
named after. The dates and DS certificate are the ones above, except in `expired`.

Each file is one base64url `DeviceResponse`. Verify with `MsoMdocDeviceResponseTestDataGenerator.DEFAULT_SESSION`:

- `clientId`: `x509_san_dns:verifier.example.com`
- `nonce`: `n-0S6_WzA2Mj`
- `jwkThumbprint`: the 32 bytes `00 01 02 … 1f` (null for `valid-unencrypted-response`)
- `responseUri`: `https://verifier.example.com/vp-submission`

The `vcResults` entry is the issuer proof and `proofVerificationResult` the holder proof:

| File | `vcResults` | `proofVerificationResult` |
|---|---|---|
| `valid`, `valid-unencrypted-response`, `valid-selective-disclosure`, `valid-device-signed-element` | Passes | Passes |
| `expired` | `true` + `ERR_VC_EXPIRED` | Passes |
| `wrong-nonce`, `wrong-client-id`, `wrong-response-uri`, `wrong-jwk-thumbprint`, `wrong-device-key` | Passes | `ERR_INVALID_DEVICE_SIGNATURE` |
| `unsupported-device-alg`, `device-signature-and-mac`, `missing-device-auth` | Passes | `ERR_INVALID_DEVICE_AUTH` |
| `device-mac` | Passes | `ERR_UNSUPPORTED_DEVICE_AUTH` |
| `missing-device-key` (empty `deviceKeyInfo`) | Passes | `ERR_INVALID_DEVICE_KEY` |
| `unauthorized-device-signed-element` | Passes | `ERR_UNAUTHORIZED_DEVICE_SIGNED_ELEMENT` |
| `doctype-mismatch` | `ERR_INVALID_DOC_TYPE` | `ERR_HOLDER_PROOF_NOT_CHECKED` |
| `tampered-element` | `ERR_LIKELY_TAMPERED` | `ERR_HOLDER_PROOF_NOT_CHECKED` |
| `invalid-issuer-signature` | `ERR_SIGNATURE_VERIFICATION_FAILED` | `ERR_HOLDER_PROOF_NOT_CHECKED` |
| `two-valid-documents`, `two-documents-second-tampered` (a DeviceResponse holds exactly one document) | Empty | `ERR_INVALID_DEVICE_RESPONSE` |
| `missing-device-signed`, `missing-issuer-signed`, `unsupported-version`, `trailing-bytes`, `duplicate-map-key`, `malformed-cbor`, `huge-declared-length`, `deeply-nested` | Empty | `ERR_INVALID_DEVICE_RESPONSE` |
| `non-zero-status`, `missing-documents`, `empty-documents` | Empty | `ERR_DEVICE_RESPONSE_STATUS` |

### Regenerate

Like the mDL samples, these are generated outside the tests and committed as static files. Regenerate
them as a set with a throwaway test, then delete it:

1. Load `test_device_key_pkcs8.pem` as the holder `KeyPair` (EC P-256; derive the public key from the
   private key). Use it instead of `MsoMdocDeviceResponseTestDataGenerator.newDeviceKeyPair()` so every
   sample binds the same `deviceKey`.
2. Build the `IssuerSigned` bytes with `MsoMdocDeviceResponseTestDataGenerator.issuerSigned(deviceKey, ...)`,
   which signs the MSO with `test_ds_key_pkcs8.pem` through `MdlEdgeCaseTestDataGenerator.create(...)`
   with a fixed clock.
3. Build each file with `deviceResponse(listOf(DocumentSpec(...)))`, applying only the one change the
   sample is named after, and write the returned base64url string to `presentation/<name>.b64url`.


## Other files

- `test_ds_key_pkcs8.pem`, `test_ds_mdl.pem`, `test_ds_no_key_usage.pem`: test DS key and
  certificates used by `MdlEdgeCaseTestDataGenerator` for failing and edge cases.
- `test_device_key_pkcs8.pem`: test holder (device) private key matching the `deviceKey` in the
  presentation samples. No test reads it: it is kept only to regenerate those samples (see
  [Regenerate](#regenerate-1) under Presentation samples).
