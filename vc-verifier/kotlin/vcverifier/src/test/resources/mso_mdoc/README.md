# mso_mdoc test data

## Static Photo ID samples (passing cases)

Each `photoid-*.b64url` file holds one base64url string (no padding). All data is fictional.

| File | What it is | Expected result |
|---|---|---|
| `photoid-valid.b64url` | Shape A `{issuerAuth, nameSpaces}` with the mandatory Photo ID elements | Passes |
| `photoid-shape-b.b64url` | Shape B `{docType, issuerSigned}`, same content | Passes |
| `photoid-shape-c.b64url` | Shape C `{documents: [ … ]}`, same content | Passes |
| `photoid-expired.b64url` | `signed` = `validFrom` 2024-11-16, `validUntil` 2026-11-15, `issue_date` 2024-11-16 | `true` + `ERR_VC_EXPIRED` |

### Regenerate the Photo ID samples

`PhotoIdFixtureGenerator` rewrites the four `photoid-*.b64url` files. It is skipped unless the
`GENERATE_PHOTO_ID_FIXTURES` environment variable is `true`, so normal test runs never modify these
tracked files. Run it from `vc-verifier/kotlin`:

```powershell
$env:GENERATE_PHOTO_ID_FIXTURES = "true"
./gradlew :vcverifier:testDebugUnitTest --tests "*PhotoIdFixtureGenerator*"
```

Afterwards, run `PhotoIdVerifierTest` (the `StaticResourceFixtures` tests) to check the regenerated
files, and unset the variable (`Remove-Item Env:GENERATE_PHOTO_ID_FIXTURES`).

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
ISO full-dates, tagged `#6.1004(tstr)`.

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

## Other files

- `test_ds_key_pkcs8.pem`, `test_ds_mdl.pem`, `test_ds_no_key_usage.pem`: test DS key and
  certificates used by `MdlEdgeCaseTestDataGenerator` for failing and edge cases.
