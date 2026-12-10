# PKI M2 — X.509 issuance semantic extension values

**Date:** 2026-10-24  
**Slice:** `X509-ISSUANCE-SEMANTIC-EXTENSIONS`  
**Requirement trace:** ADR 0020 and the profile-to-certificate extension behavior in `features/x509/certificate-issuance.feature` (REQ-X509-CERT-ISSUANCE-001/002/003).  
**Slice status:** `@implemented-not-e2e-validated`. No issuance requirement status was changed.

## Decision and changes

- Removed domain `ExtensionSpec`, whose fields exposed X.509 OID strings and protocol criticality flags.
- `TbsCertificateStruct` now carries `List<ExtensionValue>` directly. `IssuanceService` maps profile values to semantic BasicConstraints, KeyUsage, and ExtendedKeyUsage facts without carrying their wire OIDs or criticality.
- `BouncyCastleTbsDerEncoder` now selects the standard X.509 OID and criticality for each semantic extension type and performs DER encoding in infrastructure. The wire mapping remains BasicConstraints critical, KeyUsage critical, ExtendedKeyUsage non-critical.
- Extended the existing certificate-issuance Gherkin scenario to verify those criticality values from the encoded certificate.
- Added an architecture rule rejecting domain `ExtensionSpec` types that contain wire OID or criticality fields.

## RED evidence

Before the production refactor, the new architecture rule failed because domain `ExtensionSpec` carried both an OID string and a criticality flag. The focused architecture run reported 110 tests, one failure (`x509_issuance_extension_metadata_does_not_carry_wire_identifiers`). Log: `/tmp/pki-issuance-extension-oid-metadata-architecture-red-20261024.log`, SHA-256 `7ef80ae0c683c0203ff3c0c45aa6c98a1d910facead326307d66926e7e07f26a`.

## GREEN evidence

| Validation | Result | Evidence |
|---|---:|---|
| `IssuanceServiceSpec` | 12/12 examples pass | `/tmp/pki-issuance-extension-semantic-values-javaspec-green-20261024.log`, SHA-256 `1c0a3e773b8d7542291b4a04b44d3b6bf75299ceb0252c4cd6fc6a43e034e9c8` |
| Issuance Gherkin runner | 5 scenarios, 49 steps pass, including DER extension criticality | `/tmp/pki-issuance-extension-semantic-values-criticality-acceptance-green-20261024.log`, SHA-256 `d2c5821411c5a2eb660a3881718ccdbceb053b28efc5879936d2f7ca1d24db93` |
| Issuance partial runner | 7 scenarios, 43 steps pass | Same focused acceptance log |
| CA hierarchy Gherkin runner | 4 scenarios, 46 steps pass | Same focused acceptance log |
| Clean architecture build | 110/110 tests pass | `/tmp/pki-issuance-extension-semantic-values-architecture-green-20261024.log`, SHA-256 `9de542814d152d1b68f75678efc6e3f968a901e4445697a5cc52ba724f9d3c45` |
| Full repository validation: `mvn -B test -DskipITs=false` | BUILD SUCCESS; 23/23 reactor projects; X.509 domain 281 tests; architecture 110 tests; X.509 acceptance 208 tests, 0 failures, 54 skipped | `/tmp/pki-full-maven-issuance-extension-semantic-values-20261024.log`, SHA-256 `5b46781cb4f64cd94b579ba124b77c3a946b3080fbeb8b77c62bd9531956f6cb` |
| Source scan | No domain `ExtensionSpec` or issuance X.509 OID literals remain | `rg -n 'ExtensionSpec|"2\.5\.29\.(19|15|37)"' trust-engine-x509-domain/src/main/java` returned no matches |

## Remaining gaps; no promotion

This change relocates only extension OID/criticality mapping. Domain issuance still carries protocol-shaped TBS fields and `byte[]` SPKI/signature data; serial formation still uses `BigInteger.ONE`; and the TBS model's parser/encoder TODO remains. Production PKI-to-KMS ACL/key binding, runtime authorization, persistence, and full X.509 domain-purity work remain open. Acceptance signing uses test-local JCA keys and does not prove production KMS integration. No feature tag or requirement status was promoted.

`git diff --check` and `git diff --cached --check` passed after the slice. No files were staged or committed.
