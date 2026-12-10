# CA renewal subject public-key binding — 2026-10-24

**Status:** Implemented and focused-validated as a narrow application slice; `REQ-X509-CA-HIERARCHY-008` remains `@partial`.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenario “CA certificate renewal (re-sign with same key before expiry)” (`REQ-X509-CA-HIERARCHY-008`).
- **Classification:** `RenewCaCertificateUseCase` is an X.509 application use case. It now reuses `currentCert.tbsStruct().subjectPublicKeyInfo()` for the renewed certificate. The Gherkin glue asserts exact SPKI equality between the original and renewed certificates, in addition to the existing key-reference equality check.
- The now-unused `CrossCertifyUseCase.extractPublicKeyFromCertificateDer` helper was removed. It had returned a hard-coded placeholder DER SPKI rather than parsing its argument. Cross-certification had already been changed to use the target CA entry's SPKI in [the preceding binding baseline](BL-PKI-M2-X509-CA-CROSS-CERTIFICATE-PUBLIC-KEY-BINDING-20261024-001.md).
- Acceptance CA fixtures now use JCA-generated P-256 SPKIs so the infrastructure TBS encoder receives valid protocol input.

## Current reconciliation (2026-10-24)

The behavior description above records the earlier implementation that read `currentCert.tbsStruct().subjectPublicKeyInfo()`. The current use case now takes a distinct subject-key reference on `RenewCaCertificateCommand` and resolves SPKI through application `CaSubjectPublicKeyPort`; the architecture guard, Cucumber observation, and reactor evidence are recorded in `BL-PKI-M2-X509-CA-RENEWAL-PUBLIC-KEY-PORT-20261024-001.md`. The root renewal scenario supplies the same subject and issuing key reference, but this does not establish a trusted persisted key binding for intermediate renewal or a production KMS ACL. `REQ-X509-CA-HIERARCHY-008` remains `@partial`.

## RED / GREEN evidence

- **Meaningful RED before production change:** after strengthening the existing “same public key” Gherkin step, the focused partial runner recorded **4 scenarios (3 passed, 1 failed), 44 steps (40 passed, 3 skipped, 1 failed)**. The renewal SPKI equality assertion failed against the fixed placeholder at byte index 27. Log: `/tmp/pki-ca-renewal-keybinding-red-20261024.log`, SHA-256 `eb1cec718e6262530ea3a979f8f279c8f7a091aa45dcc4956adf035506269d04`. The partial-acceptance Maven profile intentionally has `testFailureIgnore=true`, so the log contains the Cucumber failure despite Maven's successful process exit.
- **Focused GREEN:** the same runner passed **4 scenarios / 44 steps**, with 0 failures or errors. Log: `/tmp/pki-ca-renewal-keybinding-green-20261024.log`, SHA-256 `65519bd1de67d58981a7a7757eb315c7eb439229f1b75e13b2d47b7e2d4913ef`.
- Architecture module: **96/96 passed**. Log: `/tmp/pki-ca-renewal-keybinding-architecture-20261024.log`, SHA-256 `52b86b0f93922fa0f3872c5e846c2df25f4ac8aa138c8a930fd2f8dc3304e5a0`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, including X.509 domain **290/290** and architecture rules **96/96**. Log: `/tmp/pki-full-maven-ca-renewal-keybinding-20261024.log`, SHA-256 `55b6ba0b5a336cca1216de29fd3882e8a73d40af1d3c8c16d53cdcc421cc61a6`.
- Refreshed broad partial-acceptance observation: **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**. These are observability gaps, not promotion evidence. Report: `/tmp/pki-partial-acceptance-report-20261024-ca-renewal-keybinding.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Refreshed catalogue remains 21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings. `/tmp/pki-requirement-matrix-20261024-ca-renewal-keybinding.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- Domain import scan found no scanned forbidden framework/provider/serialization/I/O/persistence/application imports and no direct KMS↔X.509 domain imports: `/tmp/pki-domain-scan-20261024-crosscert-keybinding.txt`, SHA-256 `c0cedf6a6e85beb4704720b23ddba17673d2ccd95ad25d1cc76b604b58150bae`.
- Source search confirms the placeholder SPKI extractor and references are absent from X.509 application CA-hierarchy sources: `/tmp/pki-ca-renewal-placeholder-scan-20261024.txt`, SHA-256 `22bfa4acca4b291d9e56d0a454151b933343f78ee4e5b0da9925aaaf4967f029`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

`REQ-X509-CA-HIERARCHY-008` remains `@partial`; no requirement status was promoted. The acceptance setup uses a stub signer and synthetic JCA fixture keys, and its signature “verification” assertion still checks only that signature bytes are nonempty. This does not establish correspondence to a deployed KMS-managed key, cryptographic signature validity, durable renewal persistence/history, renewal authorization, or runtime exposure. The PKI-owned KMS ACL and the X.509 domain's byte-bearing issuance/signing contracts and orchestration remain unresolved under D-M2-02. No changes from this slice were staged; the three pre-existing staged paths were preserved.
