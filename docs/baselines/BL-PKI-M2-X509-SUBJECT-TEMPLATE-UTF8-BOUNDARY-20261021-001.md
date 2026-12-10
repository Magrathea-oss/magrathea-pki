# PKI M2 X.509 SubjectTemplate UTF-8 Admission Boundary

**Baseline ID:** `BL-PKI-M2-X509-SUBJECT-TEMPLATE-UTF8-BOUNDARY-20261021-001`  
**Date:** 2026-10-21  
**Status:** Implemented and validated for certificate-profile YAML admission; unrelated KMS UTF-8 checks remain open.

## Requirement and decision trace

- **Decision:** D-M2-01 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`; reconciles ADR 0001 and ADR 0014 for the X.509 profile YAML path.
- **Requirement:** new `REQ-X509-PROFILE-INTEGRITY-016` in `features/x509/certificate-profile-integrity.feature`. Its outline covers an admitted profile at exactly 1024 UTF-8 bytes after NFC and rejection at 1026 bytes after NFC. Existing requirement statuses were not changed.
- **Boundary:** `SubjectTemplate` retains semantic NFC normalization, Unicode well-formedness, non-empty, and control-character invariants, but no longer encodes UTF-8 or enforces a wire-size bound. `SnakeYamlCertificateProfileAdmissionAdapter` checks the normalized value against ADR 0001's 1–1024-byte limit before constructing an admitted profile or deriving its identity. A production construction-site scan found this YAML adapter as the sole direct `SubjectTemplate` constructor outside tests.

## RED/GREEN evidence

- JavaSpec RED: `SubjectTemplateSpec.it_does_not_enforce_the_yaml_utf8_byte_limit_in_the_domain_value` failed against the old domain constructor (`Expected equality(true) but got false`). Report: `trust-engine-x509-domain/target/javaspec/subject-template-yaml-boundary-red.json`, SHA-256 `91984093d99dc4dad9379cf714f1461803c2f5281e0e01ac69bf1464769f5cfe`.
- Architecture RED: the new `x509_subject_template_does_not_encode_utf8` rule failed against the old `StandardCharsets` dependency. Log `/tmp/pki-subject-template-utf8-architecture-red.log`, SHA-256 `e1818c1f98171b40a9e94bdda0bacfccaac277c59f6019985521a5871161183e`.
- JavaSpec GREEN: `SubjectTemplateSpec` passes **3/3** examples, including the relocated size responsibility. Report: `trust-engine-x509-domain/target/javaspec/subject-template-yaml-boundary-green.json`, SHA-256 `432f31e6a0ed96b0591bf3a13fff36e2a5386af58880cb3ed8c997f9549c4c52`.
- Focused Gherkin: certificate-profile-integrity passes **28 scenarios / 137 steps**; the 512-repetition decomposed subject is admitted as 1024 normalized UTF-8 bytes, and 513 repetitions are rejected without canonical JSON/profile identity. Log `/tmp/pki-subject-template-utf8-profile-integrity-final.log`, SHA-256 `ac8f339eb3e8beb6320d8c707add0bfab377360885168d3131282f9a6ca33466`.

## Verification

- X.509 domain Maven tests: **306 passed**, including the 3 SubjectTemplate examples. Log `/tmp/pki-subject-template-utf8-domain-final.log`, SHA-256 `a90e0800c0a848d0d1190e8ff5ee75e7b7ef53c3e1630cab2e5ae4a7128e155a`.
- Architecture suite: **24 passed**. Log `/tmp/pki-subject-template-utf8-architecture-final.log`, SHA-256 `cf904af0f23a554ad2f1ef8f4fec81d87b23445753931af12d63eeccbfd5bdaf`.
- Full root `mvn -B test -DskipITs=false`: **all 23 reactor projects passed**. Log `/tmp/pki-full-maven-20261021-subject-template-utf8-final.log`, SHA-256 `4715ffb77227b91cc9d98d7d31158434005b437e8370b56a0ad6cb1c4f600d57`.
- Requirement execution matrix: 19 feature files, **194 unique requirement IDs, 204 scenario definitions, 456 expanded cases**; matrix reports 99/69/8/14/4 unique requirement declarations and 290/140/8/14/4 expanded cases in implementation-status order. Log `/tmp/pki-requirement-matrix-20261021-subject-template-utf8.txt`, SHA-256 `8477d8232333905ce184f5790958e9029b424b87e49131b0fe79a1181c8dade2`.
- Partial runner verification: **21 current, no stale or missing runners**. Log `/tmp/pki-partial-runner-verify-20261021-subject-template-utf8.log`, SHA-256 `e412d6948cae0f1505cac747756a7a1c3078206acbad0ad37a7aa4cb6a4c2ade`.
- Domain source scan found no `StandardCharsets` or `getBytes` use in `SubjectTemplate`; `git diff --check` passed.

This slice establishes the YAML admission requirement only. It does not resolve the four remaining KMS domain UTF-8 length checks under ADR 0014, does not implement the approved issuance or revocation designs, and does not change any pre-existing requirement status.
