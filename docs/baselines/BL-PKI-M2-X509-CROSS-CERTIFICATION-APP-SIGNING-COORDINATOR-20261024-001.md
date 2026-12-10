# Cross-certification through the PKI application signing coordinator — 2026-10-24

**Status:** Implemented and focused-validated as a narrow application-boundary migration; `REQ-X509-CA-HIERARCHY-007` remains `@partial`.

## Requirement and behavior

- **Trace:** ADR 0020 serialization delegation and `features/x509/ca-hierarchy.feature`, scenario “Cross-certificate between two root CAs (mesh trust)” (`REQ-X509-CA-HIERARCHY-007`).
- `CrossCertifyUseCase` now depends on `CertificateSigningCoordinator` and the application-owned CA-entry repository port, not the domain `TbsDerEncoder` or `SigningService`.
- The coordinator uses `TbsDerEncoderPort` and `CertificateSigningPort` reactively. Domain `IssuanceService.prepareEndEntityTbs` preserves the existing CA:TRUE guard and structured TBS formation; `IssuanceService.issueEndEntity` now reuses that pure preparation method before its still-existing legacy encoding/signing path.
- The two cross-certificates remain signed sequentially, preserving the use case's prior ordering. Their SPKI selection and cryptographic assertions are covered by the preceding cross-certificate key-binding and signature-verification baselines.

## RED / GREEN evidence

- Two new ArchUnit rules were added for `CrossCertifyUseCase` dependencies on domain `TbsDerEncoder` and `SigningService`. Before the migration, architecture execution recorded **98 tests, 2 failures**; both failures identified the constructor/field dependencies. RED log: `/tmp/pki-crosscert-signing-boundary-architecture-red-20261024.log`, SHA-256 `1bef55d22570545b4fe8d6ee46462c0b9b682916ca18174592decce6ce0a69ae`.
- JavaSpec launcher fingerprint: `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`. Baseline and post-refactor `IssuanceServiceSpec` both passed **20/20**; the existing `it_rejects_issue_end_entity_with_ca_false_constraint` example confirms the invariant retained by the extracted preparation method. Logs: `/tmp/pki-issuance-service-crosscert-baseline.log` (SHA-256 `aa62ffd707244f1c55920c483b1ebe3b01e79dabc255658b4e4b61d94af7d8d1`) and `/tmp/pki-issuance-service-crosscert-green.log` (SHA-256 `992d51904a05c0150ed4af257dc4f9eac1e89c8c4bd55745000b147cd791267f`).
- Focused CA hierarchy partial runner passed **4 scenarios / 44 steps**, including actual JCA signature verification via the test-local signer and the infrastructure TBS encoder. Log: `/tmp/pki-crosscert-signing-coordinator-partial-green-20261024.log`, SHA-256 `a0ca200646cdcb92275d45ff78dc98a2a793dbcef5ecf0bc87127190573a0bcf`.
- X.509 domain module `mvn -B -pl trust-engine-x509-domain -am test`: **290/290 passed**. Log: `/tmp/pki-crosscert-signing-coordinator-domain-green-20261024.log`, SHA-256 `946d5efa5c4943e1bff7a541f2e474bcedce20b31c4d390e5c5a3408f529937f`.
- Architecture module after the migration: **98/98 passed**. Log: `/tmp/pki-crosscert-signing-coordinator-architecture-green-20261024.log`, SHA-256 `4715f72555b3f60e8f1265b9a357c7290d12afbf09c430053a5689f0e73ff4da`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, X.509 domain **290/290**, architecture rules **98/98**. Log: `/tmp/pki-full-maven-crosscert-signing-coordinator-20261024.log`, SHA-256 `08ef368f01e40a88c3ba0997a4f6374b2cc7a453ab2e5ae107e20c80b16d711b`.
- Broad partial-acceptance observation remains **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**; it remains non-promotion evidence. `/tmp/pki-partial-acceptance-report-20261024-crosscert-signing-coordinator.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Refreshed requirement catalogue remains 21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings. `/tmp/pki-requirement-matrix-20261024-crosscert-signing-coordinator.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- Source scan found no scanned forbidden framework/provider/serialization/I/O/persistence/application imports in either domain, no direct KMS↔X.509 domain imports, and no direct domain encoder/signer references in `CrossCertifyUseCase`. `/tmp/pki-domain-and-crosscert-source-scan-20261024.txt`, SHA-256 `8bbcd29be7df94b94b70132224f2fbd9666d53e6b34e60da4090f1a8768a88b7`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

`REQ-X509-CA-HIERARCHY-007` remains `@partial`; no requirement was promoted. This is a use-case-specific migration only. `CreateRootCaUseCase`, `CreateIntermediateCaUseCase`, `RenewCaCertificateUseCase`, and `IssuanceService` still use legacy domain-owned encoding/signing contracts. Domain issuance requests and TBS documents still carry raw byte arrays, serial allocation remains a constant in TBS formation, and the production PKI-owned KMS ACL/key binding is absent. The test-local JCA signer is not a production KMS adapter. No POM or runtime wiring changed. No changes from this slice were staged; the three pre-existing staged paths were preserved.
