# CA certificate renewal through the PKI application signing coordinator — 2026-10-24

**Status:** Implemented and focused-validated as a narrow application-boundary migration; `REQ-X509-CA-HIERARCHY-008` remains `@partial`.

## Requirement and behavior

- **Trace:** ADR 0020 serialization delegation and `features/x509/ca-hierarchy.feature`, scenario “Renew CA certificate preserving the same key pair” (`REQ-X509-CA-HIERARCHY-008`).
- `RenewCaCertificateUseCase` now injects `CertificateSigningCoordinator` and the application-owned CA-entry repository port; it no longer depends on domain `TbsDerEncoder` or `SigningService`.
- The use case preserves the existing subject-public-key-info bytes from the current certificate, identifies self-issued certificates, and delegates to the coordinator's self-issued-root or end-entity path. The end-entity path retains the previous profile `BasicConstraints` argument. Repository lookup and signing are composed reactively.
- Domain `IssuanceService.prepareSelfIssuedRootTbs` preserves the `selfIssued` invariant and structured TBS formation; legacy `selfIssueRoot` reuses this method before its still-existing encoding/signing path. The existing `IssuanceServiceSpec` contains the negative self-issued guard example.
- The Cucumber configuration uses the infrastructure TBS DER encoder and a test-local JCA ECDSA signing adapter. This proves the fixture signs and verifies; it is not production KMS integration.

## RED / GREEN evidence

- Two ArchUnit rules were added for the `RenewCaCertificateUseCase` dependencies on domain `TbsDerEncoder` and `SigningService`. Before the migration, architecture execution recorded **100 tests, 2 failures**, both demonstrating the prohibited constructor/field dependencies. RED log: `/tmp/pki-renewal-signing-boundary-architecture-red-20261024.log`, SHA-256 `cf55ac82392877b6cca49d34dbfdac404c1ab6e8c33626f0c81a6fb55495b141`.
- JavaSpec `IssuanceServiceSpec`: **20/20 passed**, including `it_rejects_self_issued_root_when_not_self_issued`. Log: `/tmp/pki-issuance-service-renewal-green.log`, SHA-256 `992d51904a05c0150ed4af257dc4f9eac1e89c8c4bd55745000b147cd791267f`.
- Focused CA hierarchy partial runner passed **4 scenarios / 44 steps**, including renewal's SPKI equality and cryptographic signature verification. Log: `/tmp/pki-renewal-signing-coordinator-partial-green-20261024.log`, SHA-256 `213e1e877bc77550230a2fe15d8cec990a6f93a52f37b4c019581f69e2a62f51`.
- X.509 domain module `mvn -B -pl trust-engine-x509-domain -am test`: **290/290 passed**. Log: `/tmp/pki-renewal-signing-coordinator-domain-green-20261024.log`, SHA-256 `71ed75da2705231066d000aea3cd36a42421487c03693a610396a3a893df3815`.
- Architecture module after both cross-certification and renewal migrations: **100/100 passed**. Log: `/tmp/pki-renewal-signing-coordinator-architecture-green-20261024.log`, SHA-256 `b8de1c15ceb88b32323ca87cb8759641b3cb5fecba411e890a250b72fb3f86a5`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, X.509 domain **290/290**, architecture rules **100/100**. Log: `/tmp/pki-full-maven-renewal-signing-coordinator-20261024.log`, SHA-256 `b787aad794182129b1e9997bdc09e8d2a753c173ca9362980894fbbb1772e7da`.
- Broad partial-acceptance observation remains **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**; it remains non-promotion evidence. `/tmp/pki-partial-acceptance-report-20261024-renewal-signing-coordinator.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Refreshed requirement catalogue remains 21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings. `/tmp/pki-requirement-matrix-20261024-renewal-signing-coordinator.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- Source scan found no scanned forbidden framework/provider/serialization/I/O/persistence/application imports in either domain, no direct KMS↔X.509 domain imports, and no direct domain encoder/signer references in either `CrossCertifyUseCase` or `RenewCaCertificateUseCase`. `/tmp/pki-domain-ca-signing-source-scan-20261024.txt`, SHA-256 `8f129d30b0aac4d95094fb1c21cdd729a44831aa6246bbe1c199968cb0be0a61`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

`REQ-X509-CA-HIERARCHY-008` remains `@partial`; no requirement was promoted. This migration covers renewal and cross-certification only. Root and intermediate creation still use legacy domain-owned encoding/signing contracts. Domain issuance requests and TBS documents still carry raw byte arrays, TBS serial formation still uses a constant, and production PKI-owned KMS ACL/key binding is absent. No POM or runtime wiring changed, and this acceptance fixture does not establish deployed authorization or key binding. No changes from this slice were staged; the three pre-existing staged paths were preserved.
