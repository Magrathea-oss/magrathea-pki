# CRL RFC 5280 reason-code ownership — 2026-10-24

## Requirement and behavior

- **Authority:** D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`; RFC 5280 §5.3.1; `REQ-X509-CERT-REVOCATION-003` in `features/x509/certificate-revocation.feature`.
- **Behavior:** semantic revocation reasons are mapped to RFC 5280 reasonCode values only at the X.509 infrastructure boundary. DER output retains the standard values for all supported reasons.
- **Prior record:** `BL-PKI-M2-X509-CRL-REASON-CODE-MAPPING-20261021-001.md` remains the historical mapping-value record. Its former domain `code()`/`fromCode()` ownership is superseded by this slice.

## Ownership change

- `RevocationReason` is a PKI-domain semantic enum. It has no RFC integer field, `code()`, or `fromCode()` API.
- Infrastructure `CrlReasonCodeMapper` maps semantic reasons to Bouncy Castle RFC 5280 constants. `OcspProtocolStatusMapper` reuses that infrastructure mapping.
- `x509_revocation_reason_does_not_own_rfc5280_codes` in `ArchitectureRulesTest` guards against reintroducing a protocol-code field or mapping method in the domain.
- The `@partial` CRL DER scenario outline verifies the emitted reasonCode extension for the ten standard supported values (0–6, 8–10). An omitted `unspecified` extension is accepted as RFC 5280's default value; code 7 is not a supported reason.

## Verification evidence

- JavaSpec `RevocationReasonSpec`: **10/10 passed**; report `trust-engine-x509-domain/target/javaspec/revocation-reason-semantic-green.json`, SHA-256 `298394d7c379a6b449d89da14f7f21dbf08b277d2c44a72d197cce22426ba955`.
- X.509 domain module: **289/289 passed**; `/tmp/pki-revocation-reason-domain-module-green.log`, SHA-256 `d48dacddd0f8e83ed78c997d7aeaf77333cf9261c1ebe83e8d2f42a7c0065401`.
- Architecture rules: **96/96 passed**; `/tmp/pki-revocation-reason-architecture-green.log`, SHA-256 `3fc16e9a7e9789da99a6d2aee040496d46b684b60444f5ff957ed03e1ce1b7ee`.
- Focused revocation partial runner: **22 scenarios / 103 steps passed**; `/tmp/pki-revocation-reason-all-rfc-codes-acceptance-green.log`, SHA-256 `506e4a6fa39662fb63135c17d26f4dda92253fe07b0ec2394115884a405d9223`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**; X.509 domain **289/289**, architecture **96/96**; `/tmp/pki-full-maven-20261024-revocation-reason-all-rfc-codes.log`, SHA-256 `2e8ea77ec54420fe72f68cbd6ae24b5b761262d866a69fe8af1dfe605b09d1c7`.
- A static source-dependency scan found no scanned framework, provider, serialization, I/O, persistence, or application imports in either domain module and no KMS↔X.509 domain imports. KMS domain had no raw-byte/buffer/reactive/file contracts. X.509 issuance and fabricated CA key material still contain raw-byte contracts; this slice does not resolve them. Scan: `/tmp/pki-domain-source-dependency-scan-20261024-revocation-reason.txt`, SHA-256 `d7d9645cfd619ca7c2c13c444b8523088a7f2f235faa85c35a0ac1da052c861e`.
- `git diff --check` and `git diff --cached --check` passed after the source and documentation updates.

## Catalogue and status boundary

- Refreshed catalogue: **21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings**; `/tmp/pki-requirement-matrix-20261024-revocation-reason-all-rfc-codes.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- The refreshed partial-runner inventory has **23 planned runners, zero stale or missing**, and wrote no files; `/tmp/pki-partial-runners-20261024-revocation-reason-all-rfc-codes.txt`, SHA-256 `1017c2cc84f3329f64c237ac77d56dba8ed30ab1396c416ed3e7a3c93043c2cd`.
- Broad partial-acceptance observations remain non-green: **174 passed, 0 assertion failures, 530 undefined, 16 runner errors, 544 filtered**. Report: `/tmp/pki-partial-acceptance-report-20261024-revocation-reason-all-rfc-codes.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`. Undefined steps and runner errors are observability gaps, not evidence of product behavior.
- No requirement status was changed. This adapter-ownership correction does not implement durable CRLNumber allocation, production persistence, PKI/KMS ACL-backed signing, or runtime publication, and does not add delta CRLs.
