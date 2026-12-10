# Profile lifecycle event-envelope ownership boundary — 2026-10-24

**Status:** Implemented and validated; no requirement status changed.

## Requirement and type ownership

- **Trace:** `features/x509/certificate-profile-lifecycle.feature`, `REQ-X509-PROFILE-LIFECYCLE-001`; ADR 0017; ARC42 glossary entry “Profile lifecycle event envelope”.
- `CertificateProfileLifecycleEventEnvelope`, `CertificateProfileRegisteredPayload`, and `CertificateProfileLifecycleEventType` are immutable application protocol documents in `trust-engine-x509-application`. The event-type enum retains the explicit stable token `CERTIFICATE_PROFILE_REGISTERED`; the aggregate event `CertificateProfileRegistered` remains a semantic domain event in the domain lifecycle package.
- `RegisterCertificateProfileLifecycleChangeUseCase` creates the envelope using its existing injected event-ID generator and clock. It does not persist, publish, project, replay, or place the event in a stream. No production serializer or runtime route is claimed; any future wire-format encoder belongs behind an application port in infrastructure.
- Envelope and payload validation behavior was preserved while relocating the records. Gherkin covers null, empty, space-only, and tab-only required text; null typed values; invalid aggregate versions; exact event-type token; and retained significant whitespace.
- The separate legacy manifest-state parser remains application/infrastructure-owned under `BL-PKI-M2-X509-PROFILE-LIFECYCLE-TOKEN-ADAPTER-BOUNDARY-20261024-001`. Its lowercase vocabulary and the uppercase aggregate lifecycle vocabulary remain distinct and unreconciled.

## RED / GREEN evidence

- Added an ArchUnit ownership rule for the envelope, payload, and event-type protocol types. Before relocation, the architecture suite recorded **102 tests, 1 failure** and identified all three types under the domain package. RED log `/tmp/pki-lifecycle-envelope-ownership-architecture-red-20261024.log`, SHA-256 `8ee5447aa66d0149116f7a7092c50bfdba8873e9ae6210e6f0facf60db12b11d`.
- Added Gherkin validation examples before moving the types. Against the old domain-owned constructors, the profile-lifecycle partial runner passed **26 scenarios / 58 steps**; baseline log `/tmp/pki-lifecycle-envelope-ownership-gherkin-baseline-20261024.log`, SHA-256 `005cb2bdc7549d8247c7d9771311a12ecd9ea29e0fbdc8e892194183be6104bb`.
- After relocation and expansion to distinguish null/empty/space-only/tab-only values, the focused partial runner passed **44/44 scenarios and 94/94 steps**; log `/tmp/pki-profile-lifecycle-envelope-application-eventtype-focused-green-20261024.log`, SHA-256 `5224cec683670d7195ae3049ec6d0ac8a5767933215ad0a06e510c6b8d19151a`.
- The X.509 domain suite passed **289/289**; the former envelope JavaSpec behavior is now exercised by application-owned Gherkin examples, not a domain test. Log `/tmp/pki-profile-lifecycle-envelope-application-eventtype-domain-green-20261024.log`, SHA-256 `2408d0616909bcbd82c212b2b32ce9767e11174e53ffe8afbb637af55577deab`.
- Final architecture suite passed **102/102**; log `/tmp/pki-profile-lifecycle-envelope-application-eventtype-architecture-green-20261024.log`, SHA-256 `02e4992053b57b09f39ff233a4a0a2d113ef7581d78ecb6b7dcdb00b61c06a1a`.
- Full reactor `mvn -B test -DskipITs=false` passed **23/23 projects**, X.509 domain **289/289**, and architecture tests **102/102**; log `/tmp/pki-full-maven-profile-lifecycle-envelope-application-eventtype-20261024.log`, SHA-256 `03ac02ddda1f3ab142eeefde05322dfa95eb9de6323e4dbedfc7560763a78088`.
- Broad partial-acceptance profile report: **217 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**. It remains observational and is not requirement-promotion evidence. Report `/tmp/pki-partial-acceptance-report-20261024-profile-lifecycle-envelope-application-eventtype.txt`, SHA-256 `b35cf45d9e7538ab2700f3202579b52ef48e889a9484f1d4c6f645f3d7a96518`.
- Refreshed requirement catalogue: **21 feature files, 194 unique IDs, 249 scenario definitions, 579 expanded cases, 252 requirement-scenario mappings, 585 requirement-case mappings**. `/tmp/pki-requirement-matrix-20261024-profile-lifecycle-envelope-application-eventtype.txt`, SHA-256 `ab7c793935f6bdae5dff2120306db34597e7c85f10d75efce4e0bfbc344cc35a`.
- Source scan finds no envelope, payload, or event-type protocol references in domain source; application owns all three types and the explicit event token; the domain POM has no application/framework/reactive dependency. `/tmp/pki-profile-lifecycle-envelope-application-boundary-source-scan-20261024.txt`, SHA-256 `53159a5d36e8d68989b7dae835eedaac3a7a0fbc40b3dd1f03c2d6d06b941558`.
- `git diff --check` and `git diff --cached --check` passed. No files were staged or committed.

## Limits

The profile-lifecycle requirement remains `@partial`; this slice does not claim an event serializer, persistence, publication, aggregate stream, full lifecycle fold, state-token reconciliation, or production runtime integration. The broader DDD/domain-purity roadmap remains incomplete, and no requirement was promoted.
