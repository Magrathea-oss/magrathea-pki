# BL-PKI-M2-X509-SINGLE-CERT-PEM-DOMAIN-BOUNDARY-20261020-001

## Outcome

**The single-certificate download path no longer performs persistence lookup or PEM encoding in the X.509 domain.** Implementation assessment: `@implemented-not-e2e-validated`. The existing Gherkin scenarios remain `@partial`; no requirement tags or declarations changed. This slice does not complete the broader domain-cleanup goal or close D-008.

## Admitted behavior

- **Requirements:** `REQ-X509-CERT-DISTRIBUTION-001`, `REQ-X509-CERT-DISTRIBUTION-002`, and `REQ-X509-CERT-DISTRIBUTION-005`.
- **Feature:** `features/x509/certificate-distribution.feature`.
- **Scenarios:** download one certificate in DER, download one certificate in PEM, and reject an unknown serial.
- **Observable behavior:** DER bytes are returned unchanged; PEM output is parseable as the same X.509 certificate; a missing serial returns the typed `CERTIFICATE_NOT_FOUND` error and no content.

The Gherkin text is unchanged. The tests exercise the use case with in-memory infrastructure and do not prove a packaged runtime/API path.

## DDD boundary and type classification

- Removed the domain `CertificateDistributionService`, `CertificateRepository`, `CertificateDownloadRequest`, `CertificateEncoding`, `DownloadResult`, and distribution error declarations. These modeled use-case lookup, storage, response, and output-format concerns rather than pure PKI domain invariants.
- Moved `CertificateEncoding` and `DistributionError` to the X.509 application distribution boundary. `DownloadCertificateCommand`, `DownloadCertificateResult`, and `DownloadCertificateUseCase` remain application-owned.
- Added application outbound ports `CertificateSourcePort` and `CertificatePemEncoderPort`; generalized `CertificateChainSourcePort` through the singular source contract. The use case performs reactive lookup/error mapping and delegates PEM encoding without a blocking bridge.
- Added infrastructure adapter `BouncyCastleCertificatePemEncoderAdapter`, using BouncyCastle `X509CertificateHolder` and `JcaPEMWriter`. The in-memory repository now implements the application source port; it no longer implements a domain repository interface.
- Removed the JavaSpec for the deleted application-oriented domain service. Its externally observable behavior is covered by the existing Gherkin scenarios instead.
- Added an ArchUnit rule prohibiting Base64 PEM encoding in the X.509 distribution domain namespace, and removed the deleted distribution service from the `StringBuilder` legacy exemption. The empty namespace is permitted until future domain code exists; the rule then applies automatically.

## RED / GREEN evidence

**Baseline:** before changes, the focused X.509 domain suite passed **315** examples, architecture passed **9** rules, and the X.509 partial-acceptance profile passed **45 tests** with **0 failures/errors** and **19 skipped**. The existing distribution feature passed all **6 scenarios / 37 steps**.

**RED:** the new scoped architecture rule failed on `CertificateDistributionService.encodePem`, identifying its `Base64.getMimeEncoder(...)` dependency. An initial rule banning all `Base64` use across both domains also detected canonical URL-Base64 identity checks in KMS. Those were reviewed as separate identity semantics, so the rule was narrowed to the X.509 distribution boundary rather than forcing unrelated changes.

**GREEN:** after moving the use case, source port, encoding choice, and encoder adapter, the six unchanged distribution scenarios passed: **6 scenarios, 37 steps**. This includes standards parsing of the single-certificate PEM and all existing chain/error cases.

## Verification

- `mvn -B -Ppartial-acceptance -pl trust-engine-architecture-tests,trust-engine-x509-acceptance-tests -am test`: **BUILD SUCCESS**; X.509 domain **312 tests, 0 failures/errors**; X.509 partial profile **45 tests, 0 failures/errors, 19 skipped**; architecture **10 rules, 0 failures**. All six distribution scenarios passed.
- `mvn -B test -DskipITs=false`: **BUILD SUCCESS**, all **23 reactor modules**. As designed, the default reactor does not execute profile-only `@partial` runners.
- `git diff --check`: clean before this receipt was added; rerun after documentation update.
- No feature text, requirement tag, runner, or requirement-matrix input changed in this slice.
- Fresh ADR 0022 profile follow-up: `mvn -B -P partial-acceptance -pl trust-engine-kms-acceptance-tests,trust-engine-x509-acceptance-tests -am test` completed with **BUILD SUCCESS**. `scripts/partial-acceptance-report.py` reported `X509CertificateDistributionPartialScenario`: **6 passed, 0 failed, 0 undefined, 0 errors, 0 filtered**. The entire mixed profile observed 105 passed, 0 failed, 364 undefined, 11 errors, and 524 filtered. These are observation results only: the distribution declarations remain `@partial`, and this does not establish packaged API/runtime validation or requirement promotion.

## Remaining domain-boundary work

D-008 remains open: CRL and OCSP output construction remain in domain services and need separate Gherkin-traced slices. The wider domain audit also found remaining concerns requiring individual behavior/boundary review, including KMS `AuditEnvelope` binary framing/parsing, nonce value types and digest-backed directory naming, X.509 TBS/CSR serialization and parsing, domain-owned repository/parser ports, and other byte-array contracts. They are not addressed or declared complete here. `DeploymentPolicySnapshotDiff` remains separately classified as human-readable summary text rather than presumed wire serialization.
