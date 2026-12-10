# X.509 Issuer-Scoped OCSP Status Lookup and Application Port

**Baseline ID:** `BL-PKI-M2-X509-OCSP-ISSUER-SCOPED-STATUS-LOOKUP-20261021-001`

**Status:** Implemented and validated for internal issuer-scoped status lookup and application orchestration. All ten revocation requirements remain `@partial`; no RFC 6960 protocol support is claimed.
**Date:** 2026-10-21

## Requirement and bounded behavior

- **Authority:** approved D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`; scenario 7 in `features/x509/certificate-revocation.feature`; requirements `REQ-X509-CERT-REVOCATION-007` and `REQ-X509-REVOCATION-OCSP-001`.
- **Behavior:** internal OCSP status lookup uses `CertificateId` (stable issuer `CaId` plus positive numeric serial), so a same-serial status from another issuer cannot replace the requested certificate's status. A missing lookup result maps to `unknown`.
- **Type classification:** `CertificateStatus` is an immutable PKI value/projection keyed by `CertificateId`; `CheckStatusCommand` is an application command; `CertificateStatusLookupPort` is an application-owned current-state query port returning reactive zero-or-one cardinality; `OcspService` is a domain decision collaborator consuming the requested identity and an optional matching status; `InMemoryCertificateStatusLookupPort` is an acceptance-test double only.

## RED evidence

- Baseline JavaSpec discovery found **4** `OcspServiceSpec` examples, all passing. The pinned launcher is JavaSpec `1.0.0-RC4`, JAR `/home/paperboy/.m2/repository/io/github/jvmspec/javaspec/1.0.0-RC4/javaspec-1.0.0-RC4.jar`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; baseline log `/tmp/pki-ocsp-service-baseline.log`, SHA-256 `13169dd5ea30a670acd6dbf0dbac7279ac250cca950436e7f39c37833d016c67`.
- Before production changes, the new JavaSpec example registered a revoked root certificate and a good intermediate certificate with the same serial in the serial-only fake. `OcspService` returned `GOOD`, not the required root status `REVOKED`. Command selected only `it_keeps_same_serial_statuses_scoped_to_their_issuers`; exit **1**, one failed example. JSON evidence: `/tmp/pki-ocsp-issuer-scope-javaspec-red.json`, SHA-256 `e2a252ddc8a785b7da293774d4a6a5a968d9a9e55a775402e22bb70cfcba719f`.
- The strengthened partial Gherkin scenario reproduced the same collision at the application boundary: the same `SER-005` was revoked under root and good under intermediate, then queried for root; actual `GOOD`, expected `REVOKED`. Focused Maven exit **1**. Log: `/tmp/pki-ocsp-issuer-scope-cucumber-red.log`, SHA-256 `61e9e90d7dc99644129ef3d7093f4368c89aa4169ce9f089b007ef2b06d902ee`.

## Changes

- Added application `CertificateStatusLookupPort.findByCertificateId(CertificateId): Mono<CertificateStatus>`; the application module already directly depends on Reactor Core.
- Changed `CheckStatusCommand` to carry `CertificateId`; `OcspResponsePort` and `CheckCertificateStatusUseCase` now return `Mono<CheckStatusResult>`.
- The use case queries the issuer-scoped port, translates an empty `Mono` to an absent domain status, and delegates response decision to `OcspService`. It contains no blocking bridge, subscription, persistence, or protocol parser.
- Removed domain `CertificateStatusRepository` (serial-only persistence contract) and `OcspRequest` (serial-only pseudo-protocol request type). `OcspService` no longer performs lookup; it accepts a `CertificateId` and optional status and rejects a status carrying a different identity.
- `CertificateStatus` and the provisional `OcspResponse` now carry `CertificateId` rather than a free-form serial string.
- The Gherkin scenario registers a revoked root certificate and a good intermediate certificate with the same symbolic serial `SER-005`, then explicitly queries the root certificate. The acceptance fixture maps `SER-005` to numeric serial 5 and keys its map by `CertificateId`. The unknown symbolic fixture maps to a positive numeric serial used only by the acceptance adapter.
- The Cucumber step now exercises `OcspResponsePort`/`CheckCertificateStatusUseCase`; its `.block()` is confined to the test step boundary. No runtime route or production status store was added.
- Added architecture rule `x509_certificate_status_lookup_is_an_application_reactive_port`, requiring the application package, `CertificateId` query parameter, and `Mono` return contract.

## GREEN and verification evidence

- Focused JavaSpec example passed **1/1**: `/tmp/pki-ocsp-issuer-scope-javaspec-green-focused.json`, SHA-256 `b6b7baddb09c87cf79d69cedc98bd9a67cdd75d547b57da0f2d30cf4e1752dc6`.
- Complete `OcspServiceSpec` passed **5/5**: `/tmp/pki-ocsp-issuer-scope-javaspec-green-full.json`, SHA-256 `503efe7f55d3e8d84b27e8e77190b91971bb3d41fb27d1b76bd37fc51eb9e8db`.
- Clean X.509 domain module passed **303/303** JavaSpec-backed tests: `/tmp/pki-ocsp-issuer-scope-domain-green.log`, SHA-256 `bae06714117a00c77ad5ac46fda742b9e6e15a01cbf6e9109c2c2f56b0965393`.
- Focused `X509CertificateRevocationPartialScenario` passed **10/10**: `/tmp/pki-ocsp-issuer-scope-cucumber-green-final.log`, SHA-256 `e946652fb427f1753c6af79fcdc7941d82ea369d875360b3776e2165953c9b79`.
- Architecture reactor passed **54/54** rules: `/tmp/pki-ocsp-issuer-scope-architecture-green-final.log`, SHA-256 `2a2e399442300496180af30147ce07d00118aaa7f49453d54916163188f98f24`.
- Full `mvn -B test -DskipITs=false` passed all **23** reactor projects: `/tmp/pki-full-maven-20261021-ocsp-issuer-scoped-status-final.log`, SHA-256 `ef3e5a6c38e1a95f2d8d68b16ff3238ffb4e42495746919a4f89ef061308b6f7`.
- Applicable partial-acceptance profile completed. Observational report: **142 passed, 0 failed, 473 undefined, 16 errors, 544 filtered**; the revocation partial runner reports **10 passed, 0 failed/undefined/errors**. The profile is not a promotion signal. Log: `/tmp/pki-partial-acceptance-20261021-ocsp-issuer-scoped-lookup.log`, SHA-256 `e2a0f5581a705c57fb04fb6e54eb7532aa7202737577dbaf4c931ffa88b44859`; report: `/tmp/pki-partial-acceptance-report-20261021-ocsp-issuer-scoped-lookup.log`, SHA-256 `d84a498dba94078772dcb52f4800957f1f5f8ab6995d0c7ff0df52b9cb307b6b`.
- Source/dependency boundary audit: `/tmp/pki-ocsp-issuer-scoped-status-source-audit-20261021.txt`, SHA-256 `9999997ebbd154bce7aa985273af576a35071177f0cb37a32b3ac1826c96ca86`. It confirms no authored `CertificateStatusRepository`, `OcspRequest`, or serial-only status lookup remains; no Reactor, Spring, or application lookup-port dependency exists in the domain; and no production `.block()`, `.blockLast()`, or `.subscribe()` exists in X.509 application source.
- Refreshed requirement matrix: `/tmp/pki-requirement-matrix-20261021-ocsp-issuer-scoped-status.txt`, SHA-256 `77223bb23d0c56c1dde73b0e4b76fa369eaa8c725362814650e73207065af5ed`; **233** scenario definitions, **495** expanded cases, **22** partial runners, **0** dormant runners. No requirement status changed.
- `git diff --check` and `git diff --cached --check` passed at implementation verification.

## Explicit limitations

`CertificateStatusLookupPort` has only an acceptance-test map adapter; no production persistence adapter or authenticated runtime endpoint exists. Internal `CertificateId` is not an RFC 6960 `CertID`: issuer-name hash, issuer-key hash, request parsing, responder identity, response times, and standards-compliant DER remain unimplemented. `OcspService` still concatenates a pseudo-payload, owns a `byte[]`/UTF-8 path, and receives a domain `SigningFunction`; `OcspResponse` still exposes signed bytes. The approved `// @TODO: replace with proper DER parser/encoder` remains D-008/D-M2-03 debt, not a claim of protocol support. All ten revocation requirements remain `@partial`.

JavaSpec RC4's CLI does not recognize `--fail-if-no-specs`; the runs explicitly selected `OcspService` and JSON totals confirmed discovery. The unsupported flag was not treated as behavioral evidence or a reason to change the launcher.
