# PKI M2 X.509 CRL Explicit-Time Boundary

**Baseline ID:** `BL-PKI-M2-X509-CRL-EXPLICIT-TIME-BOUNDARY-20261021-001`

**Status:** Implemented and validated for wall-clock input ownership only; CRL/OCSP behavior and ownership remain incomplete.
**Date:** 2026-10-21

## Scope and requirement trace

This behavior-preserving boundary slice traces to `features/x509/certificate-revocation.feature`, especially `REQ-X509-CERT-REVOCATION-001` and the `UC-X509-CERT-REVOCATION` CRL-generation use case. `GenerateCrlUseCase` now obtains the current instant at the application boundary and passes it to `CrlService.generateCrlAt`. The domain operation uses that instant for `thisUpdate` and the existing 30-day `nextUpdate` calculation. The former domain overload that read `Instant.now()` was removed. Acceptance glue that invokes the domain service directly supplies its test-side instant explicitly.

No Gherkin text or requirement status changed. All revocation requirements remain `@partial`; the partial acceptance observations below do not establish complete CRL or OCSP behavior.

## RED evidence

Added architecture rule `x509_domain_does_not_read_wall_clock` before the production change. The focused architecture run failed on `CrlService.generateCrl` calling `Instant.now()`; it reported exactly one violation. Captured log: `/tmp/pki-x509-domain-wall-clock-red.log`, SHA-256 `3b6a5d2356d3df16f8e4108f2fa967dd1d56417f0574988da05852ea157f89f6`.

## Changes

- Removed the `CrlService.generateCrl` overload that read the wall clock; generation now requires the explicit `Instant` accepted by `generateCrlAt`.
- Moved current-time acquisition to `GenerateCrlUseCase` and updated direct acceptance glue calls to supply an instant.
- Replaced the nondeterministic JavaSpec example with exact assertions that `thisUpdate` equals the supplied instant and `nextUpdate` remains 30 days later.
- Added an architecture guard prohibiting `Instant.now()` calls from all X.509 domain main sources.
- Did not change CRL entry selection, signing, payload construction, error mapping, CRL/OCSP semantics, Gherkin, or requirement statuses.

## GREEN evidence

- Focused `CrlServiceSpec` passed **10/10 examples**, with zero failed, broken, skipped, or pending examples. Report: `trust-engine-x509-domain/target/javaspec/crl-service-time-green.json`, SHA-256 `bdff282a694562a25fdbbb1554d97d0ca786d1517fd97f3f85cdebad9d6a9301`; generation report outcome `NO_CHANGES`, zero pending stubs.
- `mvn -B -pl trust-engine-x509-domain test` passed **305 tests**, zero failures/errors. Captured log: `/tmp/pki-crl-time-domain-green.log`, SHA-256 `22748c645410c4dad30973c4d828ca8695df2c941948ba1897c578a060fa40ab`.
- Architecture verification passed **23 tests**, zero failures/errors, including `x509_domain_does_not_read_wall_clock`. Captured log: `/tmp/pki-x509-domain-wall-clock-green.log`, SHA-256 `5006dff9f553a25876d8e16c1d3606e8687d6ee9502ace0e2c55963a1743c7c1`.
- Focused partial revocation acceptance passed **10 scenarios / 63 steps**. These are partial-scope observations only. Captured log: `/tmp/pki-crl-time-revocation-partial.log`, SHA-256 `285e3ce1adcb5d4bbcd850970c3c87f1bebdc7f250e26938ae00bb33055896a2`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; X.509 domain reported 305 passing tests and architecture tests reported 23 passing tests. The default revocation scenarios remained skipped because their feature requirements are partial. Captured log: `/tmp/pki-full-maven-20261021-crl-explicit-time.log`, SHA-256 `a2eac3b79950e5758f8c672a353c81c2228a4a86f4304d175e836babbedc05a6`.
- Source scan found `Instant.now()` only at application/test boundaries and none in X.509 domain main sources. `git diff --check` passed.

## Remaining boundary and behavior debt

This change removes only domain wall-clock access. `CrlService` still reads a repository, constructs a textual payload, and calls a signing function; CRL/OCSP serial-to-issuer mapping, CA-scoped revocation binding, responder identity, artifact/update semantics, and wire encoding remain unresolved. The existing `BL-PKI-M2-X509-CRL-OCSP-BOUNDARY-STOP-20261020-001.md` remains in force. Do not promote any revocation requirement based on this slice or the partial runner.