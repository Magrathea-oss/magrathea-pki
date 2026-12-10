# PKI M2 X.509 Certificate-Issuance Typed Path-Length Rejection

**Baseline ID:** `BL-PKI-M2-X509-CERTIFICATE-ISSUANCE-TYPED-PATH-LENGTH-REJECTION-20261024-001`

**Status:** Implemented and validated for the bounded typed-rejection path; `REQ-X509-CERT-ISSUANCE-010` remains `@partial`.
**Date:** 2026-10-24

## Scope and requirement trace

This slice traces to scenario 010 in `features/x509/certificate-issuance.feature`: reject an intermediate CA request whose profile asks for `pathLength=1` when the issuing CA has `pathLength=0`. The scenario remains tagged `@partial`; no requirement status was promoted.

The acceptance step now calls the configured `CertificateIssuancePort.issueIntermediate` and captures the application rejection carrying the domain `IssuanceError.PathLengthViolation`. It no longer fabricates that error in step glue. `CertificateIssuanceUseCase` resolves the requested profile, compares its path-length constraint against the supplied issuer constraints through `IssuanceService.pathLengthViolation`, and signals `CertificateIssuanceRejectedException` before certificate issuance, signing, or DER encoding. The domain issuance guard remains in place for direct callers.

## RED evidence qualification

A pre-GREEN partial-runner attempt was made after changing the scenario glue to exercise the production issuance port. Its raw output was not retained as a durable artifact, so this receipt does not claim a hash or independently attest the RED result. The Gherkin assertion is non-vacuous in the final run: it requires the production call to produce the typed rejection and checks both requested and maximum path-length values.

## Changes

- Added application-owned `CertificateIssuanceRejectedException`, carrying the domain `IssuanceError` without exposing certificate bytes or encoding concerns.
- Added the path-length admission check to `CertificateIssuanceUseCase.issueIntermediate`, before calling issuance/signing/encoding collaborators.
- Updated the acceptance step to observe the real application-port result and assert the typed error's `requested` and `max` values.
- Kept `features/x509/certificate-issuance.feature` status unchanged.

## GREEN evidence

- Selected partial issuance runner: **7 scenarios / 43 steps passed**. Command: `mvn -B -pl trust-engine-x509-acceptance-tests -am -Dtest=X509CertificateIssuancePartialScenario -Dsurefire.failIfNoSpecifiedTests=false test`. Log: `/tmp/pki-x509-issuance-pathlength-acceptance-green-20261024.log`; SHA-256: `c9c98457790283495e7facae53fa8b81caa85d4024e971a769ddd5dc6d1db65e`.
- Full reactor: `mvn -B test -DskipITs=false` passed all **23 projects**. X.509 domain reported **293 tests, 0 failures/errors**; `ArchitectureRulesTest` reported **89 tests, 0 failures/errors**. Log: `/tmp/pki-full-maven-issuance-pathlength-typed-rejection-20261024.log`; SHA-256: `303dd6e35f4f07322157280b820ef8ab3396a1ba19f32051ad45e92ad5ca2459`.
- The selected runner is observational partial acceptance only; it does not establish the whole issuance requirement or production API behavior.

## Remaining scope

The domain still contains byte-oriented TBS/signing contracts, signature bytes, and SPKI bytes; `CaHierarchyService` still owns issuance orchestration and placeholder public-key bytes. This slice does not implement verified KMS/ACL-backed signing, durable unique serial allocation, full certificate issuance, or any runtime/API exposure. The approved D-M2-02 redesign and `REQ-X509-CERT-ISSUANCE-010` remain open.
