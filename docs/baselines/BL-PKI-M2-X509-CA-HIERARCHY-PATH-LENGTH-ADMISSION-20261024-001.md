# PKI M2 X.509 CA-Hierarchy Path-Length Admission

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-PATH-LENGTH-ADMISSION-20261024-001`

**Status:** Implemented and validated for domain rejection of an intermediate CA whose requested path length exceeds its issuer certificate constraint; CA-hierarchy requirements remain partial.
**Date:** 2026-10-24

## Scope and requirement trace

This behavior slice traces to `features/x509/ca-hierarchy.feature`, `@req-x509-ca-hierarchy-002`. The feature's valid example issues a path-length-1 intermediate CA below a path-length-2 root; this slice also verifies the implied boundary by rejecting path-length 1 below path-length 0. The Gherkin scenario and its current `@partial` status were not changed by this slice. No requirement was promoted.

The domain classification is limited to the existing domain service and typed domain decision: `CaHierarchyService` applies the CA-hierarchy rule, `IssuanceService.pathLengthViolation` supplies the shared pure comparison, and `CaHierarchyError.PathLengthExceeded` reports the rejection. No persistence, protocol encoding, or provider integration was added.

## RED evidence

The new JavaSpec example failed before the production change: the expected `IntermediateCaCreationDecision.Rejected` assertion evaluated false for an intermediate profile with `pathLength=1` under a parent certificate with `pathLength=0`.

Focused report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-pathlen-red.json`  
SHA-256: `2863e7b21e6e7701c6f03b37a85b8560fa1e06902966147035e5abed78cd4ef7`

## Changes

- Added typed `CaHierarchyError.PathLengthExceeded` containing the parent identity, requested path length, and maximum path length.
- `CaHierarchyService.createIntermediateCa` now compares the requested profile constraint with the loaded parent certificate constraint and returns the typed rejection before issuance.
- The valid issuance path now passes the actual parent certificate constraints to `IssuanceService`, rather than comparing the profile against itself.
- Centralized the pure path-length comparison in `IssuanceService.pathLengthViolation`, which is also used by direct intermediate issuance.
- Added a JavaSpec example with an explicit trace comment to `REQ-X509-CA-HIERARCHY-002`, asserting the rejection type and boundary values.

## GREEN evidence

- Focused JavaSpec: **1/1 passed**. Report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-pathlen-final.json`; SHA-256 `63ff18ccad361a0d53b31e84b0dff66f659124bdabdc0847fc209720d75044bf`.
- Complete `CaHierarchyService` and `IssuanceService` JavaSpecs: **26/26 passed**. Report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-pathlen-specifications-final.json`; SHA-256 `4979c19830e0000b023d1135a305dd8696c0f221c00a8853e80b39561b596749`.
- X.509 domain module: `mvn -B -pl trust-engine-x509-domain test` passed **293 tests, 0 failures, 0 errors, 0 skipped**.
- Architecture and focused partial CA-hierarchy runner passed: **89/89 architecture rules; 4 scenarios / 43 steps**. The partial runner is observational; it does not establish requirement completion. Log `/tmp/pi-bash-9ac41d5bc0b485fd.log`; SHA-256 `2c06000d8d8f9035d6aa2cf1c3a0090a17c626ad1cc202caf6d225d54a3fcc09`.
- Full reactor `mvn -B test -DskipITs=false` passed all **23 projects**. Log `/tmp/pi-bash-cfeca19e5b540607.log`; SHA-256 `b9a3c4dba9abb2264bff0be75eb11c71146de5ec22e1001898dd98e8e2a64228`.
- `git diff --check` and `git diff --cached --check` passed.

## Remaining scope

This slice enforces the path-length admission rule only. It does not establish real public-key extraction, verified KMS-backed issuance signatures, durable CA persistence, correct renewal replacement, authenticated runtime endpoints, or completion of `REQ-X509-CA-HIERARCHY-002`. The current domain still contains byte-oriented TBS/signing contracts and placeholder public-key bytes; those remain separate roadmap work.
