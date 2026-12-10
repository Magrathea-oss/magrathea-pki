# PKI M2 X.509 CA-Hierarchy Explicit-Time Boundary

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-EXPLICIT-TIME-BOUNDARY-20261020-001`

**Status:** Implemented and validated for wall-clock input ownership only; CA issuance behavior remains incomplete.
**Date:** 2026-10-20

## Scope and requirement trace

This behavior-preserving boundary slice traces to `features/x509/ca-hierarchy.feature`: `REQ-X509-CA-HIERARCHY-001` and `-002` specify CA certificate validity periods, and `-006` specifies rejection of an expired parent certificate. No Gherkin text or status tag changed. Requirements `001` and `002` remain `@partial`; `006` remains `@implemented-and-validated` under its current acceptance scope.

The CA hierarchy policy now receives an explicit `Instant now` for root creation and intermediate creation. `CreateRootCaUseCase` and `CreateIntermediateCaUseCase` obtain the current instant at the application boundary and pass it to `CaHierarchyService`. Domain validity calculations and parent-certificate checks use this supplied instant. Null instants fail explicitly. The selected fixed-time JavaSpec examples assert exact `notBefore` and `notAfter` values for roots and intermediates.

This slice does **not** make `CaHierarchyService` an acceptable domain service or claim CA issuance completeness. It still coordinates issuance, signing, encoding, and repository operations and still fabricates public-key bytes. The unresolved behavior and required remediation remain recorded in `BL-PKI-M2-X509-CA-HIERARCHY-FAKE-BEHAVIOR-STOP-20261020-001.md`; no fake cryptographic or persistence behavior was promoted.

## RED evidence

The architecture rule `x509_ca_hierarchy_domain_does_not_read_wall_clock` was run before the production change and failed on `CaHierarchyService` calling `Instant.now()`. Captured log: `/tmp/pki-ca-hierarchy-domain-time-red.log`, SHA-256 `3772ca88a03af009a3b9c11154315eb763b8ae6a3a36f0f7b7961ab4b84eaf41`.

## Changes

- Added `Instant now` to the root and intermediate CA service operations; removed their direct `Instant.now()` calls.
- Moved current-time acquisition to the application use cases that invoke those operations.
- Added deterministic fixed-time assertions for the generated root and intermediate validity windows; updated all direct JavaSpec calls to provide an explicit time.
- Added the architecture guard requiring the CA hierarchy policy to consume supplied time rather than read the system clock.
- No certificate/public-key construction, signing, encoding, repository semantics, cross-certification, renewal behavior, Gherkin text, or requirement status was changed.

## GREEN evidence

- Focused JavaSpec found `CaHierarchyServiceSpec` and passed **9/9 examples**, with no failed/broken/skipped examples. Report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-explicit-time-final.json`, SHA-256 `cc39f25908aa3273d230682a3e0a63f4be73560a2470997ae209584f85e218d0`; generation report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-explicit-time-generation.json`, SHA-256 `5c10dd2c75de5fcb8fef210118cdac1916c5d11988a80560ffbbf7e5c1d45fea`, outcome `NO_CHANGES`, no pending stubs.
- `mvn -B -pl trust-engine-x509-domain test` passed **305 tests**, 0 failures/errors. Surefire report: `trust-engine-x509-domain/target/surefire-reports/spec.com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyServiceSpec.txt`, SHA-256 `b9c8131ccb4a36d6351329e1236b989fb47f47e7659d9ad16e36413ed5765cdc`.
- Architecture verification passed **23 tests, 0 failures/errors**. Surefire report: `trust-engine-architecture-tests/target/surefire-reports/com.magrathea.trustengine.architecture.ArchitectureRulesTest.txt`, SHA-256 `76c876fe70f6d6e5fd583283d68b8e9466e12d4271f28682da0dc6b3a73fb38e`.
- Focused default CA Cucumber runner passed **4 scenarios / 35 steps**. Report XML SHA-256 `ef44c89f05630a0c774521d2634aaeafea9b9391a762340a8dad3a52df1e2872`.
- Focused partial CA runner passed **4 scenarios / 43 steps**. This remains test-double-backed observation only; it is not evidence of real key binding, verified signatures, or persistent renewal. Report XML SHA-256 `ad8c337c4428759cc2cf47e2896fd00b87929a44d25da37d4ac4544aeba5b3af`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**. It reports 63 KMS-domain tests, 305 X.509-domain tests, 23 architecture tests, and the default CA runner at 4/4 scenarios / 35/35 steps. Captured log: `/tmp/pki-full-maven-20261020-final-domain-time.log`, SHA-256 `278e9d8681d524d3a40204e7b42abd3cad676a772b5c7b88cb47ab749e6f46af`.
- `git diff --check` passed after the full-reactor validation.

## Remaining boundary and behavior debt

The CA service still mixes domain decisions with application orchestration, external repository calls, cryptographic signing, and certificate encoding. The all-zero EC public-key placeholder remains a stop condition. Keep `REQ-X509-CA-HIERARCHY-001`, `-002`, `-007`, and `-008` partial until real KMS key/public-key binding, verified signatures, and persistent renewal semantics pass their requirement-level tests. This time-injection change does not close CA hierarchy domain-purity debt.
