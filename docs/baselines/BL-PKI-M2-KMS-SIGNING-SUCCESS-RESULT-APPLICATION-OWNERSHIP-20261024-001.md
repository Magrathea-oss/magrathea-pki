# KMS Signing-Success Result Application Ownership

**Baseline ID:** `BL-PKI-M2-KMS-SIGNING-SUCCESS-RESULT-APPLICATION-OWNERSHIP-20261024-001`

**Status:** Implemented and validated for application ownership of the exact provider signature payload; `REQ-KMS-KEY-AUDIT-002` remains `@partial`.
**Date:** 2026-10-24

## Scope and requirement trace

This slice follows ADR 0011 and the exact signing-result guarantee in `features/kms/key-audit.feature`, especially `REQ-KMS-KEY-AUDIT-002`. The domain retains a sealed semantic outcome union (success, definite failure, outcome uncertain) but no longer owns the provider's DER signature bytes. The application owns the success result and its invalid-provider-result exception; journal adapters continue to encode and decode the same signature bytes. This is a layer-boundary migration, not a claim of new runtime support or requirement completion.

## RED evidence

Added an ArchUnit rule forbidding byte-array fields, constructors, and methods throughout the KMS domain. Before moving the result payload, `ArchitectureRulesTest` failed exactly that rule: **92 tests, 1 failure, 0 errors**. The source violation was `SigningSuccessResult`. Log: `/tmp/pki-kms-success-result-domain-byte-array-architecture-red-20261024.log`; SHA-256: `ad9349181fe609bbdee0984731f282c3cdc92953167c490f77ed46d1a3b3f5d4`.

## Changes

- Added domain `SigningSuccessPayload`, a non-sealed success-category marker permitted by the sealed `SigningTerminalResult` union. It carries no signature bytes; the domain still closes terminal outcomes to success, failure, or uncertainty.
- Moved `SigningSuccessResult` and `InvalidSigningProviderResultException` into `trust-engine-kms-application`. Defensive input/output copies, byte-content equality/hash semantics, the success outcome, and the typed invalid-result code/message are preserved.
- Updated audited-signing use cases and restricted-local/event-sourced journal adapters to use the application result while retaining the domain semantic marker. Unsupported implementations of the open success marker fail closed at serialization boundaries.
- Removed the domain JavaSpec subject for the application payload and retained the domain JavaSpec for the closed semantic outcome union. Added a requirement-tagged Cucumber scenario that verifies defensive copies, equality/hash behavior, and null-result rejection.
- Added a KMS-domain-wide architecture rule rejecting raw byte-array contracts.

## Verification

- Pre-move behavior baseline after adding the Gherkin scenario: **55 scenarios / 808 steps passed**. Log: `/tmp/pki-kms-success-result-boundary-acceptance-baseline-20261024.log`; SHA-256: `6bed4cf74caa3b78795dad9197e16f8df0cbc395fee2212df44c63cbf41ab005`.
- KMS domain clean test: **64 tests passed, 0 failures/errors**; `SigningTerminalResultSpec` passed. Log: `/tmp/pki-kms-success-result-domain-green-20261024.log`; SHA-256: `9b99da5d1d8d7736154b9d93efa848c2b91885d3ac3b99944ee7453b1b53443d`.
- Architecture GREEN: **92/92 tests passed**. Log: `/tmp/pki-kms-success-result-domain-byte-array-architecture-green-20261024.log`; SHA-256: `cd5e8036032b0999c87ceddc409c1dd7869d7b050675db0b0da2f7afd7c89bbd`.
- Focused key-audit Gherkin after the migration: **55 scenarios / 808 steps passed**. Log: `/tmp/pki-kms-success-result-boundary-acceptance-green-20261024.log`; SHA-256: `bebd373e62eca54607f5f0281eadc63f67def5e3927e67936917c1a2bd6f28e7`.
- Focused key-audit `partial-acceptance` profile: **50 passed, 2 undefined** scenarios (784 steps: 746 passed, 36 skipped, 2 undefined). The new signature-copy scenario passes; the undefined scenarios concern existing process-lock and initial-request-time coverage. This is observational evidence, not a green aggregate acceptance gate; D-019 remains unresolved. Log: `/tmp/pki-kms-success-result-partial-acceptance-20261024.log`; SHA-256: `6ae360a2c0888ef6585bab3e7b27a33444cfa0a124513f31ebfc58215ce3b658`.
- Partial-runner generator verification: **23 current runners, 0 stale or missing, 0 written**. Log: `/tmp/pki-partial-runner-verify-20261024-kms-success-result.log`; SHA-256: `f3ab24e63cf105b8b1b48ad566b3294d3ac82a7088150bd1fe9a378a93a48f6d`.
- Fresh full `mvn -B test -DskipITs=false`: all **23 reactor projects passed**, KMS domain 64/64, key-audit 55/808, and architecture 92/92. Log: `/tmp/pki-full-maven-kms-success-result-application-ownership-20261024.log`; SHA-256: `ec94cce378ca84ec970db2325f3d439542a77f3d0bcd601ba1afd02b5f266c6d`.
- Fresh requirement execution matrix: 21 feature files, 194 unique IDs, 242 scenario definitions, 507 expanded cases, 245 requirement-scenario mappings, and 513 requirement-case mappings. Six existing `@implemented-and-validated` declarations still lack executed evidence; no runner is dormant. Output: `/tmp/pki-requirement-matrix-20261024-kms-success-result-application-ownership.txt`; SHA-256: `f5957203e36850a643a729a2d7c614f279cb959c0e9d7d80ebc3718fdf47da55`.

No requirement status changed or was promoted. `REQ-KMS-KEY-AUDIT-002` remains `@partial`; passing selected scenarios and the full reactor do not establish deployed/runtime support.

## Remaining domain-purity scope

The KMS domain now has no raw `byte[]` source contract under the architecture rule, but manually encoded signing-journal formats and D-008 serialization-delegation debt remain. X.509 issuance still has byte-oriented TBS/signing contracts, domain-owned issuance orchestration, and placeholder public-key bytes. Runtime authentication/authorization and secure API exposure also remain outside this slice.
