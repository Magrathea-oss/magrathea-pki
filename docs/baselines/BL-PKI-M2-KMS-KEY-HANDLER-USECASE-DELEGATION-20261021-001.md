# KMS Handler Delegation to Lifecycle Use Case — 2026-10-21

## Scope and decision

`KmsKeyHandler` no longer depends directly on `RecoverableKeyCustodyPort` or `RecoveredCustodiedKey`. Its `GET /api/kms/keys` and `GET /api/kms/keys/{keyId}` paths delegate to the existing application-owned `KeyClientAccessUseCase` (`listKeys()` and `readMetadata(...)`). HATEOAS response mapping remains in the inbound adapter. This removes the direct custody-port bypass identified by ADR 0014 and applies the existing lifecycle eligibility gate before returning list/read projections.

The handler receives both `KeyClientAccessUseCase` and `KeyHandleAdmissionPort`. No route or handler bean was wired or exposed; runtime APIs remain deferred pending trusted authentication and authorization. The application use case behavior and the KMS handler change introduce no requirement-status change.

## Requirement trace and evidence

The use-case behavior traces to `REQ-KMS-KEY-LIFECYCLE-004` (ordinary key listing) and `REQ-KMS-KEY-LIFECYCLE-005` (metadata read), both still declared `@implemented-and-validated`. Existing Gherkin scenarios are reused; no feature text was duplicated.

- **Baseline Gherkin:** `KmsListKeysCucumberTest` passed 1 scenario/11 steps and `KmsReadKeyMetadataCucumberTest` passed 1 scenario/10 steps before the refactor. Log: `/tmp/pki-kms-key-access-usecase-baseline.log`, SHA-256 `a0de02e12c094b955a013c483e68626389f9b778fee027dbb502f35dd1ea6eb6`.
- **RED architecture guard:** `kms_handler_delegates_custody_reads_to_application_use_case` failed with nine direct dependencies/usages in `KmsKeyHandler`, including `recoverAllCommitted()` and `recoverCommitted(...)`. Log: `/tmp/pki-kms-key-access-usecase-architecture-red.log`, SHA-256 `3f606df6f3e1d10a547e9e01a3c957d6a0804f241bc9588373a74a95e18b358e`.
- **GREEN architecture:** `ArchitectureRulesTest` passed 32/32. Log: `/tmp/pki-kms-key-access-usecase-architecture-green.log`, SHA-256 `094986e46f1275f0ab2fb6692200ebf0cdcf88455fdbe79153a79e65e4091079`.
- **Focused Gherkin after change:** list 1 scenario/11 steps and metadata read 1 scenario/10 steps passed. Log: `/tmp/pki-kms-key-access-usecase-cucumber-green.log`, SHA-256 `04f3ab580171193fb234112d0b2cd4023a59ab0fd12dad704e143a249458681e`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects. Log: `/tmp/pki-full-maven-20261021-kms-key-handler-usecase-delegation.log`, SHA-256 `86daa03ddff5c0847d8d5929e137f298a6a6af602d69ce66b17e22c4181f247c`.
- **Partial profile:** completed with 119 passed, 389 undefined, 16 errors, no failed examples, and 536 filtered. It remains an observational, non-green gate and does not promote status. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-key-handler-usecase-delegation.log`, SHA-256 `b5093967ca939ce195c073ee46a5fe5074d9475cfb6cb937e0262e8f8a8583e8`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-key-handler-usecase-delegation.log`, SHA-256 `1cfba93b81e99db983f94044161dc3b8c87889a4b8c429b83aaaa30e9fc1b815`.

The Cucumber scenarios exercise `KeyClientAccessUseCase`, not the deferred HTTP runtime. The new architecture rule and source scan prove the handler no longer imports or calls the direct custody boundary; no deployed/API behavior is claimed. The 22 partial runners verify current with no stale or missing files (log `/tmp/pki-partial-runner-verify-kms-key-handler-usecase-delegation.log`, SHA-256 `b0356696e34a395ed7fd402b9bffe5f7ebf0e2ceac9c3bac062c6f1540c03bd1`); the matrix remains 20 features/194 unique requirements/209 definitions/468 cases (log `/tmp/pki-requirement-matrix-kms-key-handler-usecase-delegation.txt`, SHA-256 `249adf96bcb10fe03bf84a101fcf76ed9f360cb7ecb19f0a686f8ba7b05b7cb6`). `git diff --check` and receipt whitespace checks passed.
