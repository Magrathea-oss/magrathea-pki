# PKI M2 X.509 CA-Hierarchy Domain Repository Stub Cleanup

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-DOMAIN-REPOSITORY-STUB-CLEANUP-20261024-001`

**Status:** Implemented and validated for removal of unused domain repository checks only; cross-certification and renewal remain partial.
**Date:** 2026-10-24

## Scope and requirement trace

This cleanup concerns the CA-hierarchy domain service and the application-owned cross-certification and renewal use cases traced to `features/x509/ca-hierarchy.feature` (`REQ-X509-CA-HIERARCHY-007` and `-008`). No Gherkin text or status tag was changed; both requirements remain `@partial`.

`CaHierarchyService.crossCertify` and `.renewCaCertificate` were misleading domain operations: they accepted `CaHierarchyRepository`, performed existence checks only, and contained explicit comments that certificate issuance or renewal was left as a “full implementation”. They were not called by application or acceptance production code. The application already had its own `CrossCertifyUseCase` and `RenewCaCertificateUseCase`, validated through the Gherkin runner. The two obsolete domain request records duplicated application commands and had no production consumers. A repository-wide usage scan before removal established that references to these domain-only request types and methods were confined to `CaHierarchyService` and their JavaSpec specifications.

## RED evidence

Added an ArchUnit guard requiring `CaHierarchyService` not to depend on `CaHierarchyRepository`. Before production cleanup, focused architecture verification failed as expected: **84 rules, 1 failed rule**, with five reported violations identifying the repository-typed method parameters and repository calls in the two unused domain methods.

Log: `/tmp/pki-ca-hierarchy-service-repository-red-20261024.log`, SHA-256 `1ea5298540eff13e5642b06aacfde5c12b02af611c3866985fcc1ae1be3fe386`.

Pre-change source-usage inventory: `/tmp/pki-ca-hierarchy-service-repository-usage-scan-20261024.txt`, SHA-256 `ed073d5c24de887b23e6f98f9958e2fdb5ac0667bc43321cc5d86186afb67e1c`.

## Changes

- Removed the unused, persistence-dependent `CaHierarchyService.crossCertify` and `.renewCaCertificate` methods. The service no longer references `CaHierarchyRepository`.
- Removed unreferenced domain `CrossCertificationRequest` and `CaCertificateRenewalRequest`; the application already owns the corresponding use-case commands.
- Removed the JavaSpec examples that exercised the placeholder domain methods and the specifications for the orphaned domain request records. Application use-case Gherkin scenarios remain intact.
- Corrected `CrossCertifyUseCase` and `RenewCaCertificateUseCase` Javadocs, which incorrectly claimed delegation to `CaHierarchyService`.
- Added `x509_ca_hierarchy_domain_service_does_not_depend_on_repository` as a regression guard.

## GREEN evidence

- Focused `CaHierarchyService` JavaSpec passed **5/5**; the two removed examples only exercised the unused existence-check stubs. Report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-repository-boundary-green.json`, SHA-256 `3e435f369dbca77c67ff3f3ca8ece237421ab60a5c8031e33227d7a9223773ef`.
- Focused architecture verification passed **84/84**. Log: `/tmp/pki-ca-hierarchy-service-repository-green-20261024.log`, SHA-256 `5ebc28404ef8be3a96b63d604a2c5f84d5d96e938177595f713a458fea7e2a1a`.
- X.509 domain plus required modules passed **292 tests**, 0 failures/errors/skips. The total is ten lower because the two placeholder service examples and the two now-orphaned request specifications were removed. Log: `/tmp/pki-ca-hierarchy-service-repository-domain-green-20261024.log`, SHA-256 `9eba4e89084d58d1aae95468363f72b4bd4978278b36ab8985d89c898d28f8a0`.
- Focused CA-hierarchy acceptance passed **4 scenarios / 35 steps** in the default runner and **4 scenarios / 43 steps** in the partial runner. The partial scenarios are observational and do not promote either requirement. Log: `/tmp/pki-ca-hierarchy-service-repository-acceptance-green-20261024.log`, SHA-256 `626c3b7c844b1895d89ef1bd661ed722cc84301d428c918678265548846625ca`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; the X.509 domain reported 292 tests and architecture verification reported 84/84. Log: `/tmp/pki-full-maven-ca-hierarchy-service-repository-20261024.log`, SHA-256 `94968f4a7f5d66e46085bf2099994c48b8949c52a58f2a69a109b86428eda0a3`.
- Post-change source scan finds neither removed request type nor removed domain methods and no `CaHierarchyRepository` reference in `CaHierarchyService`. Scan: `/tmp/pki-ca-hierarchy-service-repository-source-scan-green-20261024.txt`, SHA-256 `470285e7d912712a98c720f50883649c0a10f0d926bee75475c8b3c8e41ec7fe`.
- `git diff --check` and `git diff --cached --check` passed. No changes were staged.

## Remaining boundary and behavior debt

This is dead-stub removal, not implementation of cross-certification or renewal. Their application use cases still directly depend on the domain `CaHierarchyRepository`, synchronously read persistence, and contain placeholder certificate-key extraction or renewal behavior. They require separate requirement-traced migration and real issuance work. `CaHierarchyService` still owns root/intermediate issuance orchestration, placeholder public-key bytes, DER/signing dependencies, and other unresolved D-M2-02 debt. Neither `REQ-X509-CA-HIERARCHY-007` nor `-008` is promoted by these tests.
