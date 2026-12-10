# PKI M2 X.509 CA-Hierarchy Domain Repository Contract Removal

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-REMOVE-DOMAIN-REPOSITORY-CONTRACT-20261024-001`

**Status:** Implemented and validated for removal of the CA-hierarchy domain persistence contract; durable CA storage and issuance remain incomplete.
**Date:** 2026-10-24

## Scope and requirement trace

This slice closes the CA-hierarchy persistence-boundary migration for `features/x509/ca-hierarchy.feature`. It affects the existing application-owned entry, projection, and subject-query ports traced to `REQ-X509-CA-HIERARCHY-001` through `-004`, plus cross-certification and renewal lookups traced to `-007` and `-008`. No feature text or requirement status changed; the partial requirements remain partial.

A fresh usage inventory showed that the remaining domain `CaHierarchyRepository` interface was implemented only by the in-memory infrastructure adapter and consumed by the CA-hierarchy Cucumber fixture steps/configuration. Application use cases had already migrated to application-owned reactive ports. The domain interface exposed only `store` and `findByIdentity`; no remaining domain behavior required it.

## RED evidence

Added an ArchUnit rule forbidding the `CaHierarchyRepository` type in the X.509 domain. Before removing the contract, focused architecture verification failed as expected: **89 rules, 1 failure**, identifying the domain persistence interface.

Log: `/tmp/pki-ca-hierarchy-domain-repository-elimination-red-20261024.log`, SHA-256 `bd92f796fae4aefac1f82f1e1941d6a2b11833846bac24304edd06307af9dc5f`.

Pre-change usage inventory: `/tmp/pki-ca-hierarchy-domain-repository-usage-scan-20261024.txt`, SHA-256 `16c70549d4831c5bafa78dc19f367b215684db53ce5785c72eff627bdb151b4b`.

## Changes

- Deleted domain `CaHierarchyRepository`; persistence is no longer represented by a X.509 domain contract.
- Updated `InMemoryCaHierarchyRepository` to implement only application-owned entry persistence, projection, and subject-query ports. Its map operations are private adapter details.
- Removed the redundant domain-repository bean and `@Primary` wiring from `CaHierarchyCucumberConfiguration`.
- Migrated CA-hierarchy Gherkin fixture setup/assertions to `CaHierarchyEntryRepositoryPort`; `.block()` remains in the acceptance step boundary, and fixture reset still uses the in-memory adapter's explicit `clear()` helper.
- Added an architecture rule that prevents reintroducing the domain repository type.

## GREEN evidence

- Focused architecture verification passed **89/89**. Log: `/tmp/pki-ca-hierarchy-domain-repository-elimination-green-20261024.log`, SHA-256 `835e27c07c948a62e54731ca17603cb93cdb15b8844cb3f34d593f46e46a1024`.
- Focused CA-hierarchy Gherkin validation passed **4 scenarios / 35 steps** in the default runner and **4 scenarios / 43 steps** in the partial runner. Partial scenarios remain observational and do not promote requirements. Log: `/tmp/pki-ca-hierarchy-domain-repository-elimination-acceptance-green-20261024.log`, SHA-256 `567043949c04313fa35b1a3234a86d6365e7c0d2b4e3f17a92a5bac3fd51ac66`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; X.509 domain reported 292 tests and architecture verification reported 89/89. Log: `/tmp/pki-full-maven-ca-hierarchy-domain-repository-elimination-20261024.log`, SHA-256 `91f418236bb6041e11c48699e5595a2dd1f782dbe3e2adef4276e711bd369e07`.
- Post-change scan found no exact `CaHierarchyRepository` type reference in X.509 domain, application, infrastructure, or CA-hierarchy acceptance sources. The in-memory adapter implements application ports, and acceptance fixture persistence goes through `CaHierarchyEntryRepositoryPort`. Scan: `/tmp/pki-ca-hierarchy-domain-repository-elimination-source-scan-20261024.txt`, SHA-256 `ca40a77806cb4a70476e2417f665d9fb0b88ea2ad51b0f82142a7abb2c7a8f1b`.
- `git diff --check` and `git diff --cached --check` passed. No changes were staged.

## Remaining boundary and behavior debt

Removing the domain persistence contract does not make the in-memory adapter durable. Root and intermediate CA domain methods still own issuance orchestration and placeholder public-key bytes and depend on DER/signing contracts. Cross-certification still uses placeholder key extraction; renewal does not establish durable replacement of the stored certificate. Real PKI–Key Management ACL binding, verified production signatures, durable CA persistence, and authenticated runtime endpoints remain unresolved. No requirement was promoted by this boundary cleanup.
