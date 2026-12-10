# PKI M2 X.509 CA-Hierarchy Root Persistence Application Boundary

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-ROOT-PERSISTENCE-APPLICATION-BOUNDARY-20261021-001`

**Status:** Implemented and validated for the root-creation persistence boundary only; root issuance remains partial and uses in-memory storage in acceptance.
**Date:** 2026-10-21

## Scope and requirement trace

This boundary slice traces to `features/x509/ca-hierarchy.feature`, scenario **“Create a root CA with self-signed certificate and key pair”** (`REQ-X509-CA-HIERARCHY-001`). Gherkin text and status tags were not changed. The requirement remains `@partial`; the acceptance fixtures and placeholder public-key/signing path do not establish production CA issuance.

Previously, `CaHierarchyService.createRootCa` accepted the domain `CaHierarchyRepository` and stored the new `CaEntry`; `CreateRootCaUseCase` then synchronously read the entry back. The domain method now returns the created entry without a persistence dependency. The application use case owns persistence orchestration through application-owned `CaHierarchyEntryRepositoryPort` (`Mono<Void>` save and `Mono<CaEntry>` lookup) and exposes `CreateRootCaPort` as a reactive inbound contract. The use case preserves the read-back check and the existing `ROOT_CA_NOT_STORED` failure. `InMemoryCaHierarchyRepository` implements the new application port for acceptance while retaining its legacy domain repository methods for the other CA-management operations not migrated in this slice. Cucumber blocks only at its test assertion boundary.

The root command was separated from `CaHierarchyManagementPort`; root-specific unsupported-operation methods were removed from the other use cases. This slice does **not** remove `CaHierarchyRepository` from intermediate creation, cross-certification, or renewal, and does not remove `TbsDerEncoder`, `SigningService`, SPKI bytes, signature bytes, placeholder public-key material, or issuance orchestration from the domain.

## RED evidence

Added architecture guards for application-owned reactive root persistence, the reactive root inbound port, and the absence of a repository dependency from root creation. Before production changes, the focused architecture run failed as expected: **79 rules, 3 failures** (root domain method accepted `CaHierarchyRepository`; the application use case depended directly on it; and it did not use the application reactive ports).

Captured log: `/tmp/pki-ca-hierarchy-root-persistence-architecture-red.log`, SHA-256 `756ab804b2b6884df407a30782001e5c5e4f5d69f60180d8968d4ccb0abeaca6`.

Pre-change behavior baselines also passed: the focused root JavaSpec example was **1/1** (report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-root-persistence-baseline.json`, SHA-256 `44f024787c1ee19a4c6b4a56e6c7c540adf366f51b6f8275c7443ffe8d2ceb82`), and the CA hierarchy partial runner reported **4 scenarios / 43 steps** (log `/tmp/pki-ca-hierarchy-root-persistence-acceptance-baseline.log`, SHA-256 `0989b868dbf03594ebc84216ef0ef8e5607440ee73cfd07cf556c71aea0de563`). That runner is observational because the selected scenarios are `@partial`.

## Changes

- Added application `CreateRootCaPort` returning `Mono<CreateRootCaResult>`.
- Added application `CaHierarchyEntryRepositoryPort` with reactive save and identity lookup.
- Changed `CaHierarchyService.createRootCa` to return the semantic `CaEntry` instead of storing it.
- Reworked `CreateRootCaUseCase` to create, persist, read back, and map the existing result/error semantics in a reactive chain.
- Implemented the application persistence port in `InMemoryCaHierarchyRepository` without removing its remaining legacy domain-repository operations.
- Removed root creation from the shared management port and removed root-specific unsupported-operation stubs from sibling use cases.
- Updated the Cucumber wiring and assertion-boundary step to use the reactive inbound port.
- Updated the root JavaSpec example to verify the returned root entry and exact validity interval.
- Added architecture guards for the new ownership and cardinality boundaries.

## GREEN evidence

- Focused root JavaSpec example passed **1/1**; the complete `CaHierarchyService` specification passed **7/7**, with no failed, broken, skipped, or pending examples. Reports: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-root-persistence-green.json` (SHA-256 `7ff97a45ba655ad717e472b20b0e8766d9d65e494accb8fe0cdadc0cd3f5266c`) and `trust-engine-x509-domain/target/javaspec/ca-hierarchy-root-persistence-subject-green.json` (SHA-256 `42925240cab925e91084e5cdcfc9114b6d1e880c5d1943755e374bb416ecff1f`).
- Focused architecture verification passed **80 rules**, 0 failures/errors. Captured log: `/tmp/pki-ca-hierarchy-root-persistence-architecture-green.log`, SHA-256 `ef0056b350a956c9591312deded2f05f5924ac139767998a1724e14fe56f5c18`.
- The default CA hierarchy Cucumber runner passed **4 scenarios / 35 steps**. Captured log: `/tmp/pki-ca-hierarchy-root-persistence-acceptance-default-green.log`, SHA-256 `6ada9042120ed2a1b4597eeacdc13575c349fbb992a69ff46fa48e9a8f8214a3`.
- The CA hierarchy partial runner passed **4 scenarios / 43 steps** before and after the change. This remains observational evidence only; it is not a requirement-promotion signal. Post-change log: `/tmp/pki-ca-hierarchy-root-persistence-acceptance-green.log`, SHA-256 `23023ae194bfc04d0c7473d18722cac56a981765cdd6e3749395f08f79992ecc`.
- `mvn -B -pl trust-engine-x509-domain -am test` passed **302 tests**, 0 failures/errors/skips. Captured log: `/tmp/pki-ca-hierarchy-root-persistence-domain-green.log`, SHA-256 `dbc7bcab90c370c6c5bd42d966b76b028f1eefd0ef2209cd77e531492684d3b3`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; X.509 domain reported 302 tests and `ArchitectureRulesTest` passed 80/80. Captured log: `/tmp/pki-full-maven-ca-hierarchy-root-persistence-20261021.log`, SHA-256 `5c1e2348cb19cef6064be4c7617ba32d80bcdc420277c1ed4efb85effa74f51d`.
- `git diff --check` and `git diff --cached --check` passed after implementation.

## Remaining boundary and behavior debt

Only root-creation persistence moved in this slice. The same domain repository remains in the other CA management paths; `CaHierarchyService` still performs issuance orchestration, calls domain-owned encoding/signing contracts, and fabricates public-key bytes. Acceptance storage is in-memory and there is no runtime route or production KMS/ACL binding. Keep `REQ-X509-CA-HIERARCHY-001` partial and do not infer cryptographic, persistence, or deployed behavior from these tests.
