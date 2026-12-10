# PKI M2 X.509 CA-Hierarchy Intermediate Persistence Application Boundary

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-INTERMEDIATE-PERSISTENCE-APPLICATION-BOUNDARY-20261024-001`

**Status:** Implemented and validated for intermediate-CA persistence ownership only; CA issuance remains partial.
**Date:** 2026-10-24

## Scope and requirement trace

This slice traces to `features/x509/ca-hierarchy.feature`, scenario **“Create an intermediate CA under a root CA”** (`REQ-X509-CA-HIERARCHY-002`) and the typed rejection paths for `REQ-X509-CA-HIERARCHY-005` and `-006`. The Gherkin text and status tags were not changed; `REQ-X509-CA-HIERARCHY-002` remains `@partial`.

Previously `CaHierarchyService.createIntermediateCa` looked up and stored entries through domain `CaHierarchyRepository`, returned `null` on success, and the application use case synchronously read the new entry back. The domain service now receives `Optional<CaEntry>`, retains parent-CA and validity decisions, and returns `IntermediateCaCreationDecision.Created` or `.Rejected`; it no longer accepts a repository or persists. `CreateIntermediateCaUseCase` now exposes reactive `CreateIntermediateCaPort`, loads the parent through application-owned `CaHierarchyEntryRepositoryPort`, delegates the semantic decision, saves accepted entries, and reloads the result. Missing parents continue to map to the existing `ParentIsNotCa` error; successful storage is still verified by read-back.

The oversized shared `CaHierarchyManagementPort` was removed after all references were eliminated. Root and intermediate creation, listing, subject lookup, cross-certification, and renewal now have dedicated inbound port types. The shared-port implementation stubs were removed; `CrossCertifyPort` and `RenewCaCertificatePort` now represent their respective existing use cases. Their synchronous domain-repository interactions are **not** migrated by this slice.

## RED evidence

Added architecture guards for the domain service's intermediate-creation persistence boundary and for reactive, application-owned inbound/persistence ports. Before production changes, the focused architecture run failed as expected: **83 rules, 3 failures**. The failures identified the domain repository parameter, the use case's missing reactive application boundary, and the use case's direct `CaHierarchyRepository` dependency.

Captured log: `/tmp/pki-ca-hierarchy-intermediate-persistence-architecture-red-20261024.log`, SHA-256 `c7678aebe9e26710b596248ce336fdcd49b033b8f6022617fbe44a1b126f7103`.

Pre-change behavior baselines: the focused `CaHierarchyService` JavaSpec example passed **1/1** (report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-intermediate-persistence-baseline.json`, SHA-256 `d8b9a27f67afc38b4798d722c30381addea297515cf77189fee5974c54fb7883`); the CA hierarchy partial runner passed **4 scenarios / 43 steps** (log `/tmp/pki-ca-hierarchy-intermediate-persistence-acceptance-baseline-20261024.log`, SHA-256 `bb6626cc227abb8637d6f44f99132c9506b0a1a9719531f4967320c3aa9e692d`). The partial runner is observational because its scenarios are tagged `@partial`.

## Changes

- Added domain `IntermediateCaCreationDecision` with non-null `Created(CaEntry)` and `Rejected(CaHierarchyError)` variants.
- Removed persistence and the null-success sentinel from `CaHierarchyService.createIntermediateCa`; it accepts the parent entry as a domain fact and returns a typed decision.
- Added reactive application `CreateIntermediateCaPort`; rewrote `CreateIntermediateCaUseCase` to load, decide, persist, and read back through `CaHierarchyEntryRepositoryPort` and no longer depend on `CaHierarchyRepository`.
- Updated Cucumber wiring and assertion-boundary steps to consume the reactive port; `.block()` remains confined to acceptance assertions.
- Split cross-certification and renewal into dedicated application ports, removed the unused shared management port, and removed sibling `UnsupportedOperationException` stubs.
- Updated `CaHierarchyServiceSpec` to assert returned intermediate entries and preserve parent-CA and parent-validity rejection behavior without repository doubles.
- Added architecture guards for the new intermediate-creation boundaries.

## GREEN evidence

- The complete `CaHierarchyService` JavaSpec passed **7/7**, with no failed, broken, skipped, or pending examples. Report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-intermediate-persistence-green.json`, SHA-256 `c38c60d3454659989544646380dccb26864b6da192b8927961f9bc13d466a30f`.
- `mvn -B -pl trust-engine-x509-domain -am test` passed **302 tests**, 0 failures/errors/skips. Log: `/tmp/pki-ca-hierarchy-intermediate-persistence-domain-green-20261024.log`, SHA-256 `2c6e01a7348b6052bcdf5c85217c2580a9607c5df5973f9adc8e45c8c4cb86f1`.
- The CA hierarchy partial runner passed **4 scenarios / 43 steps** after the change. This remains observational and does not promote `REQ-X509-CA-HIERARCHY-002`. Log: `/tmp/pki-ca-hierarchy-intermediate-persistence-acceptance-green-20261024.log`, SHA-256 `24f2b34b395b2f954abb84791e5e4611b34449ad3c3c63610f1df1cc0c5efd18`.
- The default CA hierarchy runner passed **4 scenarios / 35 steps**. Log: `/tmp/pki-ca-hierarchy-intermediate-persistence-default-acceptance-green-20261024.log`, SHA-256 `f57c1af82aa9818b0c3ad97e22186dc96738e907c28ac7fdfe9f17377aa4f0ef`.
- Focused architecture verification passed **83/83**. Log: `/tmp/pki-ca-hierarchy-intermediate-persistence-architecture-green-20261024.log`, SHA-256 `1b9af7c12c996334f74f92dad2bc9862d31597edbc24349d937b6290b7d00f64`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; X.509 domain passed 302 tests and `ArchitectureRulesTest` passed 83/83. Log: `/tmp/pki-full-maven-ca-hierarchy-intermediate-persistence-20261024.log`, SHA-256 `a3d36bd38a8c538ae2f4872ccf7a83ad8a5cfcd2c1b360bbdd3ceeb09ac10f05`.
- The focused source scan confirms `CreateIntermediateCaUseCase` uses `CaHierarchyEntryRepositoryPort`/`Mono` and has no `CaHierarchyRepository` reference; remaining domain repository references in `CaHierarchyService` belong to cross-certification and renewal. Scan: `/tmp/pki-ca-hierarchy-intermediate-persistence-source-scan-20261024.txt`, SHA-256 `862155a2acb37074161cd3065862302e122277434e831e8c42b4c5e96068f4b6`.
- `git diff --check` and `git diff --cached --check` passed. No changes were staged.

## Remaining boundary and behavior debt

This slice moves only intermediate-CA persistence ownership. `CaHierarchyService` still fabricates placeholder public-key bytes and depends on domain `TbsDerEncoder`/`SigningService`; issuance bytes/signatures and the real PKI–Key Management ACL remain unresolved under D-M2-02. Cross-certification and renewal still use the domain repository and contain placeholder issuance behavior. Persistence is in-memory in acceptance; no durable CA repository or runtime endpoint is established. Do not infer complete CA issuance, verified signatures, durable storage, or requirement promotion from these results.
