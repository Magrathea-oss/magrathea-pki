# PKI M2 X.509 CA-Hierarchy Subject Query Application Boundary

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-SUBJECT-QUERY-APPLICATION-BOUNDARY-20261021-001`

**Status:** Implemented and validated for subject-query ownership and reactive cardinality only; CA issuance and durable storage remain incomplete.
**Date:** 2026-10-21

## Scope and requirement trace

This behavior-preserving boundary slice traces to `features/x509/ca-hierarchy.feature`, scenario **“Get CA by subject DN”** (`REQ-X509-CA-HIERARCHY-004`). The feature text and status tags were not changed. No requirement was promoted.

Before this slice, `FindCaUseCase` depended directly on domain `CaHierarchyRepository` and delegated lookup to `CaHierarchyService.findCaBySubject`; the domain repository exposed `findAll()` for that query. The application now owns `CaEntryBySubjectQueryPort` (`Mono<CaEntry>`), `FindCaUseCase` maps zero-or-one results to the existing `FindCaResult`, and the in-memory infrastructure adapter performs the subject lookup in insertion order. The inbound `CaHierarchyQueryPort` is reactive. The domain service no longer performs subject lookup, and `CaHierarchyRepository` no longer exposes `findAll()` or hierarchy projection reads. Acceptance glue blocks only at the test assertion boundary.

This does not establish production persistence, a runtime route, trusted authentication/authorization, or complete CA issuance. The in-memory adapter remains test/development storage. `CaHierarchyRepository` still owns synchronous `store` and identity lookup operations used by CA management; those are outstanding boundary work.

## RED evidence

Added architecture guards requiring the subject query to use application-owned reactive ports, forbidding `FindCaUseCase` dependencies on the domain repository/service, and forbidding read-query methods on the domain repository. Before production changes, the focused architecture run failed as expected: **74 rules, 3 failures** (domain `findAll()`, direct `CaHierarchyRepository` dependency, and call to `CaHierarchyService`).

Captured log: `/tmp/pki-ca-hierarchy-find-query-architecture-red.log`, SHA-256 `dad1526602c55f4ee4ac63438fc3ec4d4ef3c607db1428f48d9b30a6293f2839`.

## Changes

- Added application-owned `CaEntryBySubjectQueryPort.findBySubject(String)` with `Mono<CaEntry>` cardinality.
- Reworked `FindCaUseCase` to compose the reactive lookup, preserving success-with-empty behavior and mapping lookup errors to `FindCaResult.Failure`.
- Changed inbound `CaHierarchyQueryPort.findCa` to return `Mono<FindCaResult>`.
- Implemented the query in `InMemoryCaHierarchyRepository`, preserving first-match insertion order.
- Removed `findAll()` from `CaHierarchyRepository` and the subject-search function from `CaHierarchyService`; removed the corresponding domain-only JavaSpec example because subject lookup is an application query.
- Updated the CA hierarchy Cucumber wiring and step to use the port and block only at the assertion boundary.
- Added architecture guards for application ownership, reactive cardinality, and domain separation.

## GREEN evidence

- Focused CA hierarchy Cucumber runner passed **4 scenarios / 35 steps**, including `REQ-X509-CA-HIERARCHY-004`. Captured log: `/tmp/pki-ca-hierarchy-find-query-acceptance-green.log`, SHA-256 `8dd6cba3d96d24e30a062dadef52e944d2e5394389114064425068145e633d55`.
- `mvn -B -pl trust-engine-x509-domain -am test` passed **302 tests**, 0 failures/errors/skips. Captured log: `/tmp/pki-ca-hierarchy-find-query-domain-green.log`, SHA-256 `337719800ac44c24872948be5d636feb071489d7691d4b337fa7def2fb116f23`.
- Focused architecture verification passed **76 rules**, 0 failures/errors. Captured log: `/tmp/pki-ca-hierarchy-find-query-architecture-green.log`, SHA-256 `e90f5f575afe11fee9298d4273e83ca30b8d6dfaad7e09618a7d732cd0bbb3da`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**. The run reports 302 X.509-domain tests, all 4 CA hierarchy scenarios passed, and 76 architecture rules passed. Captured log: `/tmp/pki-full-maven-ca-hierarchy-subject-query-20261021.log`, SHA-256 `255b0c7e1e5ee57c47cf02f2175c8d15b9bc98eabc23dd128e04d39460ab04b6`.
- `git diff --check` and `git diff --cached --check` passed after implementation.

## Remaining boundary and behavior debt

This slice addresses only the CA subject read query. Do not infer production persistence or CA issuance correctness from the in-memory adapter and current acceptance fixtures. Continue migrating `CaHierarchyRepository.store` and `findByIdentity` through application-owned boundaries, and keep the incomplete issuance, KMS/ACL binding, verified-signature, and renewal requirements at their existing statuses.
