# PKI M2 X.509 CA-Hierarchy Cross-Certification and Renewal Reactive Repository Boundary

**Baseline ID:** `BL-PKI-M2-X509-CA-HIERARCHY-CROSS-RENEW-REACTIVE-REPOSITORY-BOUNDARY-20261024-001`

**Status:** Implemented and validated for application-owned reactive entry lookup only; cross-certification and renewal remain partial.
**Date:** 2026-10-24

## Scope and requirement trace

This slice traces to the cross-certification and CA-certificate-renewal scenarios in `features/x509/ca-hierarchy.feature` (`REQ-X509-CA-HIERARCHY-007` and `-008`). Both scenarios remain `@partial`; no Gherkin text or requirement status was changed.

`CrossCertifyUseCase` and `RenewCaCertificateUseCase` synchronously queried the domain `CaHierarchyRepository`, while their inbound ports returned immediate results. Reused the existing application-owned `CaHierarchyEntryRepositoryPort.loadByIdentity(CaIdentity): Mono<CaEntry>` for lookups. The two inbound ports now return `Mono` of their existing result types. Cross-certification combines its two zero-or-one lookups while preserving the existing missing-entry failure; renewal maps an empty lookup to the existing `CA_NOT_FOUND` result. The acceptance step definitions block only at the test assertion boundary. No production application chain blocks or subscribes.

## RED evidence

Added ArchUnit rules requiring both use cases not to depend on `CaHierarchyRepository` and both inbound ports to return `Mono`. The focused architecture run failed as expected: **88 rules, 4 failures**—two direct domain-repository dependencies and two synchronous port signatures.

Log: `/tmp/pki-ca-hierarchy-cross-renew-reactive-boundary-red-20261024.log`, SHA-256 `c2d12ed55c2773d0409f72d8b26bbc5ba4fcfafa4686af75203e270a13ca8fc3`.

Pre-change ownership/signature inventory: `/tmp/pki-ca-hierarchy-cross-renew-reactive-boundary-baseline-scan-20261024.txt`, SHA-256 `8deff5283a91ff8d8494b31da7f4150790265f5e07486f1ba92fd268930bac55`.

## Changes

- Changed `CrossCertifyPort.crossCertify` and `RenewCaCertificatePort.renewCaCertificate` to return `Mono` of their existing result types.
- Replaced use-case dependencies on domain `CaHierarchyRepository` with application `CaHierarchyEntryRepositoryPort`.
- Composed cross-certification's two lookups as zero-or-one Monos and preserved the existing failure result when either entry is absent.
- Composed renewal lookup reactively and preserved the existing `CA_NOT_FOUND` and `IllegalArgumentException` result mappings.
- Wired the existing in-memory adapter through the application port in Cucumber configuration; limited `.block()` to Gherkin assertion steps.
- Extended repository-port traceability to requirements `001`, `002`, `007`, and `008`; added architecture guards for the two use cases and ports.

## GREEN evidence

- Focused architecture verification passed **88/88**. Log: `/tmp/pki-ca-hierarchy-cross-renew-reactive-boundary-green-20261024.log`, SHA-256 `6506465a77b39dc33b4915307fff2a7401b3cb2044bb97bfedb6b64ad39ffc90`.
- Focused CA-hierarchy Gherkin validation passed **4 scenarios / 35 steps** in the default runner and **4 scenarios / 43 steps** in the partial runner. These partial scenarios are observational; their passing does not promote either requirement. Log: `/tmp/pki-ca-hierarchy-cross-renew-reactive-boundary-acceptance-green-20261024.log`, SHA-256 `19d527d24f876578566b23ee033398943080d5fc4052e93b559918dd4c33666c`.
- Fresh full-reactor `mvn -B test -DskipITs=false` passed all **23 projects**; X.509 domain reported 292 tests and architecture verification reported 88/88. Log: `/tmp/pki-full-maven-ca-hierarchy-cross-renew-reactive-boundary-20261024.log`, SHA-256 `c0210171cdff98b107ec5ff226ddbc566cb264751a123bdd303f9b3d1a5da0a3`.
- Post-change scan confirms the two use cases no longer reference `CaHierarchyRepository` or call `.block()`; their result signatures are `Mono`, and blocking occurs only in Cucumber steps. Scan: `/tmp/pki-ca-hierarchy-cross-renew-reactive-boundary-source-scan-20261024.txt`, SHA-256 `3fdc44d7e97e23e9c47aede900db1176aa02ed696336b6e03ea8901f0d30c016`.
- `git diff --check` and `git diff --cached --check` passed. No changes were staged.

## Remaining boundary and behavior debt

This changes lookup ownership and reactive cardinality only. Cross-certification still extracts public keys through a placeholder helper fed empty byte arrays. Renewal uses that same placeholder key material and returns a certificate without establishing durable replacement of the stored entry. Both application use cases still orchestrate issuance through the existing TBS/signing contracts; no real PKI–Key Management ACL binding, verified production signature, durable CA persistence, or authenticated runtime API is established. `REQ-X509-CA-HIERARCHY-007` and `-008` remain partial and require separate issuance and security work.
