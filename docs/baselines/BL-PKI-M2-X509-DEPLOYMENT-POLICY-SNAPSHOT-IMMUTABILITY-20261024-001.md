# Deployment policy snapshot rule-list immutability

**Status:** `@implemented-and-validated` for the `rules` collection contract only; deployment-policy requirements retain their existing statuses.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 classifies deployment-policy snapshots as immutable snapshots/documents, not aggregate event streams; ADR 0004 requires immutable policy snapshots.

## Behavior and classification

`DeploymentPolicySnapshot` now snapshots its non-empty `rules` input with `List.copyOf`. Mutating the caller's list cannot change the snapshot, and its accessor returns an immutable list. The existing rule order and values are preserved for valid inputs.

The current classification follows ADR 0015: `DeploymentPolicySnapshot` is an immutable snapshot/document, not an aggregate root. ADR 0004's earlier implementation-evidence table is reconciled to this later normative classification. This does not claim event sourcing or durable snapshot storage.

## RED/GREEN and validation

- Focused baseline: existing `DeploymentPolicySnapshotSpec` passed **8/8** examples. JavaSpec JSON output: `/tmp/pki-deployment-policy-snapshot-immutability-baseline-20261024.log`, SHA-256 `9d4e4a4516bc064ddf06c4b5565d1a99b618d6695205cf37b369226e63e8e5b8`.
- X.509 domain module baseline: **291/291** passed. Log: `/tmp/pki-deployment-policy-snapshot-immutability-domain-baseline-20261024.log`, SHA-256 `9d29d6b15a61568a8fdc4908675f4c19957cfe27481243009dcdd15e758ef163`.
- Meaningful RED: both new examples failed against the original mutable list (source mutation changed the snapshot; accessor mutation was allowed). Captured JavaSpec JSON: `/tmp/pki-deployment-policy-snapshot-immutability-red-20261024.log`, SHA-256 `89494475b535f029560dbe869f1760f42d87074372ecc692b384dc92e1027dcd`.
- Focused GREEN: **10/10** `DeploymentPolicySnapshotSpec` examples passed, zero failed, broken, skipped, or pending. Captured JavaSpec JSON: `/tmp/pki-deployment-policy-snapshot-immutability-green-20261024.log`, SHA-256 `416a51bc0f68d9288cea9995d3e1aeeb0f426162fb16539caac96ce87fbf5beb`.
- X.509 domain module: **293/293** passed. Log: `/tmp/pki-deployment-policy-snapshot-immutability-domain-20261024.log`, SHA-256 `680e82bb3c322cab8b983e2f043994fac7aa5f0f558f4794986cb888f378b608`.
- Deployment policy acceptance: **49 scenarios / 322 steps passed**. This does not promote requirement `REQ-X509-DEPLOYMENT-POLICY-013`, which remains `@placeholder`. Log: `/tmp/pki-deployment-policy-snapshot-immutability-acceptance-20261024.log`, SHA-256 `d0c93425cd168256ddd294317981e7352a86f18826dcc58c8c71a507d134f23b`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**, including architecture tests. Log: `/tmp/pki-deployment-policy-snapshot-immutability-full-reactor-20261024.log`, SHA-256 `bdcd4ebc8f19331285403d93c7072784036441442ef5be0991de110d7d8eab6b`.

## Limits

This protects only the list container, not mutable internals of rule dependencies. Canonical snapshot identity/building, signed publication, trusted distribution, rollback state, and durable persistence remain unresolved; no requirement status was promoted.
