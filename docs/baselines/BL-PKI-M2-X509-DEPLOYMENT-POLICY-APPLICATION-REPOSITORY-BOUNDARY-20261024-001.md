# X.509 Deployment-Policy Snapshot Repository Boundary

**Baseline ID:** `BL-PKI-M2-X509-DEPLOYMENT-POLICY-APPLICATION-REPOSITORY-BOUNDARY-20261024-001`
**Date:** 2026-10-24
**Status:** Application-owned repository boundary verified; no requirement status changed.

## Scope and decision

This receipt records only the deployment-policy snapshot repository-boundary migration. `DeploymentPolicySnapshotRepositoryPort` is application-owned and preserves natural reactive cardinality: `Mono` for store, lookup, and deletion, and `Flux` for listing. `EvaluateDeploymentPolicyUseCase` coordinates evaluation and persistence through this port. The X.509 domain no longer declares `DeploymentPolicySnapshotRepository`; infrastructure currently supplies an in-memory adapter.

The in-memory adapter and focused acceptance evidence do not establish durable snapshot storage, production reload/activation orchestration, authenticated runtime exposure, or external certification/conformance.

## Requirement trace

- Feature: `features/x509/deployment-policy-snapshots.feature`
- Use case: `UC-X509-DEPLOYMENT-POLICY`
- Application boundary: `DeploymentPolicySnapshotRepositoryPort`
- No requirement status was promoted or otherwise changed by this boundary receipt.

## RED/GREEN evidence

A focused ArchUnit regression rule was run against baseline commit `f516faf5` in an isolated temporary Git worktree. It failed with the expected two domain-owned repository violations: `DeploymentPolicySnapshotRepository` and `CertificateProfileRepository`. The temporary rule source was retained outside the repository at `/tmp/pki-profile-deployment-repository-red-rule-20261024.java` (SHA-256 `9e448e872cb98241957c895123bc588870fb730b814c5968b9ae0b18a3f5e973`); it was not added to project sources.

Current working-tree verification:

```text
mvn -B -pl trust-engine-architecture-tests,trust-engine-x509-acceptance-tests -am \
  -Dtest=ArchitectureRulesTest,X509CertificateProfileCatalogPartialScenario,X509DeploymentPolicySnapshotsCucumberTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

Results: `ArchitectureRulesTest` **89/89**; the deployment-policy acceptance runner **49 scenarios / 322 steps passed**; the profile-catalog partial runner also passed **1 scenario / 4 steps**. A current source scan found no profile/deployment-policy repository interface in `trust-engine-x509-domain/src/main/java`. `git diff --check` passed.

The Gherkin run is scoped evidence only. Passing fixture-backed scenarios do not establish durable persistence or production runtime orchestration, and no requirement status was promoted.

## Evidence artifacts

- Baseline RED log: `/tmp/pki-profile-deployment-repository-red-20261024.log`
  SHA-256: `659f57b3a1dd92f7205f8df9645a440af4ac2c965f950511f591e197f089c864`
- Current GREEN log: `/tmp/pki-profile-deployment-repository-green-20261024.log`
  SHA-256: `6faa8c6a951d380c8d7ba9223d76a5fae977cc6cb77dbe667fe6dd4ba399b476`
