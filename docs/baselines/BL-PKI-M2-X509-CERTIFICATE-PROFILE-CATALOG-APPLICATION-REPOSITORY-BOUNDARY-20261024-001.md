# X.509 Certificate-Profile Catalog Repository Boundary

**Baseline ID:** `BL-PKI-M2-X509-CERTIFICATE-PROFILE-CATALOG-APPLICATION-REPOSITORY-BOUNDARY-20261024-001`
**Date:** 2026-10-24
**Status:** Application-owned listing boundary verified; `REQ-PLATFORM-WEB-INTERFACE-021` remains `@partial`.

## Scope and decision

This receipt records only the repository-boundary migration for certificate-profile listing. `CertificateProfileRepositoryPort` is application-owned and exposes `Mono<CertificateProfile> findById(CertificateProfileId)` and `Flux<CertificateProfile> findAll()`. The X.509 domain no longer declares `CertificateProfileRepository`; infrastructure provides the current YAML-backed catalog adapter. `ListCertificateProfilesUseCase` owns listing and identity-formation orchestration.

This does not establish durable catalog persistence, authenticated runtime/API exposure, or completion of the platform web-interface requirement.

## Requirement trace

- Feature: `features/x509/certificate-profile-catalog.feature`
- Use case: `UC-X509-PROFILE-LIST`
- Requirement: `REQ-PLATFORM-WEB-INTERFACE-021` — status intentionally unchanged (`@partial`).
- The feature scenario validates the application listing path, but explicitly does not promote the web-interface requirement or expose an unauthenticated runtime API.

## RED/GREEN evidence

The same focused ArchUnit rule was exercised against baseline commit `f516faf5` in an isolated temporary Git worktree. It failed as expected with two domain-owned repository violations: `CertificateProfileRepository` and `DeploymentPolicySnapshotRepository`. The temporary rule source was retained outside the repository at `/tmp/pki-profile-deployment-repository-red-rule-20261024.java` (SHA-256 `9e448e872cb98241957c895123bc588870fb730b814c5968b9ae0b18a3f5e973`); it was not added to project sources.

Current working-tree verification:

```text
mvn -B -pl trust-engine-architecture-tests,trust-engine-x509-acceptance-tests -am \
  -Dtest=ArchitectureRulesTest,X509CertificateProfileCatalogPartialScenario,X509DeploymentPolicySnapshotsCucumberTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

Results: `ArchitectureRulesTest` **89/89**; the profile-catalog partial runner **1 scenario / 4 steps passed**; the deployment-policy acceptance runner **49 scenarios / 322 steps passed**. The current source scan found no profile/deployment-policy repository interface in `trust-engine-x509-domain/src/main/java`. `git diff --check` passed.

## Evidence artifacts

- Baseline RED log: `/tmp/pki-profile-deployment-repository-red-20261024.log`
  SHA-256: `659f57b3a1dd92f7205f8df9645a440af4ac2c965f950511f591e197f089c864`
- Current GREEN log: `/tmp/pki-profile-deployment-repository-green-20261024.log`
  SHA-256: `6faa8c6a951d380c8d7ba9223d76a5fae977cc6cb77dbe667fe6dd4ba399b476`

The GREEN acceptance result is focused validation only. It does not prove packaged runtime behavior, authentication, or durable storage, and no requirement status was promoted.
