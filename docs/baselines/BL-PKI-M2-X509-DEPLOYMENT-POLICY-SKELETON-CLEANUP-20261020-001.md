# BL-PKI-M2-X509-DEPLOYMENT-POLICY-SKELETON-CLEANUP-20261020-001

## Outcome

Removed two empty, unused deployment-policy skeleton types from the X.509 domain and their type-existence JavaSpecs. This is a code-ownership cleanup only: no Gherkin, requirement tags, runtime behavior, or requirement status changed. YAML admission remains owned by the application port and SnakeYAML infrastructure adapter. The canonical snapshot identity contract remains deferred under `REQ-X509-DEPLOYMENT-POLICY-013`.

## Requirement trace and DDD classification

- **Relevant feature:** `features/x509/deployment-policy-snapshots.feature`.
- **Behavior exercised:** existing requirements `REQ-X509-DEPLOYMENT-POLICY-001` through `012`; all 49 selected acceptance scenarios remain unchanged.
- **Deferred requirement:** `REQ-X509-DEPLOYMENT-POLICY-013` remains `@placeholder`. Its schema namespace, canonicalization algorithm, digest namespace, identifier grammar, and golden fixtures are explicitly unapproved.
- **Removed `DeploymentPolicyYamlParser`:** an empty class with no Java callers; its JavaSpec only asserted that the type could be initialized. Parsing/admission is an application boundary (`DeploymentPolicyYamlAdmissionPort`) implemented by `SnakeYamlDeploymentPolicyAdmissionAdapter` in infrastructure. Parsing is not domain behavior.
- **Removed `DeploymentPolicyContentAddressedBuilder`:** an empty class with no Java callers; its JavaSpec only asserted type existence. Canonical wire-format identity construction cannot be implemented until requirement 013 is approved, and belongs outside the domain serialization boundary.
- Existing policy values, aggregates, evaluation behavior, ports, adapters, feature text, and tags were not changed.

## RED / GREEN evidence

- **RED:** added two empty-safe ArchUnit rules. Before removing the classes, `mvn -B -pl trust-engine-architecture-tests -am test -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false` failed on both `DeploymentPolicyYamlParser` in the domain and `DeploymentPolicyContentAddressedBuilder` in the domain (13 rules; 2 intended failures).
- **GREEN:** removed the two empty classes and their type-existence JavaSpecs. The new architecture rules then passed.

## Verification

- `mvn -B -pl trust-engine-x509-domain clean test`: **BUILD SUCCESS**, 310 JavaSpec examples, 0 failures/errors. Clean generation produced support for 49 remaining X.509 domain specifications.
- `mvn -B -pl trust-engine-x509-acceptance-tests -am test -Dtest=X509DeploymentPolicySnapshotsCucumberTest -Dsurefire.failIfNoSpecifiedTests=false`: **BUILD SUCCESS**; 49 selected scenarios and 321 steps passed. The four `@placeholder` scenarios (013–016) remain outside the runner's `@implemented-and-validated` filter.
- `mvn -B -pl trust-engine-architecture-tests -am test -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false`: **BUILD SUCCESS**, 13 architecture rules, 0 failures.
- Re-run `git diff --check` after the documentation updates.

## Status and remaining work

The feature and its requirement status tags are unchanged. No canonical deployment-policy identity is implemented or claimed. This receipt does not close D-008 or the wider domain cleanup; CRL/OCSP wire-input construction and other audited domain-boundary findings remain separate work.