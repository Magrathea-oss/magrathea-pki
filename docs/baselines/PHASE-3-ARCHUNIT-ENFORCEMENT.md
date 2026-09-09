# Baseline PHASE-3-ARCHUNIT-ENFORCEMENT

Initial intent: enforce the architecture rules that Phase 1 (ADR 0015 ACL) and Phase 2 (serialization delegation) established, via ArchUnit architecture tests, so future regressions fail the suite.

## Acceptance criteria

- AC-1: `trust-engine-architecture-tests` module exists (ArchUnit 1.5.0 + junit5 test deps), registered in the parent reactor, with test-scope deps on every main-code module whose classes live in a scanned package (domain/application/infrastructure/api/adapter), so every such class is on the test classpath: x509-domain, kms-domain, x509-application, kms-application, x509-infrastructure, kms-infrastructure, kms-repository, kms-journal-es, api-adapter. `bootstrap-application` is intentionally NOT a test dependency: its only main class (`MagratheaPKIApplication`) lives in `com.magrathea.bootstrap..`, outside all scanned package patterns, so it adds no classes to the rules' scope.
- AC-2: 9 ArchUnit rules:
  1. pki_domain_acl: x509-domain must not depend on kms-domain.
  2. kms_domain_acl: kms-domain must not depend on x509-domain.
  3. domain_framework_purity: domain must not depend on `org.springframework..`.
  4. domain_serialization_library_purity: domain must not depend on the REAL serialization libraries the project uses — `tools.jackson..` (Jackson 3), `org.snakeyaml..` (SnakeYAML Engine), `org.bouncycastle..` (BC).
  5. domain_no_java_io_legacy: `java.io..` forbidden in domain except 3 known legacy writers (CsrParser, CertificateDistributionService, TbsCertificateDerBuilder).

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.
  6. domain_no_string_builder_legacy: `java.lang.StringBuilder` forbidden except 5 known legacy writers (CrlService, OcspService, CsrParser, CertificateDistributionService, DeploymentPolicySnapshotDiff).
  7. domain_no_upper_layer: domain must not depend on application/infrastructure/api.
  8. application_no_infrastructure_or_api: application must not depend on infrastructure/api.
  9. adapter_no_infrastructure: adapter must not depend on infrastructure.
- AC-3: all 9 rules pass at baseline; architecture-tests surefire Tests run: 9, Failures: 0, Errors: 0.
- AC-4: dead main-scope `trust-engine-kms-domain` dependency removed from `trust-engine-x509-domain` pom (ACL at Maven level); module compiles.
- AC-5: full clean reactor `mvn -B clean test` EXIT 0, 0 failed.
- AC-6: worktree clean at pinned commit.
- AC-7: no domain/app/infra/adapter production source, javaspec, Gherkin, or docs files changed (POMs, the new test module, and this baseline doc only).

## Quality constraints

Rules must pass at baseline without weakening. Legacy writer exclusions must be named and documented as actionable debt. Application -> kms-domain imports must NOT be forbidden (domain is allowed); only infrastructure/api dependencies are forbidden for the application layer. The serialization rule must target the actual namespaces the project uses (`tools.jackson`, `org.snakeyaml`, `org.bouncycastle`), not Jackson 2 / SnakeYAML 1 namespaces.

## Exclusions

No production code changes in Phase 3; no javaspec/Gherkin/docs changes beyond this baseline doc.

## Approved scope

New test module + POM cleanup (dead dep removal + test deps) + ArchUnit rules only.
