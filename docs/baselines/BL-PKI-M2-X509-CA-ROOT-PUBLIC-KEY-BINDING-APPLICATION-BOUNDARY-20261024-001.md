# CA root public-key binding at the application boundary — 2026-10-24

**Status:** Root creation no longer fabricates SPKI in the domain service. `REQ-X509-CA-HIERARCHY-001` remains `@partial`; test-local JCA evidence does not establish a deployed PKI-to-Key-Management ACL or production issuance.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenario “Create a root CA with self-signed certificate and key pair”, requirement `REQ-X509-CA-HIERARCHY-001`.
- The scenario now requires the root certificate's SPKI to equal the public key associated with its signing-key reference and verifies the signature over the infrastructure-encoded TBS DER with that same public key.
- `CreateRootCaUseCase` resolves SPKI through application-owned `CaSubjectPublicKeyPort`, uses an injected `Clock`, delegates TBS encoding/signing to `CertificateSigningCoordinator`, and persists through `CaHierarchyEntryRepositoryPort`.
- `CaHierarchyService.createRootCa` and its domain-spec example were removed. The old root-creation path fabricated a 65-byte EC point; the application path now uses the public key returned for the referenced test key.
- The acceptance fixture's generated P-256 key pair is test-local. It supplies SPKI and JCA ECDSA signing only; it is not a production Key Management adapter.

## RED / GREEN evidence

- **Meaningful RED:** the focused command was `mvn -B -pl trust-engine-x509-acceptance-tests -am -Ppartial-acceptance -Dtest=X509CertificateCaHierarchyPartialScenario -Dsurefire.failIfNoSpecifiedTests=false test`. Before the production change, Cucumber recorded **4 scenarios (3 passed, 1 failed), 45 steps (41 passed, 3 skipped, 1 failed)**. The root scenario failed because the fixture key's encoded SPKI was 91 bytes while the fabricated certificate SPKI was 65 bytes. The Maven process itself exited 0 because the partial-acceptance profile ignores test failures; the Cucumber failure is the RED evidence.
- **Focused GREEN:** the same partial runner after the application change recorded **4/4 scenarios and 45/45 steps passed**. Log: `/tmp/pki-ca-root-public-key-binding-focused-green-20261024.log`, SHA-256 `8214c6f13f839f8db68c51f6767faca8f0bd9f06636ed7bacd86a9045c1fdf5a`. The broad partial-profile report also records the CA hierarchy runner at **4 passed, 0 failed, 0 undefined, 0 errors**; profile log: `/tmp/pki-partial-acceptance-root-ca-public-key-binding-20261024.log`, SHA-256 `d0bb79b26e38dac31f1a9f256058f9cb725349cb0fb7f7c715cd9cee0962176f`.
- Focused `CaHierarchyServiceSpec` after removing the application behavior from the domain subject: **6/6 examples passed**. JavaSpec launcher fingerprint: `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`. Report: `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-after-root-migration.json`, SHA-256 `53d66b6115226be8ee8def55ce615c1e882d2c425784943d3486959f66b0ce6b`.
- Affected-module build `mvn -B -pl trust-engine-x509-domain,trust-engine-x509-application,trust-engine-x509-infrastructure,trust-engine-architecture-tests -am test`: **11/11 projects succeeded**, X.509 domain **288/288**, architecture rules **106/106**. Captured output: `/tmp/pi-bash-89194bbbc0037cbd.log`, SHA-256 `85b85ffccb9f28a9bc3816253b12bcca9d12f0ac8ceaabbdf7ad6ef87a4823e6`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, X.509 domain **288/288**, architecture rules **106/106**. Log: `/tmp/pki-full-maven-root-ca-public-key-binding-20261024.log`, SHA-256 `6cc60190bf24f7de3601975f6010a75cc74d8f5a7cbf37a16f49c23e657e881e`.
- Full partial-acceptance command `mvn -B -Ppartial-acceptance -DskipITs=false test` exited 0. Its report remains observational: **217 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**. Report: `/tmp/pki-partial-acceptance-report-root-ca-public-key-binding-20261024.txt`, SHA-256 `b35cf45d9e7538ab2700f3202579b52ef48e889a9484f1d4c6f645f3d7a96518`. These undefined/error outcomes are not green evidence or requirement-promotion evidence.
- Requirement matrix: 21 feature files, 194 unique requirement IDs, 249 scenario definitions, 579 expanded cases, 252 requirement-scenario mappings, and 585 requirement-case mappings. `REQ-X509-CA-HIERARCHY-001`, `-002`, `-007`, and `-008` remain partial. Matrix: `/tmp/pki-requirement-matrix-root-ca-public-key-binding-20261024.txt`, SHA-256 `ab7c793935f6bdae5dff2120306db34597e7c85f10d75efce4e0bfbc344cc35a`.
- The added architecture rules prohibit the root use case from depending on domain `CaHierarchyService`, `TbsDerEncoder`, or `SigningService`, and check that `CaSubjectPublicKeyPort` is application-owned/reactive. `git diff --check` and `git diff --cached --check` passed.

## Limits and remaining boundary work

- There is still no production PKI-owned Key Management ACL for resolving CA public keys or performing authorized KMS signing. No production runtime wiring or security claim is made.
- `IssuanceRequest`, `TbsCertificateStruct`, and `IssuedCertificate` still carry protocol bytes in the domain, and the domain `IssuanceService` still forms a TBS document. This slice therefore does **not** establish domain-pure issuance.
- At the time of this root-key slice, `CaHierarchyService.createIntermediateCa` remained a domain-side issuance/signing path with fabricated SPKI. The subsequent slice receipt `BL-PKI-M2-X509-CA-INTERMEDIATE-KEY-BINDING-APPLICATION-BOUNDARY-20261024-001` records its removal and the application-side key/signing binding. Broader issuance protocol-byte ownership and production KMS integration remain outstanding.
- Serial allocation remains the existing constant `BigInteger.ONE`; durable allocation, CA persistence, runtime authentication/authorization, and the broader issuance redesign remain unresolved. No requirement was promoted; no file was staged or committed by this slice.

## Current-tree reconciliation (2026-10-24)

The domain `IssuanceRequest` and the domain-side TBS formation mentioned in this historical slice were subsequently removed/moved: CA application use cases now pass application-owned `CertificateIssuanceCommand`, and `CertificateSigningCoordinator` forms the TBS document. See `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001`. `TbsCertificateStruct` and `IssuedCertificate` still carry byte arrays; constant serial allocation, production ACL/signing, runtime security, and persistence remain incomplete. `REQ-X509-CA-HIERARCHY-001` remains partial.
