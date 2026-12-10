# PKI M2 X.509 Issuance Command Application Ownership

## Scope and traceability

This slice removes protocol-bearing issuance input from the X.509 domain. It traces to ADR 0014 domain purity, ADR 0015 phases 5 and 7, approved decision D-M2-02 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`, and `features/x509/certificate-issuance.feature` (UC-X509-CERT-ISSUANCE). It preserves request fields and issuance behavior; it does not alter feature text or promote any requirement status.

## DDD classification and boundary

- `CertificateIssuanceCommand` is an application command containing profile and opaque PKI key references, subject and validity facts, self-issued intent, and SPKI protocol bytes. Its byte-array constructor/accessor defensively copy the bytes.
- `CertificateSigningCoordinator` is an application service. It forms the protocol-shaped `TbsCertificateStruct`, invokes the application TBS-encoding and signing ports, and returns the current issuance projection.
- `IssuanceService` remains a pure domain service for self-issued/CA admission, typed path-length decision, and semantic extension values. It no longer accepts an issuance command or forms TBS protocol documents.
- `CertificateIssuancePort`/`CertificateIssuanceUseCase` and CA root/intermediate, cross-certification, and renewal use cases now use the application command. `JcaCertificateIssuanceAdapter` remains a thin delegating adapter.

The older domain `IssuanceRequest` was deleted after all production and acceptance-test references were migrated. An ArchUnit rule also asserts that `CertificateIssuanceCommand` remains in the application issuance package.

## RED evidence

The focused architecture baseline failed only the new `x509_issuance_request_is_application_owned` rule: 111 tests, 1 failure, identifying the domain-owned `IssuanceRequest` class. Log: `/tmp/pki-issuance-request-app-ownership-architecture-red-20261024.log`, SHA-256 `9fecaa629caf4c3b9def606963156be35d97d56d28bc045b7ddea1267277d911`.

Baseline domain JavaSpec and module checks were green before migration (12 focused examples; 281 X.509 domain tests). The approved JavaSpec launcher remained version `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.

## GREEN changes and evidence

The command now belongs to `trust-engine-x509-application`; its SPKI bytes no longer cross into domain source. `CertificateSigningCoordinator` owns TBS document formation and retains the existing `BigInteger.ONE` serial as-is rather than inventing an allocation policy. Root self-issued admission, CA admission, path-length rejection, profile extension values, signature algorithm, issuer/subject binding, and DER/signing delegation remain unchanged. Tests for TBS formation were removed from the domain JavaSpec because that protocol-document behavior is now application-owned; the existing JavaSpec examples for semantic extension values, admission decisions, path length, key-usage intersection, subject expansion, and validity calculation remain.

- Focused `IssuanceService` JavaSpec: 12/12 passed. Log: `/tmp/pki-issuance-command-javaspec-green-20261024.log`, SHA-256 `d17322c7cd295c5c525c47f08da337d80dd1393be08abc339d3cac53e571ea5b`.
- Main issuance Cucumber runner: 5 scenarios, 49 steps passed in the full-reactor run (same log below).
- Partial issuance runner: 7 scenarios, 43 steps passed. This is observational evidence only and does not promote partial requirements. Log: `/tmp/pki-issuance-command-application-ownership-partial-final-20261024.log`, SHA-256 `e278329a60b9cb0499724c27ded8e951c1e4534a9c5038e389b98542ef822312`.
- Full `mvn -B test -DskipITs=false`: all 23 reactor projects passed; X.509 domain 281/281, X.509 acceptance 208 tests with 0 failures/errors and 54 skipped, and `ArchitectureRulesTest` 112/112. The issuance runner passed 5 scenarios/49 steps. Log: `/tmp/pki-full-maven-issuance-command-application-ownership-final-20261024.log`, SHA-256 `0435298af4e6d15ce4f54a312ae5deeab09ff08f25d28ebfcde05d3236b6f5c4`.
- Fresh production-source scan covered the two domain modules (KMS 78 Java files; X.509 74): no framework/provider/I/O imports or reactive/persistence-port declarations; no cross-context imports; raw bytes remain only in `TbsCertificateStruct.subjectPublicKeyInfo` and `IssuedCertificate.signature`. Inventory: `/tmp/pki-domain-purity-inventory-20261024-post-issuance-command.txt`, SHA-256 `fb6562d884e8a2a6fc804c3d4714585d8c884b7aaf6da20364504d7fba0fe096`.
- `git diff --check` and `git diff --cached --check` passed. No new files were staged or committed; pre-existing staged paths were left unchanged.

## Remaining work and non-claims

This command migration does not complete D-M2-02 or X.509 domain purity. `TbsCertificateStruct.subjectPublicKeyInfo` and `IssuedCertificate.signature` still carry protocol bytes; `TbsCertificateStruct` retains its parser/encoder TODO. TBS preparation still supplies `BigInteger.ONE` rather than a production allocator. D-M2-02 accepts unique, positive, issuer-scoped serials from a durable, atomic, monotonic allocator that never reuses a value; the allocator and failure/recovery evidence remain absent. The production PKI-to-Key-Management ACL/key binding, authorized KMS signing, runtime authentication/authorization, and durable persistence are also unresolved. Acceptance signing uses test-local JCA keys and does not prove production integration. Certificate-issuance requirement tags and statuses remain unchanged; no production, deployment, compliance, or end-to-end claim is made.
