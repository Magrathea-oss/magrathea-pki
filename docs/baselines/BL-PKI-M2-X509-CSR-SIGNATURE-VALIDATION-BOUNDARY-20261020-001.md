# M2 X.509 CSR Signature-Validation Boundary

## Outcome

**GREEN — PKCS#10 signature validation is an application use case delegated through an application-owned port to the infrastructure JCA adapter. The domain-only structural validator and duplicate request were removed.** No Gherkin text, requirement ID, or status tag changed. `REQ-X509-CSR-HANDLING-002` and `-003` remain `@implemented-and-validated`; `-001` and `-007` remain `@partial`.

## Requirement and ownership trace

- `features/x509/csr-handling.feature`, `REQ-X509-CSR-HANDLING-002/003`: validate a valid CSR signature and reject a tampered signature.
- Application inbound port: `CsrValidationPort`.
- Application use case: `ValidateCsrUseCase` delegates the command/result through `CsrSignatureValidationPort`.
- Application outbound port: `CsrSignatureValidationPort`.
- Infrastructure adapter: `JcaCsrValidatorAdapter` implements the outbound port and performs JCA key construction and signature verification.
- Acceptance configuration now wires the application use case around the infrastructure adapter; `CertificateCsrSteps` exercises that path instead of injecting infrastructure as the inbound application port.

Removed domain-only components:

- `trust-engine-x509-domain/.../csr/CsrValidator.java` manually scanned SPKI bytes and reported structural validity as CSR signature validity; it did not verify the signature.
- `trust-engine-x509-domain/.../csr/CsrValidationRequest.java` was a protocol-validation request, not a domain value.
- `trust-engine-x509-domain/src/test/java/spec/.../csr/CsrValidatorSpec.java` claimed valid/tampered-signature examples but only tested a hand-built SPKI byte pattern; it did not exercise signatures.

The JCA adapter already existed. This slice corrects ownership and the tested route; it does not claim a new cryptographic implementation. It preserves the acceptance-level valid/tampered/unsupported-algorithm/missing-attribute outcomes and removes the misleading domain structural-only validator.

## RED / GREEN evidence

- Architecture RED added `x509_csr_signature_validation_is_not_domain_behavior`. It failed on exactly `CsrValidator` and `CsrValidationRequest` in the X.509 domain: `/tmp/pki-csr-validation-domain-architecture-red.log`, SHA-256 `633a7c9f52cb8bdb0e63302c5839086514f30451602be6f6e0c29641ebc7b543`.
- The first incremental affected-reactor run failed before test execution because JavaSpec left generated `CsrValidatorSpecSupport.java` in `target/generated-sources/javaspec` after the source spec was deleted. This is an incremental-cleanliness issue (tracked as D-017), not a production compile failure: `/tmp/pki-csr-validation-application-boundary-green.log`, SHA-256 `3c73273c8870aaee5c42e3b2b2e11dc843011179194e4b950707a1b21e095cb9`.
- Clean affected-reactor command `mvn -B clean -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test` passed: **305 X.509-domain JavaSpec tests**, CSR acceptance **6 scenarios / 38 steps**, the X.509 default acceptance suites, and **19 architecture rules**. Log `/tmp/pki-csr-validation-application-boundary-clean-green.log`, SHA-256 `5389fca63c6ef3ad7e6806180160f41855aeb2d8ec92c41f92f4329d3bb75489`.
- The two existing `@partial` CSR scenarios were separately observed through `X509CertificateCsrPartialScenario`: **2 scenarios / 19 steps passed**. Log `/tmp/pki-csr-validation-application-boundary-partial.log`, SHA-256 `2e772d50f39c7bf27a6b605cb1a7b28d03c25a4390a55863d9cacf34651e7c41`. This is observation only and does not promote `-001`/`-007`.
- Fresh full-root `mvn -B test -DskipITs=false` passed all **23 reactor projects**: 63 KMS-domain JavaSpec tests, 305 X.509-domain JavaSpec tests, 19 architecture rules, 261 executed KMS acceptance pickles, 100 X.509 acceptance pickles, and 3 web acceptance tests. Log `/tmp/pki-full-maven-20261020-csr-validation-boundary.log`, SHA-256 `29fb74769dde153428d9e71a7ddadffc015937c5ac0e7a8c97cf76746709d961`.
- Fresh requirement matrix: 193 unique IDs / 203 scenario definitions / 454 cases; 123 definitions have default-reactor execution evidence, 54 are tag-excluded, 26 have no runner; 6 declared implemented IDs still lack execution evidence; 44 suites (21 profile-only partial runners), none dormant. Matrix `/tmp/pki-requirement-matrix-20261020-csr-validation-boundary.txt`, SHA-256 `fb08eb1a5edb4b351fa4e40cc5ad203f6844cf87bcfeb9f6e7744150f2805877`.
- `scripts/generate-partial-runners.py --verify` passed with 21 current runners and no stale/missing files. `git diff --check` passed.

## Remaining CSR boundary work

This is a bounded ownership correction, not complete CSR-domain purity. Domain protocol documents `CertificateSigningRequest`, `CsrAttribute`, `CsrExtension`, and `SubjectPublicKeyInfo` still carry raw byte arrays. `CertificateTemplateService` still reads extension bytes and produces a placeholder SAN projection, while `FormTemplateUseCase` manually parses SAN DER and overwrites that projection. These parser/document responsibilities remain for a separate requirement-traced boundary slice; do not promote `REQ-X509-CSR-HANDLING-001` or `-007` based on partial-profile observations. Move the CSR protocol documents and SAN parsing without weakening current typed-error, extension-criticality, malformed-input, and SAN semantics.
