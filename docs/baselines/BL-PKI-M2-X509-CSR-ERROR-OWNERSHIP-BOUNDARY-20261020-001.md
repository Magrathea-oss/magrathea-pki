# M2 X.509 CSR Error-Ownership Boundary

## Outcome

**GREEN — CSR protocol/validation failures are application-owned, while certificate-template constraint failures remain domain-owned and are mapped at the application boundary.** No Gherkin text, requirement ID, or status tag changed. `REQ-X509-CSR-HANDLING-001` and `-007` remain `@partial`; existing `-002`/`-003` declarations are unchanged.

## Requirement and ownership trace

- `features/x509/csr-handling.feature`, `REQ-X509-CSR-HANDLING-001/002/003/007`: parse, validate, and form a template from a CSR.
- Application `CsrError` now owns errors returned by `CsrParsingResult`, `CsrValidationResult`, and `TemplateFormationResult`, including parser/validator adapter failures.
- Domain `CertificateTemplateError.SubjectDoesNotMatchProfileConstraints` expresses the pure template/profile-constraint violation raised by `CertificateTemplateService`.
- `FormTemplateUseCase` translates that domain failure to the equivalent application `CsrError.SubjectDoesNotMatchProfileConstraints` at the use-case boundary.
- Removed `CsrError` from `trust-engine-x509-domain`; the architecture guard now rejects domain placement of CSR protocol documents, application-port errors, persistence contracts, and signature-validation requests.

The exception message and subject/constraint fields are preserved across the mapping. This corrects ownership; it does not add CSR behavior or promote requirements.

## RED / GREEN evidence

- Architecture RED failed on exactly the domain `CsrError` class, confirming the ownership violation: `/tmp/pki-csr-error-ownership-red.log`, SHA-256 `4a3d6723c6491dfebc47588a40452a13f12a9aebf1f7e912fc96130e91873272`.
- Focused JavaSpec for `CertificateTemplateService`: **4 examples passed**. Log `/tmp/pki-csr-template-error-boundary-javaspec-green.log`, SHA-256 `90e75b413c010506d439ee0ec8ec8489c7b4a7da8719b8b40a7a2ae53405c40c`.
- Clean affected-reactor command `mvn -B clean -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test` passed **63 KMS-domain and 305 X.509-domain JavaSpec examples**, the default CSR runner (**6 scenarios / 38 steps**), and **19 architecture rules**: `/tmp/pki-csr-error-boundary-clean-green.log`, SHA-256 `9721c0c2d51d7de13217dfe6cc95774d01acb079b16e10953c863f556f409aa7`.
- Separate partial CSR observation passed **2 scenarios / 19 steps**. Both requirements remain partial: `/tmp/pki-csr-error-boundary-partial.log`, SHA-256 `348ee859875ce196fa521aa53f5ecf5f0087ec6ed0b2d5879a3ca380e31e0c75`.
- Final architecture-only verification passed **19 rules**: `/tmp/pki-csr-error-boundary-architecture-green-final.log`, SHA-256 `b796cbea29ecdc66e143b9ece03bf45a83a666bf780dfeb0fa553b1173a8b535`.
- Fresh full-root `mvn -B test -DskipITs=false` passed all **23 reactor projects**, including **63 KMS-domain and 305 X.509-domain JavaSpec examples**, CSR default acceptance (**6 scenarios / 38 steps**), and **19 architecture rules**: `/tmp/pki-full-maven-20261020-csr-error-ownership-boundary-final.log`, SHA-256 `849aa57fbfd46de25b168a4d60a13b02ef4d6e445e180ee52ce9c27ed041a40c`.
- `git diff --check` passed.

## Remaining CSR and domain-boundary work

This closes the CSR error-ownership issue only. CSR requirements `-001` and `-007` remain partial; do not infer protocol-level or packaged-runtime completeness from these tests. Broader domain-boundary work and the tracked CRL/OCSP, CA hierarchy, serialization, and runtime-policy blockers remain open.
