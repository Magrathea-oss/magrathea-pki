# PKI M2 — X.509 issuance domain encoding/signing boundary

**Date:** 2026-10-24  
**Slice:** `X509-ISSUANCE-DOMAIN-ENCODING-SIGNING-BOUNDARY`  
**Requirement trace:** ADR 0020, ADR 0014, the repository serialization-delegation policy, and the issuance scenarios in `features/x509/certificate-issuance.feature`.  
**Status:** `@implemented-not-e2e-validated` for removal of domain-owned encoding/signing collaborators; overall issuance-domain purity remains incomplete.

## Decision and changes

- Removed the X.509 domain `TbsDerEncoder` and `SigningService` interfaces.
- Removed `IssuanceService.selfIssueRoot`, `issueIntermediate`, and `issueEndEntity`, which had performed encoding/signing and returned issued certificates. The remaining service forms structured TBS fields and makes self-issued, CA-authority, and typed path-length decisions.
- Deleted infrastructure `SynchronousTbsDerEncoderAdapter`; production encoding/signing delegation uses application `TbsDerEncoderPort`, `CertificateSigningPort`, and `CertificateSigningCoordinator`.
- Updated issuance and CA-hierarchy Cucumber glue to use application ports. Blocking in these tests is confined to the test boundary; production application chains remain reactive.
- Reworked `IssuanceServiceSpec` to exercise domain decisions and structured results without encoding/signing doubles.
- Added architecture rules forbidding domain-owned TBS/signing ports and encoding/signing collaborators on `IssuanceService`.
- Updated ADR 0020 to separate historical implementation text from current source evidence. Existing feature tags and requirement statuses were not changed.

## RED evidence

An isolated source archive of `HEAD` was built with the current `ArchitectureRulesTest` copied into it. The pre-change domain source violated both targeted rules:

- `x509_domain_does_not_own_serialization_or_signing_ports`
- `x509_issuance_domain_service_does_not_invoke_serialization_or_signing`

The full copied architecture suite reported 109 tests, 101 failures, including these two targeted failures and unrelated pre-existing boundary violations. Log: `/tmp/pki-issuance-domain-architecture-red-20261024.log`, SHA-256 `4dddae6d1ac697a5f744256b70555aec681e9dcf41acf15a321d291a7b034842`.

## GREEN evidence

| Validation | Result | Evidence |
|---|---:|---|
| `IssuanceServiceSpec` | 12/12 examples pass | `/tmp/pki-issuance-domain-no-provider-ports-javaspec-green-20261024.log`, SHA-256 `2aafeb85a409cd6a62198468fdfa20a4edcbadedf4b2da030768eeba312543c3` |
| CA hierarchy Cucumber runner | 4 scenarios, 46 steps pass | `/tmp/pki-issuance-domain-no-provider-ports-acceptance-green-20261024.log` |
| Certificate issuance Cucumber runner | 5 scenarios, 48 steps pass | Same acceptance log |
| Certificate issuance partial runner | 7 scenarios, 43 steps pass | Same acceptance log, SHA-256 `cbf1e482e65bbe6411ac0ec9c6da31ed29229029c4e1b40a90b2e5640e12ced2` |
| Clean architecture module build | 109/109 tests pass | `/tmp/pki-issuance-domain-no-provider-ports-architecture-green-20261024.log`, SHA-256 `9266fd7aae1217c3cf9f49bc788431d3e0b2d73ff927083004406d6f30a50147` |
| Full repository validation: `mvn -B test -DskipITs=false` | BUILD SUCCESS; 23/23 reactor projects; X.509 domain 281 tests and architecture 109 tests pass | `/tmp/pki-full-maven-issuance-domain-no-provider-ports-20261024.log`, SHA-256 `e5ef1e726149b909bcf4036887b5e48f18a6ed29bf1a7935cd703973b77da8e9` |
| Source scan | No `TbsDerEncoder` or `SigningService` references in X.509 domain production source | `rg -n '\b(TbsDerEncoder|SigningService)\b' trust-engine-x509-domain/src/main/java` returned no matches |

## Remaining gaps; no promotion

This slice only removes the domain-owned encoding/signing collaborators and orchestration. It does **not** complete issuance domain purity:

- `IssuanceRequest.subjectPublicKey`, `TbsCertificateStruct.subjectPublicKeyInfo`, and `IssuedCertificate.signature` remain `byte[]` in the domain.
- `TbsCertificateStruct` remains a protocol-shaped document carrying X.500 strings and extension OID strings; `IssuanceService` still assembles it.
- `IssuanceService.buildTbsStruct` still inserts `BigInteger.ONE` as a constant serial; durable/atomic serial allocation is not implemented.
- `TbsCertificateStruct` retains `// @TODO: replace with proper FORMAT parser/encoder`, which remains unresolved under the serialization-delegation policy.
- Production PKI-to-KMS ACL/key binding, runtime authentication/authorization, and durable persistence are not established. Acceptance signing uses test-local JCA keys only.
- No requirement status was promoted by this receipt. In particular, this evidence does not validate deployed production signing or claim that protocol bytes have been removed from the domain.

`git diff --check` and `git diff --cached --check` passed after the slice. No files were staged or committed.

## Current-tree reconciliation (2026-10-24)

The byte-bearing `IssuanceRequest` described above was subsequently removed from the domain and replaced by the application-owned `CertificateIssuanceCommand`; TBS document formation also moved to `CertificateSigningCoordinator`. See `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001` for the follow-on RED/GREEN evidence. The current remaining byte-bearing domain issuance records are `TbsCertificateStruct.subjectPublicKeyInfo` and `IssuedCertificate.signature`; the protocol-shaped TBS document, its TODO, constant `BigInteger.ONE` serial, durable allocator, production PKI-to-KMS ACL, runtime authorization, and persistence gaps remain.
