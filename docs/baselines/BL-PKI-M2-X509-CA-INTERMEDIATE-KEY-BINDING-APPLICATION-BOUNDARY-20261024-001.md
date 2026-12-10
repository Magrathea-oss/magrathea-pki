# CA intermediate public-key and issuer-signing binding — 2026-10-24

**Status:** Intermediate creation no longer fabricates its subject SPKI or signs with the intermediate subject-key reference. `REQ-X509-CA-HIERARCHY-002` remains `@partial`; the test fixture uses local JCA keys and does not establish production Key Management integration.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenario “Create an intermediate CA under a root CA”, requirement `REQ-X509-CA-HIERARCHY-002`.
- The scenario checks that the intermediate certificate SPKI equals the public key resolved for the intermediate subject-key reference, its issuer-key reference matches the root certificate's key reference, and its signature verifies with the root public key.
- `CreateIntermediateCaUseCase` uses `CaSubjectPublicKeyPort` for the intermediate subject key, uses the parent certificate's key reference for `CertificateSigningCoordinator`, injects `Clock`, and persists through the application repository port.
- `CreateIntermediateCaCommand.subjectKeyReference` names the key whose public key is embedded in the child certificate. The parent CA's key reference is the certificate-signing key.
- `CaHierarchyService` now performs only the domain admission checks (intermediate identity, parent CA constraint and validity, and path-length allowance). Its former certificate-creation/signing method and `IntermediateCaCreationDecision` were removed.
- The local acceptance fixture uses generated P-256 key pairs and JCA ECDSA. It is test-only, not a production PKI-to-KMS ACL or signing adapter.

## RED / GREEN evidence

- **Meaningful RED:** focused partial runner command: `mvn -B -pl trust-engine-x509-acceptance-tests -am -Ppartial-acceptance -Dtest=X509CertificateCaHierarchyPartialScenario -Dsurefire.failIfNoSpecifiedTests=false test`. Before the implementation change, Cucumber recorded **4 scenarios (3 passed, 1 failed), 46 steps (42 passed, 3 skipped, 1 failed)**. The intermediate scenario exposed both failures in one assertion group: expected SPKI length **91**, actual fabricated SPKI length **64**, and signature verification with the parent key was **false**. The Maven process exits 0 under this observation profile; the Cucumber assertion is the RED evidence. Log: `/tmp/pki-ca-intermediate-key-binding-red-20261024.log`, SHA-256 `c670a72a53808c715d781e47082d05e19e012ce62ae632c9f9ad0b2f3fbf8972`.
- **Focused GREEN:** the same runner recorded **4/4 scenarios and 46/46 steps passed**, including actual certificate key-reference, SPKI, issuer signature, constraints, path-length, and validity-period assertions. Log: `/tmp/pki-ca-intermediate-key-binding-focused-green-20261024.log`, SHA-256 `803161e670c2b949b1b7ebac7b25007c7af6c241644071b7623c4305609d8f20`.
- Focused JavaSpec `CaHierarchyServiceSpec`: **7/7 examples passed**. Log: `/tmp/pki-ca-intermediate-admission-javaspec-focused-green-20261024.log`, SHA-256 `171ff066470566847cef3cfd88445a0e837be1538c6c5eb2227ed1137d8668b8`.
- Full X.509 domain module: **289/289 tests passed**. Full reactor: `mvn -B test -DskipITs=false`, **23/23 projects succeeded**; X.509 domain **289/289**, architecture rules **107/107**. Log: `/tmp/pki-full-maven-ca-intermediate-key-binding-20261024.log`, SHA-256 `5a4a0613c477bd3d8df981ab9787d3011721eed24d3bb233dca01bc539d5e75e`.
- Broad partial-acceptance profile exited 0; observations remain non-promotional: **217 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**. CA hierarchy partial runner observed **4 passed, 0 failed, 0 undefined, 0 errors**. Report: `/tmp/pki-partial-acceptance-report-ca-intermediate-key-binding-20261024.txt`, SHA-256 `b35cf45d9e7538ab2700f3202579b52ef48e889a9484f1d4c6f645f3d7a96518`; profile log SHA-256 `1c5c685482627b207673363e167b519189e75f8c028c5918dc43085dfe5bf1ff`.
- Fresh requirement matrix: 21 feature files, 194 unique requirement IDs, 249 scenario definitions, 579 expanded cases, 252 requirement-scenario mappings, and 585 requirement-case mappings. Matrix: `/tmp/pki-requirement-matrix-ca-intermediate-key-binding-20261024.txt`, SHA-256 `ab7c793935f6bdae5dff2120306db34597e7c85f10d75efce4e0bfbc344cc35a`.

## Limits and remaining boundary work

- No production PKI-owned Key Management ACL, authorized KMS signing adapter, runtime wiring, or authentication/authorization was added. No feature requirement was promoted.
- The subject-key port still returns `byte[]` into the application use case, and `IssuanceRequest`, `TbsCertificateStruct`, and `IssuedCertificate` still carry wire/protocol bytes in the domain. The wider `IssuanceService` still contains issuance/encoding/signing responsibilities; this slice does not establish issuance-domain purity.
- Serial allocation, durable CA/revocation persistence, and the full bounded-context/domain-purity audit remain unresolved. The three previously staged files were not modified by this slice; no files were staged or committed.

## Current-tree reconciliation (2026-10-24)

The domain `IssuanceRequest` described above was subsequently removed and replaced by application-owned `CertificateIssuanceCommand`; TBS document formation now belongs to application `CertificateSigningCoordinator`. See `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001`. The current domain still has byte arrays in `TbsCertificateStruct` and `IssuedCertificate`, and production ACL/signing, durable serial allocation/persistence, and runtime security remain incomplete. `REQ-X509-CA-HIERARCHY-002` remains partial.
