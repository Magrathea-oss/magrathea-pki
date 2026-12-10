# PKI M2 X.509 Issuance Application Ports

## Scope and traceability

This slice moves the direct certificate-issuance use case's TBS encoding and signing coordination behind PKI application-owned ports. It is traced to ADR 0014 domain purity, ADR 0015 phases 5 and 7, ADR 0020 serialization delegation, and `features/x509/certificate-issuance.feature` (UC-X509-CERT-ISSUANCE). It changes no feature text, declared status, or requirement status.

## DDD classification and boundary

- `CertificateSigningCoordinator` is an application service that composes the application-owned TBS encoder and signing ports.
- `CertificateSigningPort` is a PKI-owned outbound port accepting the opaque PKI `SigningKeyReference`; its eventual implementation must resolve that reference through the PKI-to-Key-Management ACL.
- Existing `TbsDerEncoderPort` remains the application-owned DER boundary; the infrastructure adapter uses BouncyCastle. Both signing and encoding expose `Mono` cardinality.
- The acceptance configuration adapts a test-local JCA signer to `CertificateSigningPort`. This is test-only evidence, not a production KMS adapter or proof of real key binding.

The direct `CertificateIssuanceUseCase` no longer depends on domain `TbsDerEncoder` or `SigningService`. It still uses pure `IssuanceService` helpers to form the structured TBS document and admit path length. Domain `IssuanceRequest`, `TbsCertificateStruct`, and `IssuedCertificate` still carry byte arrays; `IssuanceService` and its byte-oriented ports remain used by CA-hierarchy behavior. This slice therefore does not establish X.509 domain purity or complete D-M2-02.

## RED evidence

Two ArchUnit rules were added for `CertificateIssuanceUseCase` dependencies on domain `TbsDerEncoder` and `SigningService`. The baseline failed only those two new rules (95 rules total), identifying the direct domain-port dependencies:

`/tmp/pki-x509-issuance-app-ports-architecture-red-20261024.log`, SHA-256 `3d3dc1cc6a05ef35b9c36e5c248947e5d3c88ff416b0fd99cbfcb4cd0bf216bd`.

## GREEN changes and evidence

`CertificateIssuanceUseCase` now delegates to `CertificateSigningCoordinator`, which composes `TbsDerEncoderPort.encodeTbsDer` and `CertificateSigningPort.sign` reactively before the existing certificate-document encoder runs. The root self-issued guard, typed intermediate path-length rejection, end-entity CA:TRUE guard, SHA-256-with-ECDSA algorithm, and existing TBS field formation remain in force. No blocking bridge was added.

- The affected X.509 acceptance module passed: 147 tests, 0 failures/errors, 45 skipped. Root/intermediate/end-entity signing scenarios were observed. Log: `/tmp/pki-x509-issuance-app-ports-acceptance-green-20261024.log`, SHA-256 `5a14a857f9c09e1a55d63a1b8e76f5c8bc4cf92e8b0a61399edf7aa9609a6363`.
- The targeted partial-acceptance runner observed all seven certificate-issuance partial scenarios passing (43 steps); this is observational only and does not promote requirements. Log: `/tmp/pki-x509-issuance-app-ports-partial-observation-20261024.log`, SHA-256 `7fdedc36a7a62849bfdfd9e7c8d151cd250b1b304dff74bfad1c4bb24523988a`.
- Fresh `mvn -B test -DskipITs=false` passed all 23 reactor projects; X.509 domain passed 293/293, X.509 acceptance reported 147 tests with 0 failures/errors and 45 skipped, and `ArchitectureRulesTest` passed 95/95. Log: `/tmp/pki-full-maven-20261024-issuance-app-ports.log`, SHA-256 `949bfd6da7cabfa3f968fec2319b1f7c0c9012362961c3495259f4134f43f625`.
- `git diff --check` passed after the change.

## Remaining work

No production signing adapter or operational ACL/key resolution is established. Per-CA durable serial allocation, verified real-key signatures, byte-free semantic domain contracts, and removal of issuance orchestration from the remaining domain/CA-hierarchy paths are still required. Do not infer production support from the test-local JCA signer or from focused acceptance passes.

## Current-tree reconciliation (2026-10-24)

The historical statements above that `IssuanceRequest` remained domain-owned and that `IssuanceService` formed the TBS document were superseded by `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001`. The current domain no longer contains `IssuanceRequest`; direct issuance and CA hierarchy use application-owned `CertificateIssuanceCommand`, and `CertificateSigningCoordinator` forms the TBS document. `TbsCertificateStruct.subjectPublicKeyInfo` and `IssuedCertificate.signature` still carry bytes, and the serial allocator, production ACL/key binding, and durable persistence remain unresolved.
