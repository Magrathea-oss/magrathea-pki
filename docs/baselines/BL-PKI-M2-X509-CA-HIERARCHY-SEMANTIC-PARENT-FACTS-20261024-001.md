# CA intermediate admission consumes semantic parent-certificate facts

**Status:** `@implemented-not-e2e-validated` for this domain-boundary slice; `REQ-X509-CA-HIERARCHY-002` remains `@partial`.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 and approved decision D-M2-02; `features/x509/ca-hierarchy.feature`, scenario “Create an intermediate CA under a root CA”.

## Change

Added the PKI-domain value `CaIssuerCertificateFacts`, containing only the parent CA certificate's semantic basic constraints and validity interval. `CaHierarchyService.intermediateCaRejection` now consumes those facts rather than `CaEntry` and its byte-bearing `IssuedCertificate`. `CreateIntermediateCaUseCase` maps the loaded entry to the facts at the application boundary. The domain service's JavaSpec fixture no longer constructs a TBS document or signature bytes. Existing admission decisions are unchanged.

This does not remove `IssuedCertificate` from `CaEntry` or complete the D-M2-02 signed-document/aggregate redesign.

## RED/GREEN and validation

- Pre-change domain-service baseline: **7/7** JavaSpec examples passed. Log: `/tmp/pki-ca-parent-facts-domain-service-baseline-20261024.log`, SHA-256 `494e7807b8f1d73d71521c451f51a65719771e2693a375a4990fb6e1c609f610`.
- Meaningful architecture RED: the two new rules reported **117 tests, 2 failures**, identifying `CaHierarchyService` dependencies on `CaEntry` and `IssuedCertificate`. Log: `/tmp/pki-ca-parent-facts-architecture-red-20261024.log`, SHA-256 `191748be789822521291435d2123a90633c6265b702552ad6e8ee32eb0459f96`.
- JavaSpec GREEN: the seven admission examples and four `CaIssuerCertificateFacts` examples passed (**11/11**). Log: `/tmp/pki-ca-parent-facts-domain-specs-green-20261024.log`, SHA-256 `85efe3b5108dcc4ba582f42522c95457f35d8347234b89f41829b30259c0016d`.
- Architecture GREEN after the boundary change: **117/117**. Log: `/tmp/pki-ca-parent-facts-architecture-green-20261024.log`, SHA-256 `f5a3e23ad522dd36b2943bb59267b771fc446e57389da0868f0ddad18aca1a58`.
- Application reactor build: `mvn -B -pl trust-engine-x509-application -am test` passed. Log: `/tmp/pki-ca-parent-facts-application-reactor-20261024.log`, SHA-256 `3bcefe1531b2c003db6c22f92c60d38775a258489bf97264ff4e2fac9d9b07ad`.
- CA hierarchy partial runner: **4 scenarios / 46 steps passed** on the final tree. These scenarios are tagged `@partial`; this is observational evidence and not a requirement-promotion signal. Log: `/tmp/pki-ca-parent-facts-final-partial-acceptance-20261024.log`, SHA-256 `25b6dd3e6271dc0c0a83b7b1c8bda09f91c837cd11896dc027d28cabe157e0f2`.
- Fresh `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**; X.509 domain passed **297/297** tests and architecture rules passed **117/117**. The default acceptance run includes skipped partial scenarios and does not establish all requirements. Log: `/tmp/pki-ca-parent-facts-full-reactor-20261024.log`, SHA-256 `02dadc6bbd889c8d905bc3edbefacd4ea72a336911da59c378e764d5f960a86b`.
- A source scan confirmed `CaHierarchyService` no longer refers to `CaEntry`, `IssuedCertificate`, `TbsCertificateStruct`, byte arrays, crypto APIs, or I/O APIs. `git diff --check` and `git diff --cached --check` passed.

## Limits

The application still loads `CaEntry` and reads the issuer key reference from its `IssuedCertificate`; this slice only narrows the domain decision input. `CaEntry` and `IssuedCertificate` still carry protocol/document data, including SPKI and signature bytes. Production PKI-to-KMS ACL/key binding, trusted persisted CA-key state, durable persistence, serial allocation, and runtime authorization remain unresolved. The test-local acceptance path is not production integration evidence. No requirement status was promoted.
