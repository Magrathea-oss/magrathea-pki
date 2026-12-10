# CA renewal resolves subject public key through the application port

**Status:** `@implemented-not-e2e-validated` for this application-boundary slice; `REQ-X509-CA-HIERARCHY-008` remains `@partial`.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 and D-M2-02; `features/x509/ca-hierarchy.feature`, scenario “CA certificate renewal (re-sign with same key before expiry)”.

## Change

`RenewCaCertificateCommand` now distinguishes `signingKeyReference` (the issuing key) from `subjectPublicKeyReference` (the CA subject key). `RenewCaCertificateUseCase` resolves the subject SPKI through application-owned `CaSubjectPublicKeyPort`; it no longer reads `currentCert.tbsStruct().subjectPublicKeyInfo()`. The test configuration wires its existing test-local key resolver. The root renewal scenario supplies the same reference for the self-issued root and still asserts exact public-key equality between the original and renewed certificate.

This is a cross-layer protocol-byte ownership refinement, not a production KMS integration. No Gherkin text or requirement status changed.

## RED/GREEN evidence

- Meaningful ArchUnit RED: `mvn -B -pl trust-engine-architecture-tests -am test` reported **115 tests, one failure**. The new rule identified `RenewCaCertificateUseCase` reading `TbsCertificateStruct.subjectPublicKeyInfo()`. Log: `/tmp/pki-renewal-key-reference-port-red-20261024.log`, SHA-256 `130fa672641ac917295579975c1cc58a1de2d1d6d024c300da48abce620799f1`.
- Architecture GREEN: same command passed **115/115**, including the no-domain-TBS rule. Log: `/tmp/pki-renewal-key-reference-port-architecture-green-20261024.log`, SHA-256 `2355f20a4021a15973d35e5f12077d7d2cdf977c983c28d2c07dfbc6b7fc4e69`.
- CA hierarchy partial runner: **4 scenarios / 46 steps passed**, including cross-certification and renewal. `@partial` remains observational, not a promotion signal. Log: `/tmp/pki-renewal-key-reference-port-partial-green-20261024.log`, SHA-256 `66500b5a95379fe7e8cf7cf0ae853d3ae0b2f483ccccfe72747a0ff13f064ed5`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**. Log: `/tmp/pki-renewal-key-reference-port-full-reactor-20261024.log`, SHA-256 `e327dd3d3aefe9cfd98fc3d3bb733c9dc3c66acbf4228bd998a7b980cb9baca8`.

## Limits

The acceptance resolver and signer use test-local keys; no production PKI-to-KMS ACL, trusted authorization, deployed signature, or durable renewal behavior is established. The subject-key reference is now explicit in the command but is not yet loaded from trusted persisted CA state or proven to match the existing certificate for every CA type. The scenario exercises a root, where subject and issuing keys are the same; intermediate renewal binding remains unresolved. `IssuedCertificate.signature` and `TbsCertificateStruct.subjectPublicKeyInfo` remain byte-bearing domain data used by other paths. No requirement status was promoted.
