# Cross-certification resolves subject keys through the application port

**Status:** `@implemented-not-e2e-validated` for this application-boundary slice; `REQ-X509-CA-HIERARCHY-007` remains `@partial`.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 and D-M2-02; `features/x509/ca-hierarchy.feature`, scenario “Cross-certificate between two root CAs (mesh trust)”.

## Change

`CrossCertifyUseCase` no longer reads SPKI bytes from `CaEntry.certificate().tbsStruct()`. It resolves each requested CA key's SubjectPublicKeyInfo through the application-owned reactive `CaSubjectPublicKeyPort`, then forms the reciprocal issuance commands and delegates sequential signing to `CertificateSigningCoordinator`. An empty public-key result becomes a `CrossCertifyResult.Failure` with a reason. The test Spring configuration wires the existing test-local resolver. An ArchUnit rule prevents this use case from depending on domain `TbsCertificateStruct`.

No feature text or requirement tag changed. The existing CA hierarchy Gherkin scenario verifies reciprocal key embedding and signatures with test-local keys; this is not production KMS/ACL evidence.

## RED/GREEN evidence

- Meaningful architecture RED: `mvn -B -pl trust-engine-architecture-tests -am test` reported 113 tests with one failure. The new rule identified both direct calls to `TbsCertificateStruct.subjectPublicKeyInfo()` in `CrossCertifyUseCase`. Log: `/tmp/pki-cross-certify-domain-tbs-port-red-reactor-20261024.log`, SHA-256 `206f135827ffd34509eb44a1b6d80266b5742584840c1e3a380ca32450f5ba17`.
- Architecture GREEN: the same reactor command passed **113/113** tests, including the new guard. Log: `/tmp/pki-cross-certify-domain-tbs-port-architecture-green-20261024.log`, SHA-256 `0185bde4132c74165ef9e949133dc86e6ecf01b05437850a1f55a7c10d4f430b`.
- CA hierarchy partial runner: **4 scenarios / 46 steps passed**, including the existing cross-certification SPKI-binding scenario. This `@partial` result is observational, not a promotion signal. Log: `/tmp/pki-cross-certify-domain-tbs-port-partial-green-20261024.log`, SHA-256 `ababd92f3b83bf805c366b0aba843ad0e8d3349698d1ce179982d830799092e5`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**, including X.509 acceptance and architecture tests. Log: `/tmp/pki-cross-certify-domain-tbs-port-full-reactor-20261024.log`, SHA-256 `076db1f0379337f7c835cfeec59b8be18536bcb17bab853e593ed10886b748ed`.

## Limits

The configured `CaSubjectPublicKeyPort` is a test-local key resolver in acceptance; this does not establish a production PKI-to-KMS ACL, authorized key binding, runtime authentication/authorization, durable CA persistence, or real deployed signatures. The use case still accepts opaque key references in its command; trusted authorization and their binding to the persisted CA identity remain unresolved. Resolver-failure behavior has no dedicated Gherkin scenario. `TbsCertificateStruct` and `IssuedCertificate.signature` remain byte-bearing domain types, and other consumers—including CA renewal—still use the domain TBS document. No issuance or CA hierarchy requirement status was promoted.
