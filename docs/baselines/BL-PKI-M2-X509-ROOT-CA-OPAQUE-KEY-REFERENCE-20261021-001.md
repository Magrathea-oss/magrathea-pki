# PKI M2 X.509 Root-CA Opaque Key Reference Boundary

**Baseline ID:** `BL-PKI-M2-X509-ROOT-CA-OPAQUE-KEY-REFERENCE-20261021-001`  
**Status:** Validated boundary sub-slice; `REQ-X509-CA-HIERARCHY-001` remains `@partial`.  
**Date:** 2026-10-21

## Requirement and ownership trace

- **Requirement:** `features/x509/ca-hierarchy.feature`, `REQ-X509-CA-HIERARCHY-001`, “Root CA creation with a self-signed certificate”.
- **Decision:** D-M2-02 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001` requires PKI-owned opaque key references and a PKI-owned ACL instead of Key Management types in PKI application contracts.
- **Type classification:** `CreateRootCaCommand` is an application command. Its key-reference field is a PKI-owned value reference (`SigningKeyReference`), not Key Management's `KeyHandle`.

## Change

`CreateRootCaCommand` now carries `SigningKeyReference`; `CreateRootCaUseCase` passes it through without translating from a KMS `KeyHandle`. The acceptance fixture maps its test key token into this PKI-owned reference. An ArchUnit rule guards against reintroducing the direct domain dependency. This changes the application boundary only; it does not implement the KMS ACL, signing, DER encoding, persistence, or CA lifecycle behavior.

## Evidence

- **RED:** the new architecture rule failed before the source change, identifying the constructor parameter, record component, and accessor dependency on `com.magrathea.trustengine.kms.key.KeyHandle`. Log: `/tmp/pki-root-ca-key-reference-architecture-red.log`, SHA-256 `704370600b9c0b758b1c96e01e3f55f74b4cdca040672f64b7f192ab461653b4`.
- **Focused Gherkin:** the partial CA-hierarchy runner passed 4 scenarios / 43 steps, including root CA creation. Log: `/tmp/pki-root-ca-key-reference-ca-hierarchy-acceptance-green.log`, SHA-256 `ee03f2d5c0fd6377eb8fd388da4410446aa2cdc733d49a1860c3aafcd6a13625`.
- **Architecture GREEN:** `ArchitectureRulesTest` passed 27/27. Log: `/tmp/pki-root-ca-key-reference-architecture-green.log`, SHA-256 `d96fd999bd1ad7cbabd1fbd789f9a232f4bec4f957162ac30f43e9dd0dad22c0`.
- **Full reactor:** `mvn -B test -DskipITs=false` passed all 23 projects; `ArchitectureRulesTest` passed 27/27. Log: `/tmp/pki-full-maven-20261021-root-ca-key-reference.log`, SHA-256 `898844a03b54e81d1bfc5951c4a396d4a70a513319b19bc0fac3e9a6d20b0108`.
- **Partial acceptance profile:** current aggregate observation is 114 passed, 389 undefined, 16 errors, no failed examples, and 536 filtered; this is not a green gate. The CA-hierarchy partial runner reported 4 passed, 0 undefined, and 0 errors. Logs: `/tmp/pki-partial-acceptance-20261021-root-ca-key-reference.log` (SHA-256 `37bc09a3c5a629287277a12f301db4d2b777be4b959178efd0c34ddda9d6cdc3`) and `/tmp/pki-partial-acceptance-report-20261021-root-ca-key-reference.log` (SHA-256 `e7ef60a7c024691eabd4aab248877aa19c0c6f2a85bfc983e4c8c7cb9d34b5`).

## Residual boundary

This root-only receipt is superseded for the broader command inventory by `BL-PKI-M2-X509-CA-OPAQUE-KEY-REFERENCES-20261021-001`: all four CA application commands now carry PKI-owned `SigningKeyReference` values. The feature glue still uses test fixtures and does not prove a real PKI-to-Key-Management ACL or verified self-signature. Issuance DER/signing/persistence and the approved durable serial allocator remain incomplete. No requirement status was promoted by this boundary refactor.