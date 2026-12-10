# X.509 Revocation Repository: Remove Unscoped Serial Lookup

**Baseline ID:** `BL-PKI-M2-X509-REVOCATION-UNSCOPED-LOOKUP-REMOVAL-20261021-001`

**Status:** Implemented and validated as repository-contract dead-code cleanup. D-M2-03 remains incomplete; no revocation requirement status changed.
**Date:** 2026-10-21

## Scope and decision

D-M2-03 establishes that certificate serial numbers are scoped by their issuer and are not globally unique. The X.509 domain `RevocationRepository` exposed `findBySerialNumber(String)`, a serial-only lookup inconsistent with that approved identity model. The fresh repository-wide Java-source search found no production caller. The only implementations were the in-memory infrastructure adapter and a private `CrlServiceSpec` fake; neither called the method. The method and both unused implementations were removed rather than retained as an unsafe or compatibility-shim contract.

At the time of this narrow API/dead-code cleanup, `RevocationRecord` lacked issuer identity and `InMemoryRevocationRepository` was serial-indexed. A subsequent issuer-scoped CRL slice changed those types to use `CertificateId`/`CaId` and numeric serial fixtures (receipt `BL-PKI-M2-X509-ISSUER-SCOPED-REVOCATION-IDENTITY-20261021-001`). A later OCSP slice removed the serial-only `CertificateStatusRepository`, moved status lookup behind an application-owned reactive port, and keys it by `CertificateId`; RFC `CertID` construction, standards protocol encoding, production persistence, and signer orchestration remain open (receipt `BL-PKI-M2-X509-OCSP-ISSUER-SCOPED-STATUS-LOOKUP-20261021-001`). All ten revocation Gherkin requirements remain `@partial`.

## RED/GREEN evidence

- RED: added an ArchUnit rule requiring `RevocationRepository` to expose no global `findBySerialNumber` method. Before deleting the API, the architecture reactor failed exactly this rule with the expected violation. Log: `/tmp/pki-revocation-global-serial-lookup-architecture-red.log`, SHA-256 `b73a5f350d03a6c0dfb5764793ce4a4ef75445820ced8b3159ff681ad77a165f`.
- Change: removed `findBySerialNumber(String)` from the domain interface, in-memory infrastructure implementation, and `CrlServiceSpec` repository fake. The active OCSP status repository was not changed.
- X.509 domain clean test passed **301/301** JavaSpec-backed tests: `mvn -B -pl trust-engine-x509-domain clean test`. Log: `/tmp/pki-revocation-global-serial-lookup-domain-green.log`, SHA-256 `212cc7e49f8c2975d483139bcf1cdfd147a952f98c38800c20e56c898d8770da`.
- Architecture reactor passed **52/52** rules: `mvn -B -pl trust-engine-architecture-tests -am test`. Log: `/tmp/pki-revocation-global-serial-lookup-architecture-green.log`, SHA-256 `2eb076902ce22728bc8446fe92d5d1c1fdff6607201a966f6c81ae10f3717777`.
- Full required Maven reactor passed all **23 projects**: `mvn -B test -DskipITs=false`. Log: `/tmp/pki-full-maven-20261021-revocation-unscoped-lookup-removal.log`, SHA-256 `bbac55276e13c13eab94395c6444f8c1765da0038fef041085251a99557c7820`.
- Partial-acceptance profile built successfully; its observational report records **142 passed, 0 failed, 473 undefined, 16 errors, 544 filtered**. This profile does not establish production CRL/OCSP behavior or promote requirements. Profile log: `/tmp/pki-partial-acceptance-20261021-revocation-unscoped-lookup-removal.log`, SHA-256 `4f5ab99c4371df80c8f9889756525bc96d8befa6ae19305bfb54e4e35fdb68bf`; report: `/tmp/pki-partial-acceptance-report-20261021-revocation-unscoped-lookup-removal.log`, SHA-256 `d84a498dba94078772dcb52f4800957f1f5f8ab6995d0c7ff0df52b9cb307b6b`.
- Reference audit: `/tmp/pki-revocation-global-serial-lookup-reference-scan-20261021.txt`, SHA-256 `31f7f69539613907626bdae5c3631c9f0fe8ed091e325d15120c338c04043c47`. The domain revocation repository and its in-memory adapter no longer expose the method; remaining `findBySerialNumber` declarations belong to the separate, still-unscoped OCSP status path.
- Refreshed requirement matrix: `/tmp/pki-requirement-matrix-20261021-revocation-unscoped-lookup-removal.txt`, SHA-256 `77223bb23d0c56c1dde73b0e4b76fa369eaa8c725362814650e73207065af5ed`; **233** scenario definitions, **495** expanded cases, **22** partial runners, **0** dormant runners. Requirement statuses are unchanged.

## Remaining work

Complete D-M2-03 with RFC 5280 CRL and RFC 6960 OCSP documents, RFC `CertID` construction, a production status lookup adapter, and application-owned signing orchestration as specified in `BL-PKI-M2-X509-CRL-OCSP-BOUNDARY-STOP-20261020-001.md`. The validated CRL identity and OCSP lookup slices are preparatory behavior only and do not claim protocol support.
