# CRL command facts cross the application/domain boundary

**Baseline ID:** `BL-PKI-M2-X509-CRL-COMMAND-FACTS-BOUNDARY-20261021-001`  
**Status:** `@implemented-and-validated` for application command fact consumption; revocation requirements remain `@partial`  
**Date:** 2026-10-21

## Requirement trace and behavior

D-M2-03 approves issuer-scoped CRL entries; scenario `REQ-X509-CERT-REVOCATION-003` requires their serial, revocation date, and reason to be represented. `GenerateCrlCommand` already carried the revocation facts, but `GenerateCrlUseCase` ignored them and caused domain `CrlService` to query a repository.

Added a Gherkin scenario that sends an unpersisted, issuer-scoped record through the application use case. RED failed because the generated CRL contained five repository records instead of the one command record. GREEN makes the command list the explicit input, moves issuer filtering into the domain service, injects `Clock` at the application boundary, removes the persistence lookup from `CrlService`, and deletes the domain `RevocationRepository` contract. The in-memory repository is now acceptance-test-only rather than a production infrastructure class. Existing issuer scope and CRL semantic examples remain intact.

## Verification

- RED: the new application-command scenario failed with `expected: <1> but was: <5>`; captured in `/tmp/pki-crl-command-records-red.log`.
- X.509 domain module: **308/308** tests passed.
- Observational revocation partial runner: **12 scenarios / 73 steps passed**.
- Architecture suite: **60/60** rules passed, including the guard against a domain-owned `RevocationRepository`.
- Required full reactor: `mvn -B test -DskipITs=false`, **23/23 projects**, `BUILD SUCCESS`.
- Requirement matrix: **238 scenario definitions / 502 expanded cases**, SHA-256 `df6bb94e00e130aae1407c8b7d65829f9db0977215291a21f8ad30ea64168562`. The added scenario remains `@partial`; no requirement was promoted.
- `git diff --check` and `git diff --cached --check` passed. No files were staged.

## Explicitly unresolved

This slice does not add production revocation persistence or an application lookup port. Acceptance tests use an in-memory test fixture only. `CrlService` still builds a pseudo-payload with `StringBuilder`, uses a domain-nested signing function, and returns a domain `Crl` containing signature bytes. RFC 5280 DER, `AuthorityKeyIdentifier`, durable `CRLNumber`, KMS/PKI signing delegation, and production publication remain open under D-M2-03/D-008. These gaps prevent promoting the revocation requirements.

## Reproducible evidence

| Artifact | SHA-256 |
|---|---|
| RED partial runner `/tmp/pki-crl-command-records-red.log` | `0103d83137d761a4502eb9e00017fcce3f02c15288cfd04f640d31f82faecf6f` |
| GREEN X.509 domain `/tmp/pki-crl-command-records-domain-final.log` | `c05c50e6c212e51976ef31a87d78d6221618c7a0458cb265e4712b0659172ca0` |
| GREEN revocation partial runner `/tmp/pki-crl-command-records-acceptance-final.log` | `71f8627f3435838dab9da6ab08beaa0f8ed43259b5057ca4c4c672065dec2927` |
| Architecture reactor `/tmp/pki-crl-command-records-architecture-reactor-final.log` | `11379b510c58f98701a9e5aef88a9e74effa558a162bd9f3f3b6ae1fc42ca1ff` |
| Full Maven `/tmp/pki-full-maven-20261021-crl-command-records-boundary-final.log` | `ad323a454551fd2fd17b58c37973fc4db409be4b15828436001fe2b195a0e9ad` |
| Requirement matrix `/tmp/pki-requirement-matrix-20261021-crl-command-records-boundary.txt` | `df6bb94e00e130aae1407c8b7d65829f9db0977215291a21f8ad30ea64168562` |
