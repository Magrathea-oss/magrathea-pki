# CRL entry fact completeness

**Baseline ID:** `BL-PKI-M2-X509-CRL-ENTRY-COMPLETENESS-20261021-001`  
**Status:** `@implemented-and-validated` for non-null domain facts only; revocation requirements remain `@partial`  
**Date:** 2026-10-21

## Scope and requirement trace

`CrlEntry` is an immutable PKI/X.509 revocation value object. D-M2-03 approves RFC 5280 CRLs, and scenario `REQ-X509-CERT-REVOCATION-003` requires an entry to contain a serial number, revocation date, and reason code. This slice makes each existing component non-null, so a directly constructed entry cannot omit one of those required facts.

This is a completeness invariant only. It does not validate serial-number range, add CRL DER encoding or `CRLNumber`, or alter persistence, signing, or orchestration. Normal CRL entries are still derived from `RevocationRecord`, whose issuer-scoped `CertificateId` and revocation facts are already validated. The manual pseudo-payload/signing path in `CrlService` remains unresolved D-008 debt.

## RED/GREEN evidence

- Existing `CrlServiceSpec` baseline: **10/10** examples passed; X.509 domain baseline: **307/307** tests passed.
- Added `CrlEntrySpec#it_requires_a_serial_number_revocation_time_and_reason`. RED failed because `new CrlEntry(null, date, reason)` returned normally instead of throwing `NullPointerException`.
- GREEN: the compact constructor requires non-null serial, revocation time, and reason; focused JavaSpec passes **1/1**.
- X.509 domain module: **308/308** tests passed.
- Focused observational revocation runner: **11 scenarios / 70 steps passed**. This profile is not requirement-promotion evidence.

## Verification and remaining boundary

- Architecture suite: `ArchitectureRulesTest` **60/60**.
- Full reactor: `mvn -B test -DskipITs=false`, **23/23 projects**, `BUILD SUCCESS`.
- Requirement matrix: **237 scenario definitions / 501 expanded cases**, SHA-256 `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a`. All revocation requirements remain `@partial`; no requirement status changed.
- This slice preserves valid existing entry values and introduces no wire-format changes. It does not establish production CRL behavior: standards-based DER, monotonic/durable `CRLNumber`, repository/application ownership, and PKI-to-KMS signing delegation remain pending.

## Reproducible evidence

JavaSpec launcher: `1.0.0-RC4`.

| Artifact | SHA-256 |
|---|---|
| Baseline JavaSpec `/tmp/pki-crl-entry-completeness-javaspec-baseline.log` | `c5af65d52e3d6eb53cc2ab47debd04aed324146120c5afa9829ccaa467667224` |
| Baseline report `trust-engine-x509-domain/target/javaspec/crl-entry-completeness-baseline.json` | `d584c28cca24351f556a60a9214c4715957eeea74c5f9f525b4581e8a04def35` |
| RED log `/tmp/pki-crl-entry-completeness-javaspec-red.log` | `a2f2307fc9e376b828c20e4b18438983ad548f8eb6fc18c5636b438a20cfb95a` |
| RED report `trust-engine-x509-domain/target/javaspec/crl-entry-completeness-red.json` | `af8bb7b1e4db84935453995a08c1bdd5541c4a15d1746259b685190b0f5b9753` |
| GREEN JavaSpec `/tmp/pki-crl-entry-completeness-javaspec-green.log` | `864dc8be12acba543dee9c75e7cf2880a3227b4853b1b5acc17938e42c64862f` |
| GREEN report `trust-engine-x509-domain/target/javaspec/crl-entry-completeness-green.json` | `fd425ee2a593c7c7e40a4170cd3c65bb5ff52580ab69c50b900c6633780bc0ea` |
| Baseline domain module `/tmp/pki-crl-entry-completeness-domain-baseline.log` | `86ff92cfac5ae607d04d0196e29335e9f3c1b25fb89d352b2da30291fc28bdcd` |
| GREEN domain module `/tmp/pki-crl-entry-completeness-domain-green.log` | `8b4a863978252c5a93466761a746d7a0814ec108399fc4594d792133b77253ad` |
| Revocation partial runner `/tmp/pki-crl-entry-completeness-revocation-partial.log` | `a7fa571dc60ebd465e6202d770ae17ba8105348846669513e221f6db59a17928` |
| Architecture suite `/tmp/pki-crl-entry-completeness-architecture-green.log` | `e18a18d312b7476161c9ff6b29575d255b863af23fe1aa23825eec2a5f5daf3b` |
| Full Maven `/tmp/pki-full-maven-20261021-crl-entry-completeness-final.log` | `95449fd32c0ebb02d33eac740ddaf45f6e89b7ac9f498d9637ac5f901dc832d3` |
| Requirement matrix `/tmp/pki-requirement-matrix-20261021-crl-entry-completeness.txt` | `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a` |
