# X.509 Issuer-Scoped CRL Revocation Identity

**Baseline ID:** `BL-PKI-M2-X509-ISSUER-SCOPED-REVOCATION-IDENTITY-20261021-001`

**Status:** Implemented and validated for the D-M2-03 issuer-scoped CRL identity slice. All ten revocation requirements remain `@partial`; RFC protocol output and production-path use are not established.
**Date:** 2026-10-21

## Requirement and bounded behavior

- **Authority:** approved decision D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001` and existing scenario 2 in `features/x509/certificate-revocation.feature` (`REQ-X509-CERT-REVOCATION-002`).
- **Behavior:** two certificates with the same positive numeric serial but different issuing `CaId` values are distinct revocation facts, and CRL lookup returns only facts belonging to the requested issuer.
- **Type classification:** `RevocationRecord` is an immutable PKI domain value object identified by the existing `CertificateId` value; `RevocationRepository` is the domain-owned lookup contract; `CrlEntry` carries a numeric serial projection; `InMemoryRevocationRepository` is an infrastructure adapter.
- **Approved identity:** `CertificateId` already enforces a non-null stable `CaId`, a positive `BigInteger` serial, and RFC 5280's 20-octet ceiling. No new identifier grammar or serial rule was introduced.

## RED evidence

- Gherkin scenario 2 was strengthened to use symbolic fixture `SER-101` for a revoked intermediate certificate and a distinct root-issued certificate with the same serial and a different reason. Before production changes, the focused `X509CertificateRevocationPartialScenario` failed because the global-serial in-memory index overwrote the intermediate fact; the expected intermediate reason `keyCompromise` was absent. Maven exit: **1**. Log: `/tmp/pki-issuer-scoped-revocation-cucumber-red.log`, SHA-256 `d7da135992290797bbb170a7046ba222d59d08727c5267d1da971e3bf34b3224`.
- The architecture rule requiring a stable `CaId` query failed before the contract change. Maven exit: **1**, exactly the expected violation. Log: `/tmp/pki-issuer-scoped-revocation-architecture-red.log`, SHA-256 `7adc7f14352d9c080ea00680f8fd6dd389c9f734e09df411aab13f003ec2284a`.
- JavaSpec launcher: `1.0.0-RC4`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`. A dry-run generation report was `PLANNED` with only one `SPEC_SUPPORT` action and zero production writes/stubs: `trust-engine-x509-domain/target/javaspec/revocation-record-issuer-scope-generation-plan.json`, SHA-256 `41facaf71e8ef8f391683aeeff9d98a9a233a4d9262f230e09e06c564462151d`. Applying that inspected support-only action wrote one derived spec support file and no production source.

## Changes

- `RevocationRecord` now contains `CertificateId` instead of a free-form serial string and rejects a null certificate identity.
- `CrlEntry.serialNumber` is now `BigInteger`.
- `RevocationRepository.findByIssuer` now accepts `CaId`; the prior unused `findBySerialNumber(String)` contract had already been removed in the preceding cleanup receipt.
- `InMemoryRevocationRepository` stores records by `CertificateId` and filters by the certificate identity's issuer, so equal serials from distinct CAs do not collide. The acceptance-only `registerIssuer` metadata path was removed.
- `CrlService.generateCrlAt` accepts both stable `CaId` and the issuer name carried by the current CRL projection. The application `GenerateCrlCommand` and `GenerateCrlUseCase` also propagate the stable `CaId`.
- The existing feature scenario now states that both issuers use the symbolic fixture serial `SER-101`; its test adapter maps that token to positive numeric serial 101. The intermediate CRL must retain the intermediate reason and exclude the root revocation fact. Requirement tags and statuses are unchanged.
- Added JavaSpec behavior `RevocationRecordSpec.it_distinguishes_same_serial_revocations_from_different_issuers` and strengthened `CrlServiceSpec` with duplicate serials across two `CaId` values.
- Architecture rules require the issuer-scoped `CaId` lookup and forbid the global serial-only revocation lookup.

## GREEN and verification evidence

- Focused JavaSpec example passed **1/1**. Log: `/tmp/pki-revocation-record-issuer-scope-javaspec-green.log`, SHA-256 `4275e7a6a5053103a849a580904ce2891a4ac4b8280f69ec39ff586aa3f77f29`. Generation report: **APPLIED**, one derived `SPEC_SUPPORT` write, zero pending work/stubs; SHA-256 `8863a5bf85531dafbb8ac6d6c2ad10464f2898a724f47b219d0f1913c81b2c7f`. Selected run report: **1 passed, 0 failed/broken/skipped/pending**, SHA-256 `32cae3659c130e1dbad8eb8fa1d5f0a214777a0dd2e095de82e893a9b7701fe9`.
- Clean X.509 domain module passed **302/302** JavaSpec-backed tests, including 10 `CrlServiceSpec` examples and the new revocation-record specification. Log: `/tmp/pki-issuer-scoped-revocation-domain-green.log`, SHA-256 `713f208f56def9af526ae2f40af9a0e7391ab5a6afb0aa9a82470784556516c7`.
- Architecture reactor passed **53/53** rules after the final query-boundary check. Log: `/tmp/pki-issuer-scoped-revocation-architecture-green-final.log`, SHA-256 `0c9997962d6fe162bd984dbb241ee6e2eacaaf88f8ca3f5d246e59d87f18a423`.
- Focused revocation partial runner passed **10/10** examples, including same-serial/different-issuer scenario 2. Log: `/tmp/pki-issuer-scoped-revocation-cucumber-green-final.log`, SHA-256 `b3953406d807450beb2d751672dcfb9e632c2ed01b1a623dfa2a5344805a2edc`.
- Full required Maven validation (`mvn -B test -DskipITs=false`) passed all **23 reactor projects**. Log: `/tmp/pki-full-maven-20261021-issuer-scoped-revocation.log`, SHA-256 `497ffa02ad1c943e2c161f3d0cab391c629886d1362368fd65337e8d52dff7a1`.
- Applicable partial-acceptance profile ran successfully. Observational report: **142 passed, 0 failed, 473 undefined, 16 errors, 544 filtered**; `X509CertificateRevocationPartialScenario` reported **10 passed, 0 failed/undefined/errors**. This profile is not a promotion signal. Profile log: `/tmp/pki-partial-acceptance-20261021-issuer-scoped-revocation.log`, SHA-256 `109780fe5d72dfdfe9376a30f851f9c7234efff2e1823711a5870579017b23fb`; report: `/tmp/pki-partial-acceptance-report-20261021-issuer-scoped-revocation.log`, SHA-256 `d84a498dba94078772dcb52f4800957f1f5f8ab6995d0c7ff0df52b9cb307b6b`.
- Source audit at this slice boundary: `/tmp/pki-issuer-scoped-revocation-source-audit-20261021.txt`, SHA-256 `209129c240f72fa77b15470c9fac3802fcdfeb16f08e18042ff4e00a6b078a5a`; no text-serial `RevocationRecord` constructor/accessor or issuer-name repository query remained. At that time it recorded the still-active serial-only OCSP status path; the subsequent application-owned OCSP lookup slice is documented in `BL-PKI-M2-X509-OCSP-ISSUER-SCOPED-STATUS-LOOKUP-20261021-001`.
- Refreshed requirement matrix: `/tmp/pki-requirement-matrix-20261021-issuer-scoped-revocation.txt`, SHA-256 `77223bb23d0c56c1dde73b0e4b76fa369eaa8c725362814650e73207065af5ed`; **233** scenario definitions, **495** expanded cases, **22** partial runners, **0** dormant runners. No requirement status changed.
- `git diff --check` and `git diff --cached --check` passed.

## Explicit limitations

This slice establishes issuer-scoped CRL revocation facts and fixture behavior only. The Cucumber CRL steps still call `CrlService` directly with a test JCA signer; they do not exercise the CRL application use case or a production KMS ACL. `CrlService` still hand-builds and signs a non-DER pseudo-payload and retains raw byte handling; `Crl` still exposes signature bytes. At the time of this receipt, OCSP status lookup was serial-only; the subsequent application-owned issuer-scoped lookup is recorded in `BL-PKI-M2-X509-OCSP-ISSUER-SCOPED-STATUS-LOOKUP-20261021-001`, but it does not implement RFC `CertID` or protocol encoding. D-008 and D-M2-03 remain open, and all ten revocation requirements remain `@partial`.
