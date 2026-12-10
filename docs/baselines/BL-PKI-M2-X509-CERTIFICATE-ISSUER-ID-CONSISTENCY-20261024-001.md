# X.509 Certificate Issuer/Identity Consistency

**Status:** `@implemented-and-validated` (focused domain invariant only)  
**Date:** 2026-10-24  
**Decision trace:** ADR 0015, “Certificate” aggregate root identity: issuer `CaId` plus certificate serial; D-M2-02.

## Scope

`IssueCertificateCommand` and `CertificateIssued` now reject a `CertificateId` whose issuer differs from their `caId`, with `IllegalArgumentException("certificateId issuer must match caId")`. The command guard prevents invalid issuance intent; the event guard protects replay and direct event construction. Matching issuer identities and all other certificate behavior are unchanged.

This is a pure-domain identity invariant. It does not allocate serials, change serial policy, change signed-certificate artifacts, or promote a Gherkin requirement.

## RED/GREEN Evidence

JavaSpec launcher: `1.0.0-RC4`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; profile `java21`.

- Baseline `CertificateSpec`: 23/23 passed. Log: `/tmp/pki-certificate-issuer-consistency-certificate-javaspec-baseline-20261024.log`, SHA-256 `4f06b0f5d91eb397a38db40f807102104dbf77d05f7bec01e386db42229ded52`.
- RED: both new mismatched-issuer examples failed because neither constructor rejected the mismatch. Log: `/tmp/pki-certificate-id-issuer-consistency-red-20261024.log`, SHA-256 `391861800b04c60d51021ef03996316548f2b3a21bf1081abe278aef4971b665`.
- Focused GREEN `CertificateSpec`: 25/25 passed. Log: `/tmp/pki-certificate-id-issuer-consistency-green-focused-20261024.log`, SHA-256 `fd6ac1aa175efb90373bee85afe94d08538531e1a1048e10bb6cc2bb015419fc`.
- Full X.509 domain JavaSpec suite: 283/283 passed. Log: `/tmp/pki-certificate-id-issuer-consistency-green-domain-specs-20261024.log`, SHA-256 `2647cf403570cc2772da2ad4a2c4545cbc2a84fb3014ada7cbc0b03fc977282e`.
- `mvn -B -pl trust-engine-x509-domain test`: 283 tests, 0 failures/errors/skips; `BUILD SUCCESS`. Log: `/tmp/pki-certificate-id-issuer-consistency-domain-module-20261024.log`, SHA-256 `e3bcc49929853bb617a4f464085a203c22ed142d1bdaceef553738c9ef005f64`.
- Full `mvn -B test -DskipITs=false`: all 23 reactor projects succeeded, including X.509 acceptance and architecture tests. Log: `/tmp/pki-certificate-id-issuer-consistency-full-reactor-20261024.log`, SHA-256 `a869fbf6749af3c9e02ff8cb9be427e1e017c8df86266b68b64304f11357f8e8`.

## Boundaries and Remaining Work

The change validates issuer identity only; it is not evidence of a durable serial allocator, persistent certificate/artifact storage, production PKI-to-Key-Management ACL integration, runtime authentication/authorization, or deployed issuance behavior. Related requirements remain at their existing statuses.
