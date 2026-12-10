# PKI M2 X.509 CertificateId Serial-Range Boundary

**Baseline ID:** `BL-PKI-M2-X509-CERTIFICATE-ID-SERIAL-LIMIT-20261021-001`  
**Date:** 2026-10-21  
**Status:** Domain value-object range rule implemented and validated; durable serial allocation remains pending.

## Decision and behavior

- **Trace:** approved serial policy in D-M2-02 of `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`; RFC 5280 positive, issuer-scoped certificate serial identity and the 20-octet maximum.
- **Subject:** `com.magrathea.trustengine.x509.certificate.identity.CertificateId`, classified as a PKI domain value object. Its identity already contains the issuing `CaId` and a positive `BigInteger` serial.
- **Behavior:** accept the largest positive value representable within 20 ASN.1 INTEGER content octets (`2^159 - 1`) and reject `2^159`, whose positive INTEGER representation requires a 21st sign octet. Production checks `BigInteger.bitLength()`; it does not construct or parse wire bytes.
- **Scope limit:** this does not implement per-issuer uniqueness, durable/atomic allocation, monotonicity, non-reuse, the issuance application path, or signing/DER boundaries. No Gherkin requirement or existing status tag changed; issuance requirements remain at their prior declared status.

## RED/GREEN evidence

- Baseline `CertificateIdSpec`: **9/9** examples passed before the new behavior. JSON report: `trust-engine-x509-domain/target/javaspec/certificate-id-rfc5280-baseline.json`, SHA-256 `9623dec90e43a35de51691867f8f4862e7556156ea221b2e1fac9d098fbf4515`.
- JavaSpec RED: `it_limits_positive_serials_to_twenty_octets` failed against the previous constructor because the over-limit value was accepted. Report: `trust-engine-x509-domain/target/javaspec/certificate-id-serial-limit-red.json`, SHA-256 `86c6faacfcea1f4e1abeebe1aa2a69dcdda0cd076079fb07b77b65e429c0235f`.
- Focused GREEN: the selected example passed **1/1**; the complete `CertificateIdSpec` passed **10/10**. Reports: `trust-engine-x509-domain/target/javaspec/certificate-id-serial-limit-green.json` (SHA-256 `dd5f95c49a2dde8ffbc5bff9286bbe0f34eebcb1b3499cd61da4e0f485afea63`) and `certificate-id-serial-limit-final.json` (SHA-256 `0d633683fd1a69303a36fea380ff3f1d46f3219a63f373f1ce5efd0324d9e91e`).

## Verification

- X.509 domain module: **307 tests passed**, including the 10 `CertificateIdSpec` examples. Log `/tmp/pki-certificate-id-serial-limit-domain.log`, SHA-256 `6baaa831db1e304aa9b31f51bbbbf0c6c97816931b8e355c6fbad7c7d12e2827`.
- Focused issuance acceptance: **5 scenarios / 48 steps passed**. Log `/tmp/pki-certificate-id-serial-limit-issuance-acceptance.log`, SHA-256 `a8501a9872bbd8bf8c8ab7d0e32bc531393ffc6da537f49b11df753195055fc7`.
- Architecture suite: **24 tests passed**. Log `/tmp/pki-certificate-id-serial-limit-architecture.log`, SHA-256 `8dab8d409d6dfb285d46e7757e4facd0806808ba4fa522746a030a922dd104f9`.
- Full `mvn -B test -DskipITs=false`: **all 23 reactor projects passed**. The same run includes 63 KMS-domain tests and 279 KMS acceptance scenario instances / 5,141 steps. Log `/tmp/pki-full-maven-20261021-certificate-id-serial-limit-final.log`, SHA-256 `b9a51f7317ecf1cb7df94700338881e812ecd95829c7c640d6cc5d8f40c42ebc`.
- `git diff --check` passed.

The new maximum is a bounded domain invariant, not evidence that serial allocation or certificate issuance is complete. No requirement promotion follows from this slice.
