# Baseline BL-PKI-X509-ISSUANCE-MILESTONE1-20260815-001

Milestone 1 — Browser TLS client-certificate issuance (REQ-X509-CERT-ISSUANCE-011).

## Baseline identity

- **Baseline ID:** `BL-PKI-X509-ISSUANCE-MILESTONE1-20260815-001`
- **Milestone:** M1 — narrow browser TLS client-certificate issuance through an intermediate CA
- **Baseline date:** 2026-08-15
- **Baseline tree SHA-256 (git):** `524c9a76a6923c4c8636be2c16e0de068f14a686`
- **Baseline feature-file fingerprints (SHA-256):**
  - `features/x509/certificate-issuance.feature` → `fdfb1a317a25d1dba257008057fae6e8723024ff`
  - `features/x509/csr-handling.feature` → `4259bfac470f14cb39d157a204ffec01b2ec8514`

## Normalized acceptance criteria (Milestone 1)

- `AC-M1-001` — An intermediate CA issues a TLS client certificate to a browser end-entity subject.
- `AC-M1-002` — The issued certificate carries `extendedKeyUsages clientAuth` (OID `1.3.6.1.5.5.7.3.2`).
- `AC-M1-003` — The issued certificate carries `keyUsages digitalSignature` (KU bit 0).
- `AC-M1-004` — The issued certificate has `basicConstraints CA:FALSE`.
- `AC-M1-005` — The issued certificate's issuer equals the intermediate CA subject.
- `AC-M1-006` — Issuance reuses the wired issuance path: `CertificateIssuancePort -> JcaCertificateIssuanceAdapter -> BouncyCastleCertificateDerEncoder`.

## Scope boundary (narrow issuance vs. complete PKI)

**In scope for M1 (must be `@implemented-and-validated` at baseline):**

- `REQ-X509-CERT-ISSUANCE-001..011` — certificate issuance through root/intermediate CAs, profile-driven field/extension selection, KMS-managed signing, and the four rejection paths (`REQ-X509-CERT-ISSUANCE-007..010`) plus the positive browser client-certificate issuance (`REQ-X509-CERT-ISSUANCE-011`).
- `REQ-X509-CSR-HANDLING-002, 003, 004, 005, 006, 008` — CSR parse, signature validation, SAN/EKU extraction, template formation, and subject-constraint rejection.

**Explicitly out of scope for M1 (remain `@partial` / `@not-implemented`):**

- `REQ-X509-CSR-HANDLING-001` — the named `CertificationRequestPractices` extension assertion is not fully verified by the scenario; it stays `@partial`.
- `REQ-X509-CSR-HANDLING-007` — the profile integrity-gate precondition is not executed by the scenario; it stays `@partial`.
- Certificate revocation (CRL/OCSP), certificate distribution (DER/PEM/PKCS#7 download), and profile lifecycle are separate milestones; they are **not** part of M1 and must not be inferred as implemented from this baseline.

## Baseline honesty statement

The feature inventory at this baseline reflects verified behavior only:

- `REQ-X509-CSR-HANDLING-001` and `REQ-X509-CSR-HANDLING-007` are declared `@partial` because the scenarios do not assert the named extension value / integrity gate; this is an honest status, not a gap in implementation.
- `REQ-X509-CERT-ISSUANCE-011` is `@implemented-and-validated` and verified end-to-end through the real adapter path.

## Traceability

- Feature: `features/x509/certificate-issuance.feature` (scenarios 001–011).
- Feature: `features/x509/csr-handling.feature` (scenarios 001–008).
- Docs: `docs/arc42/appendix-requirements.adoc` (summary rows reconciled: issuance 11 implemented; CSR 6 implemented + 2 partial).
- Remediation note: see `docs/baselines/BL-PKI-X509-CSR-ISSUANCE-HONESTY-20260815-001.md` for the CSR-001/007 honesty demotion and the CSR-004 fixture correction.
