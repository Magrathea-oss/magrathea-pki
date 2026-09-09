# Baseline BL-PKI-X509-ISSUANCE-MILESTONE1-20260815-001

Milestone 1 — Browser TLS client-certificate issuance (REQ-X509-CERT-ISSUANCE-011).

## Baseline identity

- **Baseline ID:** `BL-PKI-X509-ISSUANCE-MILESTONE1-20260815-001`
- **Milestone:** M1 — narrow browser TLS client-certificate issuance through an intermediate CA
- **Baseline date:** 2026-08-15
- **Baseline commit (Git object ID):** `d72051ac` (tree `c3829079200e942307ff50f8c01f026649783374`) — the pinned delivered revision after the reviewer-driven demotion.
- **Baseline feature-file fingerprints (Git blob object IDs at pinned commit):**
  - `features/x509/certificate-issuance.feature` → `329f4ed99dafb60bfa783a847208a1706de500b9`
  - `features/x509/csr-handling.feature` → `4259bfac470f14cb39d157a204ffec01b2ec8514`

## Normalized acceptance criteria (Milestone 1)

- `AC-M1-001` — An intermediate CA issues a TLS client certificate to a browser end-entity subject.
- `AC-M1-002` — The issued certificate carries `extendedKeyUsages clientAuth` (OID `1.3.6.1.5.5.7.3.2`).
- `AC-M1-003` — The issued certificate carries `keyUsages digitalSignature` (KU bit 0).
- `AC-M1-004` — The issued certificate has `basicConstraints CA:FALSE`.
- `AC-M1-005` — The issued certificate's issuer equals the intermediate CA subject.
- `AC-M1-006` — The issued certificate DER is produced by `BouncyCastleCertificateDerEncoder` (a proper ASN.1 infrastructure adapter). Note: the final DER is invoked by the Cucumber glue (`derEncoder.encode`) after `JcaCertificateIssuanceAdapter` returns `IssuedCertificate`; the adapter itself has no encoder dependency.

## Scope boundary (narrow issuance vs. complete PKI)

**In scope for M1 (must be `@implemented-and-validated` at baseline):**

- `REQ-X509-CSR-HANDLING-002, 003, 004, 005, 006, 008` — CSR parse, signature validation, SAN/EKU extraction, template formation, and subject-constraint rejection.

**Explicitly out of scope for M1 (remain `@partial` / `@not-implemented`):**

- `REQ-X509-CSR-HANDLING-001` — the named `CertificationRequestPractices` extension assertion is not fully verified by the scenario; it stays `@partial`.
- `REQ-X509-CSR-HANDLING-007` — the profile integrity-gate precondition is not executed by the scenario; it stays `@partial`.
- `REQ-X509-CERT-ISSUANCE-001..011` — all issuance requirements are `@partial`. The positive paths (001..006, 011) behave (tests pass and final DER is delegated to `BouncyCastleCertificateDerEncoder`), but `IssuanceService` calls domain `TbsCertificateDerBuilder.buildTbsCertificateDer(...)` which hand-codes DER tags/lengths (`// @TODO: replace with proper DER parser/encoder`), violating the serialization-delegation rule (AGENTS.md `SERIALIZATION_DELEGATION_VIOLATION`, promotion-blocking). The proper design (`TbsCertificateStruct` + `TbsDerEncoderPort` + `BouncyCastleTbsDerEncoder`) exists but is not wired into the issuance path. The typed rejection paths (007..010) additionally have a glue-side-only `IssuanceError` contract (`IssuanceError` is a non-Throwable value type). A production serialization-delegation + typed-error remediation is a follow-up ADR.

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.
- Certificate revocation (CRL/OCSP), certificate distribution (DER/PEM/PKCS#7 download), and profile lifecycle are separate milestones; they are **not** part of M1 and must not be inferred as implemented from this baseline.

## Baseline honesty statement

The feature inventory at this baseline reflects verified behavior only:

- `REQ-X509-CSR-HANDLING-001` and `REQ-X509-CSR-HANDLING-007` are declared `@partial` because the scenarios do not assert the named extension value / integrity gate; this is an honest status, not a gap in implementation.
- `REQ-X509-CERT-ISSUANCE-001..011` are `@partial`: behavior is exercised (issuance suite 7/7 passed for the positive paths), but promotion is blocked by the `SERIALIZATION_DELEGATION_VIOLATION` (domain `TbsCertificateDerBuilder` hand-codes DER) and, for 007..010, the glue-side-only typed-error contract. A serialization-delegation + typed-error production remediation is a follow-up ADR.

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.

## Traceability

- Feature: `features/x509/certificate-issuance.feature` (scenarios 001–011).
- Feature: `features/x509/csr-handling.feature` (scenarios 001–008).
- Docs: `docs/arc42/appendix-requirements.adoc` (summary rows reconciled: issuance 11 `@partial`; CSR 6 `@implemented-and-validated` + 2 `@partial`).
- Remediation note: see `docs/baselines/BL-PKI-X509-CSR-ISSUANCE-HONESTY-20260815-001.md` for the CSR-001/007 honesty demotion and the CSR-004 fixture correction.
