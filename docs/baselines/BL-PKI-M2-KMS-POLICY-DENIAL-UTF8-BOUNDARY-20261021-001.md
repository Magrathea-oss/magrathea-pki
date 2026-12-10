# PKI M2 KMS Policy-Denial Event UTF-8 Boundary

**Baseline ID:** `BL-PKI-M2-KMS-POLICY-DENIAL-UTF8-BOUNDARY-20261021-001`  
**Date:** 2026-10-21  
**Status:** Implemented and validated for policy-denial audit serialization; three other KMS domain UTF-8 checks remain open.

## Requirement and boundary trace

- **Requirement:** `REQ-KMS-KEY-AUDIT-004` in `features/kms/key-audit.feature`; its existing status was not changed.
- **Decision:** Path-specific refinement of D-M2-01 and ADR 0014. The `PolicyDenialEvent` remains the semantic event value; `PolicyDenialRecordSerializer` owns strict UTF-8 encoding, the existing 512-byte caller-identity bound, and decode-side enforcement.
- **Preserved contract:** valid caller identity text is preserved exactly; 512 strict UTF-8 bytes are admitted, while malformed UTF-16 and values exceeding 512 strict UTF-8 bytes are rejected before outbox allocation, frame writes, or force operations. The record/frame formats and accepted event bytes are unchanged. The domain exception message now describes semantic event invariants without claiming that the domain constructor enforces an encoding limit; the typed error code remains `INVALID_POLICY_DENIAL_EVENT`.
- **Type classification:** `PolicyDenialEvent` is a domain event/value; `PolicyDenialRecordSerializer` is an infrastructure serialization adapter. No aggregate, persistence-boundary, or requirement-status claim is made here.

## RED/GREEN evidence

- JavaSpec RED: `PolicyDenialEventSpec.it_preserves_caller_identity_without_calculating_wire_byte_length` failed against the old constructor because malformed UTF-16 was rejected by domain UTF-8 encoding. Report: `trust-engine-kms-domain/target/javaspec/policy-denial-utf8-boundary-red.json`, SHA-256 `43f2b14e01c4a3a5ba59e572d6b143851468f0c6d6438516dbd6afc2ced237af`.
- Focused JavaSpec GREEN: the boundary example passed after moving encoding to infrastructure. Report: `trust-engine-kms-domain/target/javaspec/policy-denial-utf8-boundary-focused-green.json`, SHA-256 `7e32724a8811e0b8b8a2d8b88dd57494deda94831e9a28401d80a20fd48c40e5`.
- Full `PolicyDenialEventSpec`: **2/2 examples passed**. Report: `trust-engine-kms-domain/target/javaspec/policy-denial-utf8-boundary-final.json`, SHA-256 `47d9457a68501b63f5d6947a04e258c4d544eaebff42a114b925c3973edca10e`.
- Gherkin extends `REQ-KMS-KEY-AUDIT-004` with an exact 512-byte round-trip and 513-byte rejection case, in addition to malformed-surrogate cases. Focused policy-denial acceptance passed **73 scenarios / 906 steps**. Log: `/tmp/pki-kms-policy-denial-acceptance.log`, SHA-256 `46da5528758680086bf7aa834a8f0155ac36768c8ba9c19af4d0a3a0a34afa4b`.

## Verification

- KMS domain Maven tests: **63 passed**. Log: `/tmp/pki-kms-policy-denial-domain.log`, SHA-256 `04deb09e7424b20e76b50105ff4cbf1a2e1edd5f147c6b321bbd046806b4fcdd`.
- Architecture suite through `mvn -B -pl trust-engine-architecture-tests -am test`: **25 passed**, including `policy_denial_event_does_not_encode_utf8`. Log: `/tmp/pki-kms-policy-denial-architecture.log`, SHA-256 `f6ea6defc614c80f5f4c52e25d1d86f8077313a4044e2a337e2108f89e323719`.
- Source scan found no `java.nio.charset`, `strictUtf8Length`, `MAXIMUM_CALLER_IDENTITY_BYTES`, or UTF-8 size-bound reference in `PolicyDenialEvent` or its domain exception. `git diff --check` passed.
- Full root `mvn -B test -DskipITs=false`: all **23 reactor projects passed** after this and the AES key-use UTF-8 slice. Log: `/tmp/pki-full-maven-20261021-kms-utf8-two-slices.log`, SHA-256 `1572709e0365bbad75d27b3498a4d325b7c2b627fb041034a6b74850250d0c84`.

This slice does not resolve UTF-8 ownership for `KeyHandle`, `AesKeyUseAuditEvent`, or `SigningRequestBinding`, implement the remaining approved issuance/revocation designs, or promote any requirement status.
