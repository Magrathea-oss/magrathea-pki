# PKI M2 KMS AES Key-Use Event UTF-8 Boundary

**Baseline ID:** `BL-PKI-M2-KMS-AES-KEY-USE-UTF8-BOUNDARY-20261021-001`  
**Date:** 2026-10-21  
**Status:** Implemented and validated for terminal AES key-use audit serialization; two KMS domain UTF-8 checks remain open.

## Requirement and boundary trace

- **Requirement:** `REQ-KMS-ENCRYPTION-007` in `features/kms/key-encryption.feature`; its existing `@partial` status was retained.
- **Decision:** Path-specific refinement of D-M2-01 and ADR 0014. `AesKeyUseAuditEvent` retains semantic non-null/nonblank and operation/scheme rules, but no longer measures or encodes caller text. Infrastructure `KeyAuditRecordSerializer` strictly encodes the caller identity and enforces the existing 512-byte bound on frame creation; its decoder already rejects malformed UTF-8 and values beyond the same bound.
- **Preserved behavior:** The exact caller text and serialized bytes are unchanged for accepted values. Malformed UTF-16 and values above 512 strict UTF-8 bytes produce `INVALID_AES_KEY_USE_AUDIT_EVENT` before an audit-frame append or force. No frame format, event shape, or requirement status changed. The exception message now describes semantic event invariants rather than claiming that the domain constructor enforces a wire-byte limit.
- **Type classification:** `AesKeyUseAuditEvent` is a domain event/value; `KeyAuditRecordSerializer` is an infrastructure serialization adapter. This slice does not change the persistence boundary or imply WORM assurance.

## RED/GREEN evidence

- Baseline JavaSpec: `AesKeyUseAuditEventSpec` **1/1 passed** before adding the behavior example. Report: `trust-engine-kms-domain/target/javaspec/aes-key-use-utf8-baseline.json`, SHA-256 `3e39a8c644527f16c38d22ffd75b7115ef9659089b31481383c3a90b612754a4`.
- JavaSpec RED: `it_preserves_caller_identity_without_calculating_wire_byte_length` failed against the old domain constructor because it rejected the caller identity before serialization. Report: `trust-engine-kms-domain/target/javaspec/aes-key-use-utf8-red.json`, SHA-256 `5e56bb099dce381d36740447fd4fcf7da50da0af2ca7e0db2edb817c5f151eb1`.
- Acceptance RED: the two new Gherkin scenarios parsed and ran; the exact-boundary case passed, while the four invalid-identity examples failed because the old domain constructor rejected them before infrastructure admission. Log: `/tmp/pki-aes-key-use-utf8-acceptance-red-domain.log`, SHA-256 `b44d0bbb99f44d0093a78f8116c8fa70496433121f0282050e3753ea1b788665`.
- Focused JavaSpec GREEN: the new behavior example passed. Report: `trust-engine-kms-domain/target/javaspec/aes-key-use-utf8-focused-green.json`, SHA-256 `982af7f8aeccb61932d8fd8ce49d10708d7ed7cc4893a7176a9ed5da9db406e0`.
- Full `AesKeyUseAuditEventSpec`: **2/2 examples passed**. Report: `trust-engine-kms-domain/target/javaspec/aes-key-use-utf8-final.json`, SHA-256 `b9b6816cf7e613b4ac7f9e65ae674194f9da28c8031d1a6319a9f6c8596c6fa2`.
- Focused `REQ-KMS-ENCRYPTION-007` acceptance: **12 scenarios / 126 steps passed**, including exact 512-byte round-trip and pre-mutation rejection of 513-byte/malformed identities. Log: `/tmp/pki-aes-key-use-utf8-acceptance-green.log`, SHA-256 `0f44e66ba95fe1bc36d57dad30c9c6ba6b38ae9243bc0bed479bb45c099b1794`.

## Verification

- `mvn -B -pl trust-engine-kms-infrastructure -am test`: **64 KMS domain tests passed** and the affected KMS infrastructure reactor build succeeded. Log: `/tmp/pki-aes-key-use-utf8-infrastructure.log`, SHA-256 `bdfbdcda7f6b39c63a07dce28773a55013a4a525d27af2858e192a7e50160027`.
- Architecture suite: **26 tests passed**, including `aes_key_use_audit_event_does_not_encode_utf8`. Log: `/tmp/pki-aes-key-use-utf8-architecture.log`, SHA-256 `958eef14436bddb4a9effe8d387ca58ddda5f0bdcc8e4c1dfdbc5e73decab756`.
- Source scan found no `java.nio.charset`, `strictUtf8Length`, `MAXIMUM_CALLER_IDENTITY_BYTES`, or 512-byte wire-bound description in the domain event or its exception. `git diff --check` passed.
- Full root `mvn -B test -DskipITs=false`: all **23 reactor projects passed** after this and the policy-denial UTF-8 slice. Log: `/tmp/pki-full-maven-20261021-kms-utf8-two-slices.log`, SHA-256 `1572709e0365bbad75d27b3498a4d325b7c2b627fb041034a6b74850250d0c84`.

The two remaining KMS domain UTF-8 checks are `KeyHandle` and `SigningRequestBinding`; neither is resolved by this receipt. No requirement status is promoted.
