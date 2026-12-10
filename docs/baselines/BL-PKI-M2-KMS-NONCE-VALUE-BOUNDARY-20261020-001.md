# PKI M2 KMS Nonce Value Boundary

**Baseline ID:** `BL-PKI-M2-KMS-NONCE-VALUE-BOUNDARY-20261020-001`  
**Status:** Implemented and validated for domain value ownership and preserved nonce bytes; serialization-delegation debt remains open.  
**Date:** 2026-10-20

## Scope and decision

This slice traces to ADR 0013 and `REQ-KMS-ENCRYPTION-005` / `REQ-KMS-ENCRYPTION-006` in `features/kms/key-encryption.feature`. `NonceFixedField` is now an immutable 64-bit domain value, and `NonceHighWater` / `NonceAuthorityState` make reservation decisions from semantic values rather than constructing raw nonce bytes. `NonceAuthority` remains an immutable value object. These types have no independent identity and are not repositories, aggregates, or event stores.

The 12-byte AES-GCM nonce remains an infrastructure representation: `NonceCodec.encodeNonce` emits the fixed field followed by the selected unsigned 32-bit counter in network byte order. `ByteBuffer`'s default big-endian encoding preserves the existing fixed-eight-byte-plus-counter-four-byte contract, including counter `0xffffffff`. The authority-file fixed field remains the same eight network-order bytes; lifecycle/custody journal shape, active state filename format, allocation order, exhaustion semantics, and application port result are unchanged. No feature text or requirement status changed.

The old byte-array length invariant and `InvalidNonceFixedFieldException` were removed from the domain because an eight-byte value is represented directly by `long`; all 64-bit patterns, including negative Java `long` bit patterns, are valid opaque fixed-field values. Infrastructure continues to reject malformed persisted field lengths before reconstructing domain values.

## RED and baseline evidence

Before the production change, the JavaSpec example requiring the semantic `long` component failed against the existing byte-array component. The recorded runner report is `trust-engine-kms-domain/target/javaspec/nonce-fixed-field-boundary-red.json`: **1 failed, 0 broken**, with `Expected equality(long) but got class [B`. This is a meaningful behavioral-shape failure, not a compilation or launcher failure.

The existing `NonceHighWaterSpec` baseline was green before changing the subject: `trust-engine-kms-domain/target/javaspec/nonce-high-water-boundary-baseline.json` reports **1 passed, 0 failed**.

## Changes

- Replaced `NonceFixedField(byte[])` and its defensive-copy/equality implementation with the immutable `NonceFixedField(long)` value.
- Kept high-water range validation and terminal exhaustion in the domain; reservations now return semantic fixed-field and counter values instead of a byte array.
- Kept authority state invariants and transitions in `NonceAuthorityState`; the infrastructure adapter translates a successful decision into the unchanged 12-byte provider nonce.
- Updated the authority codec and custody recovery reconstruction to preserve the same network-order field bytes; updated acceptance fixtures to assert the semantic field value.
- Removed the now-obsolete domain exception for byte-array length validation. Added no compatibility alias, format migration, Gherkin change, or requirement promotion.

## GREEN evidence

Focused JavaSpec runs in `trust-engine-kms-domain` passed for `NonceFixedField` (**1/1**), `NonceHighWater` (**1/1**), `NonceAuthorityState` (**4/4**), and `NonceAuthority` (**1/1**). The complete KMS domain Maven module passed **92 examples, 0 failures, 0 errors**.

`./scripts/verify-kms-acceptance-tests` passed: **891 Surefire executions, 0 failures/errors, 612 skipped**. The acceptance output specifically reports `REQ-KMS-ENCRYPTION-005` **37 scenarios / 1369 steps passed** and `REQ-KMS-ENCRYPTION-006` **1 scenario / 10 steps passed**; existing checks cover exact fixed-field bytes and big-endian counters. The acceptance fixtures and production adapters compile against the new domain value.

The architecture suite passed **14 rules, 0 failures** using:

```text
mvn -B -pl trust-engine-architecture-tests -am test \
  -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false
```

Full-reactor validation passed all **23 projects** with `mvn -B test -DskipITs=false`. Captured log: `/tmp/pki-full-maven-20261020-nonce.log`; SHA-256: `9c6aa833d6d7956bc0810c392183947e6da15d2958ac149a8421bf7e4651d349`.

## Remaining boundary debt

The manual binary codec `NonceCodec` and active filename/state serializer `NonceAuthoritySerializer` remain infrastructure-owned, manually encoded/parsed, and TODO-marked. This slice relocates nonce byte construction out of the domain; it does not claim general serialization compliance or close D-008. Partial requirement declarations and dedicated partial-profile observations are unchanged.
