# KMS Signing-Fingerprint 256-Bit Domain Representation

**Baseline ID:** `BL-PKI-M2-KMS-SIGNING-FINGERPRINT-256-BIT-DOMAIN-REPRESENTATION-20261024-001`

**Status:** Implemented and validated for the fingerprint's domain representation and fixed-width codec boundary; `REQ-KMS-KEY-AUDIT-002/010` remain `@partial`.
**Date:** 2026-10-24

## Scope and requirement trace

This slice follows ADR 0011 and the signing-result binding contract in `features/kms/key-audit.feature`, particularly `REQ-KMS-KEY-AUDIT-002` and `REQ-KMS-KEY-AUDIT-010`. The domain fingerprint is an immutable 256-bit value; its 32-byte big-endian encoding remains a serialization concern at the application/infrastructure boundary. The new 31- and 33-byte examples verify rejection of noncanonical encoded lengths. Requirement tags and statuses were not changed.

## RED evidence

Added an ArchUnit rule forbidding byte-array fields, constructors, and methods on `SigningRequestFingerprint`. Before changing the production representation, `ArchitectureRulesTest` failed exactly this rule: **91 tests, 1 failure, 0 errors**. Log: `/tmp/pki-kms-signing-fingerprint-domain-bytes-architecture-red-20261024.log`; SHA-256: `4d874b07a0076551eb907944a82e2e82a2b4c455df1250ba4d4cbd8cdb06948c`.

## Changes

- Replaced the domain record's byte-array component with four immutable `long` words, preserving all 256 bits and value equality/hash behavior.
- Added application-owned `SigningRequestFingerprintCodecPort` and infrastructure `FixedWidthSigningRequestFingerprintCodecAdapter`. The adapter preserves the established 32-byte big-endian representation and rejects null or wrong-length encoded input.
- Routed signing fingerprint computation and the restricted-local and event-sourced signing-result serialization paths through the codec. The established fingerprint preimage and serialized bytes are unchanged.
- Added a JavaSpec for all-word preservation and value semantics, plus tagged Gherkin cases proving rejection of 31- and 33-byte terminal-payload fingerprints.
- Added an ArchUnit rule preventing domain byte-array storage or exposure on this value.

## Verification

- Architecture GREEN: **91/91 tests passed**. Log: `/tmp/pki-kms-signing-fingerprint-domain-bytes-architecture-green-20261024.log`; SHA-256: `a1f714eae8f92840b3bbbe61c59ec960f80989f3188415d2c7b8ea276cfa95bb`.
- Focused JavaSpec: `SigningRequestFingerprintSpec` passed its single example. Log: `/tmp/pki-kms-signing-fingerprint-words-javaspec-green-20261024.log`; SHA-256: `3defcfbb179b40199aafb72b3a6d7f67cd79e1c84b72123055825f94714f415b`.
- KMS domain module: **65 tests passed, 0 failures/errors**. Log: `/tmp/pki-kms-signing-fingerprint-domain-words-module-green-20261024.log`; SHA-256: `88d400faef2041120e2bfaf89c6bd461f91df9ec2158b65b508999d5c124486f`.
- Focused KMS key-audit acceptance: **54 scenarios / 796 steps passed**, including both 31- and 33-byte rejection cases. Log: `/tmp/pki-kms-signing-fingerprint-acceptance-green-20261024.log`; SHA-256: `c0927155bc5aea88888a69ee509f626e0ffa10ba90a436781cfd0774e86e83cb`.
- The `partial-acceptance` profile's focused key-audit runner observed **49 passed, 2 undefined** scenarios (772 steps: 734 passed, 36 skipped, 2 undefined); both new fingerprint examples passed. The undefined scenarios concern process locking and initial request time. This is observational, not a green aggregate acceptance gate; D-019 remains unresolved. Log: `/tmp/pki-kms-fingerprint-partial-acceptance-20261024.log`; SHA-256: `5329331952c37846859c51c1c3d978f11535e9b1c5a43f65312e8c3cde9915ba`.
- Fresh full `mvn -B test -DskipITs=false`: all **23 reactor projects passed**; architecture tests passed 91/91. Log: `/tmp/pki-full-maven-kms-fingerprint-256bit-domain-representation-20261024.log`; SHA-256: `08a45c14ee8135b6ac69ec8e39f04d6d2bc93718d55b95821c8d2e6096bc476e`.
- Fresh requirement execution matrix: 21 feature files, 194 unique requirement IDs, 241 scenario definitions, 506 expanded cases, 244 requirement-scenario mappings, and 512 requirement-case mappings. Six existing `@implemented-and-validated` declarations still lack executed evidence; no runner is dormant. Output: `/tmp/pki-requirement-matrix-20261024-kms-fingerprint-256bit.txt`; SHA-256: `0a51db9332c29c8394d9f6c5b136dca5c887a0e2840de7fdce348f024b1bd756`.

No requirement was promoted. The feature scenarios remain `@partial`; passing focused or full-reactor tests do not establish deployed/runtime support or resolve unrelated acceptance gaps.

## Remaining domain-purity scope

The KMS domain still carries `byte[]` in `SigningSuccessResult`. This slice does not resolve the remaining manually encoded signing-journal formats or D-008 serialization-delegation debt. X.509 issuance still has byte-oriented TBS/signing contracts and domain-owned issuance orchestration. Durable storage, runtime authentication/authorization, and API exposure are outside this slice.
