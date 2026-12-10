# KMS Prehashed-Digest Application Ownership

**Baseline ID:** `BL-PKI-M2-KMS-PREHASHED-DIGEST-APPLICATION-OWNERSHIP-20261024-001`

**Status:** Implemented and validated for application ownership of caller-supplied SHA-256 digest admission; `REQ-KMS-SIGNING-006/007` declarations remain unchanged.
**Date:** 2026-10-24

## Scope and requirement trace

This boundary slice follows the sign-prehashed contract in `features/kms/key-signing.feature`, especially `REQ-KMS-SIGNING-006` (accept and sign exactly the caller-supplied SHA-256 digest without hashing again) and `REQ-KMS-SIGNING-007` (reject any digest length other than 32 bytes). The feature statuses remain `@implemented-and-validated`; no requirement was promoted.

The input byte wrapper and its invalid-length error are application trust-boundary types, not KMS domain state. `Sha256PrehashedDigest` and `InvalidDigestLengthException` now live in `trust-engine-kms-application`. The use case validates the input before key recovery/provider delegation; the provider port and JCA infrastructure adapter use the application-owned type. Its 32-byte admission, defensive copies, and content-based equality/hash implementation are preserved. The Gherkin scenario additionally verifies that an exposed byte-array copy cannot mutate the digest used for signing and that the caller's input remains unchanged.

## RED evidence

Added an ArchUnit rule requiring `Sha256PrehashedDigest` to reside in the KMS application package. Before moving production types, `ArchitectureRulesTest` failed exactly that rule: **90 tests, 1 failure, 0 errors**. Log: `/tmp/pki-kms-prehashed-boundary-architecture-red-20261024.log`; SHA-256: `f4f9764b64cc98604992da5d5db7ce9adaf03a4276e3d42321ea718a39a7b519`.

## Changes

- Moved `Sha256PrehashedDigest` and `InvalidDigestLengthException` from KMS domain to KMS application.
- Updated `SignPrehashedUseCase`, `PrehashedSigningProviderPort`, `JcaPrehashedSigningAdapter`, and acceptance glue to use the application-owned types; no KMS domain type or infrastructure provider is imported into another bounded context.
- Added the ArchUnit ownership guard and a Gherkin assertion that caller digest bytes remain unchanged after signing. The acceptance provider mutates only an exposed defensive copy before delegating.
- Removed the former domain JavaSpec subject because the value is now application-owned; existing Gherkin covers exact digest length, provider delegation without rehashing, independent signature verification, and caller-input preservation.

## Verification

- Pre-change KMS signing baseline: **9 scenarios / 111 steps passed**. Log: `/tmp/pki-kms-prehashed-boundary-acceptance-baseline-20261024.log`; SHA-256: `0aa9254ec2ce5481aa1f98dff0fd541586e1dc9e86ee58b586d218f80e7d07f3`.
- Selected KMS signing Gherkin after the move: **9 scenarios / 112 steps passed**. Log: `/tmp/pki-kms-prehashed-boundary-acceptance-green-clean-20261024.log`; SHA-256: `021f7d6c8011788da924136803c4e8284d850c1593a9350dc546ea794690c0ba`.
- KMS domain module: `mvn -B -pl trust-engine-kms-domain clean test` passed **65 tests, 0 failures/errors**. Log: `/tmp/pki-kms-prehashed-boundary-domain-green-20261024.log`; SHA-256: `f31daf4d5c63c1ef448d2e158349dcca22425ec6cc6faf58df2542436dc82327`.
- Architecture: **90/90 rules passed**. Log: `/tmp/pki-kms-prehashed-boundary-architecture-green-20261024.log`; SHA-256: `b784bbf656677d8cba0d9e0fcbfe6aaefc0e4a0f4a2f61c4df68771b653a2a5c`.
- Source ownership scan found no application-layer or moved prehashed-digest references in `trust-engine-kms-domain/src/main/java`.
- Fresh requirement-execution matrix: 21 feature files, 194 unique IDs, 240 scenario definitions, 504 expanded cases; six existing `@implemented-and-validated` declarations still lack executed evidence and no runner is dormant. This slice changed no requirement tags. Output: `/tmp/pki-requirement-matrix-20261024-kms-prehashed-ownership.txt`; SHA-256: `be54eec3bba4e16736ef03377a0657c52126a68dd91c95c33819ea96b3687de2`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects passed**. The full run also reports KMS domain 65/65, the selected sign-prehashed coverage at 9/112, and architecture 90/90. Log: `/tmp/pki-full-maven-kms-prehashed-application-boundary-20261024.log`; SHA-256: `870cb3aafb32c514a769fdd16e9235ba42c186726a1a475d4cf1ae114eeae939`.
- The first incremental build after removing the domain JavaSpec hit stale generated `*SpecSupport` under `target`; a clean selected-reactor rerun regenerated sources and passed. No generated files were edited by hand.

## Remaining domain-purity scope

The KMS domain still has `byte[]` in `SigningSuccessResult` and `SigningRequestFingerprint`. The X.509 domain still has SPKI/signature/TBS byte arrays, issuance/signing orchestration, and placeholder public-key bytes. This slice does not close those boundaries, change API exposure, or alter requirement status.
