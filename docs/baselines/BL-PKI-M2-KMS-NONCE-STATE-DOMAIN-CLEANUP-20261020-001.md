# PKI M2 KMS Nonce Authority State Domain Cleanup

**Baseline ID:** `BL-PKI-M2-KMS-NONCE-STATE-DOMAIN-CLEANUP-20261020-001`  
**Status:** Implemented and validated for the semantic domain boundary; Nonce Authority serialization compliance remains open.  
**Date:** 2026-10-20

## Scope and decision

`NonceAuthorityState` is a Key Management value object with no independent identity. It owns the immutable authority/state/counter/token values, state invariants, reservation transition, and lifecycle closure behavior. It is not a repository, aggregate root, or event store. The durable boundary remains the existing infrastructure-owned, single-current-state Nonce Authority file; this slice changes neither its lifecycle nor its persistence pattern.

The former `NonceAuthorityStateBasename` mixed those semantics with an unused `MAGNONCE-STATE-NAME-V1` filename grammar, checksum, parser, and formatter. That obsolete codec and its format-specific exception were removed from the domain. The active `NONCE-AUTHORITY-STATE-NAME-V1` filename grammar remains in infrastructure `NonceAuthoritySerializer`; the infrastructure and acceptance code now refer to the semantic `NonceAuthorityState` type. No Gherkin text, requirement status, active filename format, or allocator-boundary failure code changed. The removed `InvalidNonceAuthorityStateBasenameException` was specific to the obsolete domain filename parser; the infrastructure parser now rejects malformed state filenames as `IOException`, which the nonce adapter maps to the same stable `ENCRYPTION_NONCE_ALLOCATION_FAILURE` at the allocator boundary.

The slice traces to ADR 0013 and `REQ-KMS-ENCRYPTION-005` state-invariant/reservation/closure cases in `features/kms/key-encryption.feature`. Requirements tagged `@partial` remain unchanged: infrastructure serialization is still hand-coded and TODO-marked, so this receipt does not claim serialization compliance or requirement promotion.

## RED and baseline evidence

Before production changes, the architecture rule failed on the obsolete domain type:

```text
mvn -B -pl trust-engine-architecture-tests -am test \
  -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false
```

Result: **13 rules, 1 failure**. `kms_domain_no_basename_types` reported `NonceAuthorityStateBasename` in the KMS domain. This was the intended architectural RED, not a compilation or environment failure.

The pre-change KMS-domain baseline was green:

```text
mvn -B -pl trust-engine-kms-domain clean test
```

Result: **97 JavaSpec examples, 0 failures, 0 errors**.

## Changes

- Renamed the semantic value object and its JavaSpec to `NonceAuthorityState` / `NonceAuthorityStateSpec`.
- Removed domain filename formatting, parsing, checksum construction, legacy namespace constants, and `InvalidNonceAuthorityStateBasenameException`.
- Preserved state invariants, nonce allocation, exhaustion, close/idempotence semantics, and immutable reservation values.
- Updated infrastructure and KMS acceptance references; `NonceAuthoritySerializer` remains the active filename codec.
- Added no compatibility alias, migration path, serialization adapter, new TODO, or requirement-status change.

## GREEN evidence

```text
mvn -B -pl trust-engine-kms-domain clean test
```

Result: **97 JavaSpec examples, 0 failures, 0 errors**.

```text
./scripts/verify-kms-acceptance-tests
```

Result: **BUILD SUCCESS**; 891 Surefire executions reported, 0 failures, 0 errors, 612 skipped. The default acceptance run specifically validated `REQ-KMS-ENCRYPTION-005` at **37 scenarios / 1369 steps passed** and `REQ-KMS-ENCRYPTION-006` at **1 scenario / 10 steps passed**.

```text
mvn -B -pl trust-engine-architecture-tests -am test \
  -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false
```

Result: **13 architecture rules, 0 failures**.

The selected acceptance evidence does not execute the dedicated partial-profile runners and does not change their status. A full-reactor validation and `git diff --check` remain separate required gates.

## Failure-semantics follow-up

The former parser exception exposed code `INVALID_NONCE_AUTHORITY_STATE_BASENAME` and message `NONCE authority-state basename is invalid`. That exception belonged to the filename codec being removed, not to semantic `NonceAuthorityState` failures. The new domain value reports invalid constructor/transition state as `IllegalArgumentException("Invalid nonce authority state")`. Infrastructure filename parsing reports `IOException("Invalid nonce authority state filename")`; `RestrictedLocalNonceAuthorityAdapter.execute` maps that parse failure to `EncryptionNonceAllocationFailureException`, preserving the Gherkin-required allocator result `ENCRYPTION_NONCE_ALLOCATION_FAILURE` and message `Encryption nonce allocation is unavailable`. Thus the internal filename-parser exception type/code/message changed, but the declared allocator-boundary failure classification did not. No compatibility alias was added.

Fresh evidence from `./scripts/verify-kms-acceptance-tests` reports **BUILD SUCCESS**, 891 Surefire executions, 0 failures/errors, 612 skipped; `REQ-KMS-ENCRYPTION-005` passed **37 scenarios / 1369 steps**, including malformed filename/state failure handling, and `REQ-KMS-ENCRYPTION-006` passed **1 scenario / 10 steps**. The state-specific JavaSpec remains in the domain suite. This follow-up does not promote any partial declaration or close serialization debt.

## Remaining boundary debt

`NonceAuthoritySerializer` still manually assembles and parses the active proprietary state filename, authority bytes, and directory namespace. Its `// @TODO: replace with proper FORMAT parser/encoder` marker remains. Accordingly, D-008 and the serialization-delegation violation remain open; no serialization-compliance, production-readiness, or security-assurance claim follows from this domain cleanup.
