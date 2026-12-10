# PKI M2 KMS Identity-Token Syntax Boundary

**Baseline ID:** `BL-PKI-M2-KMS-IDENTITY-TOKEN-SYNTAX-BOUNDARY-20261020-001`

**Status:** Implemented and validated for the four canonical identity values; no wire or requirement changes.
**Date:** 2026-10-20

## Scope and decision

This slice traces to the identity grammar in `features/kms/key-policy.feature` and the caller-supplied operation identity in `features/kms/key-audit.feature` (`REQ-KMS-KEY-POLICY-001/002/005` and `REQ-KMS-KEY-AUDIT-001/002`). `PolicyId`, `PolicyRuleId`, `PolicyEvaluationId`, and `SigningOperationId` are immutable domain values. Their constructors validate the canonical unpadded Base64URL token syntax without decoding wire bytes in the domain.

The accepted grammar remains exactly 22 characters: the first 21 characters are Base64URL alphabet characters and the final character is one of `A`, `Q`, `g`, or `w`. For 16-byte unpadded Base64URL values, those four final sextets are precisely the values whose unused low four bits are zero. The value objects preserve the caller's exact token; no normalization, alternate alphabet, padding, or byte-array representation is introduced. Invalid values retain their existing typed exceptions and messages. Feature text, public identity values, status tags, and persistence/wire formats are unchanged.

## RED evidence

The new `kms_domain_does_not_decode_base64_identity_tokens` architecture rule was first run against the old implementation. It failed because KMS domain classes depended on `java.util.Base64` (22 architecture tests, 1 failure). The captured log is `/tmp/pki-kms-domain-base64-identity-red.log`, SHA-256 `3de3e96e2327e5549d20e1f66b0de02dc378b0373770cf6dbc055e43572a4910`.

## Changes

- Replaced Base64 decode/re-encode validation in the four identity values with direct syntax validation of the unchanged canonical token language.
- Expanded each focused JavaSpec to accept each valid canonical final character and reject malformed length, alphabet, padding, and noncanonical tail values.
- Added architecture rule `kms_domain_does_not_decode_base64_identity_tokens` for the full KMS domain package.
- Added no compatibility shim, new serialization format, Gherkin text, or requirement promotion.

## GREEN evidence

- Focused JavaSpec command (KMS domain, Java 21 profile) found all four specifications and passed **4/4 examples, 0 failed/broken/skipped**. Report: `trust-engine-kms-domain/target/javaspec/base64-identity-final.json`, SHA-256 `2318413452cd132c2dae4133575c0ac8a8d6474c32847df284fc71a2f32bc7e2`; generation report has no pending production stubs: `trust-engine-kms-domain/target/javaspec/base64-identity-generation.json`, SHA-256 `5c10dd2c75de5fcb8fef210118cdac1916c5d11988a80560ffbbf7e5c1d45fea`.
- Focused KMS domain Maven build passed; captured log `/tmp/pki-kms-domain-base64-identity-domain-green.log`, SHA-256 `6b72a497c4c7f6566fdc539f903fbfedc1915d5f03f5d83d6d16e406b762f385`.
- Architecture verification passed **22 rules, 0 failures**; captured log `/tmp/pki-kms-domain-base64-identity-architecture-green.log`, SHA-256 `08f4dc3119f9c92d51a89304bf2d35c672edb00d5113997e032871e8580d5518`.
- Focused acceptance passed the key-policy scenario (**1 scenario / 22 steps**) and key-audit scenarios (**29 scenarios / 512 steps**); captured log `/tmp/pki-kms-domain-base64-identity-acceptance-green.log`, SHA-256 `9f579034362ffe7f7fc1253d829d177c53be3781f15a8ba5d8d0ac2643607ec6`.
- Subsequent fresh full-reactor validation, after this slice and the CA time-boundary slice, passed all **23 reactor projects**. The KMS domain reported **63 tests** and architecture tests reported **23 tests**, with no failures/errors. Log `/tmp/pki-full-maven-20261020-final-domain-time.log`, SHA-256 `278e9d8681d524d3a40204e7b42abd3cad676a772b5c7b88cb47ab749e6f46af`.
- `git diff --check` passed after the same changes.

The key-policy requirement remains `@partial`; this identity-boundary change does not supply evidence for the broader policy workflow or promote any requirement.
