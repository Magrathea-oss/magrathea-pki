# BL-PKI-M2-KMS-RESTRICTED-RESULT-SEGMENT-STRICT-ASCII-20261021-001

## Scope and ownership

- Requirement trace: ADR 0011 and `REQ-KMS-KEY-AUDIT-010` in `features/kms/key-audit.feature`. The requirement remains `@partial`; this receipt does not promote it.
- Owner: KMS infrastructure, `RestrictedSigningResultSegments`.
- Replaced replacement-based US-ASCII encoding for both fixed segment-domain literals and the reservation commitment with `SigningReservationTextEncoder.ascii`. The commitment is validated as exactly 64 lowercase hexadecimal characters before key derivation.
- The strict path writes the encoded commitment's byte length. For every valid commitment this is 64, identical to the prior string length and bytes; valid segment names, fill derivation, nonce derivation, allocation extent, and file format are unchanged.
- Added an architecture rule preventing replacement-based text encoding from returning to this segment adapter. Existing TODOs retain the manual restricted-local journal format as D-008 debt.

## RED evidence

- The new ArchUnit rule failed before the production change and identified three `String.getBytes(Charset)` sites: the dynamic reservation commitment in `keyedBytes` and the two fixed ASCII format-domain literals. Command: `mvn -B -pl trust-engine-architecture-tests -am -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false test`.
- The failure was an architecture-boundary RED; all three inputs were converted to strict ASCII without changing valid input bytes.

## GREEN evidence

- Focused key-audit Cucumber runner: 52 scenarios / 772 steps passed, including existing restricted journal commit, reopen, retry, and recovery behavior. Log: `/tmp/pki-kms-key-audit-cucumber-20261021-kms-journal-strict-ascii.log`, SHA-256 `d3728de2c5477096b86596c89182f1f05fa69de13242eb2840c68f8aeb9af2dc`.
- Architecture suite: 60/60 tests passed, including the restricted result-segment rule. Log: `/tmp/pki-architecture-20261021-kms-journal-strict-ascii.log`, SHA-256 `5bafd2dd5d314e7a962c5ffcf84c89e1a8fa38693843475b07991c502d30aa5e`.
- Full reactor: all 23 projects passed with `mvn -B test -DskipITs=false`. Log: `/tmp/pki-full-maven-20261021-kms-journal-strict-ascii.log`, SHA-256 `73b114b1bb5d5d7057a2ebe13875e3ed8247257339e719a6c619554a66eb73a5`.
- Partial acceptance remains observational: 148 passed, 0 failed, 488 undefined, 16 errors, and 544 filtered. Report SHA-256: `42b6e3439c6e3eaccf2454ea2605d66cb3ec07147b6dcdce34d2261fe8fcd50d`.
- The reproducible requirement matrix remains at 237 scenario definitions / 501 expanded cases; `REQ-KMS-KEY-AUDIT-010` remains `@partial`.

## Status and remaining debt

This is strict-text hardening at an existing infrastructure persistence boundary, not evidence of production key management, WORM assurance, runtime exposure, or complete signing-journal support. The custom journal format remains manual D-008 debt.
