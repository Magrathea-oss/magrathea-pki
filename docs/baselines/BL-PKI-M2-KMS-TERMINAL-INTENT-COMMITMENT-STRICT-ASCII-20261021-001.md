# BL-PKI-M2-KMS-TERMINAL-INTENT-COMMITMENT-STRICT-ASCII-20261021-001

## Scope and ownership

- Requirement trace: ADR 0011 and `REQ-KMS-KEY-AUDIT-002` (`features/kms/key-audit.feature`). The requirement remains `@partial`; this receipt records one infrastructure boundary slice only.
- Owner: `trust-engine-kms-journal-es` infrastructure codec, `TerminalPayloadEncoder`.
- The persisted intent commitment is already defined by `FrameCommitment.requireCommitment` as exactly 64 lowercase hexadecimal ASCII characters. The encoder now validates that grammar and strictly encodes the commitment before allocating its payload buffer. `TerminalPayloadFieldWriter` strictly encodes the operation-kind and signing-scheme tokens with a US-ASCII `CharsetEncoder` configured to report malformed or unmappable text.
- Valid ASCII fields preserve their existing bytes and wire layout. The terminal encoder and bounded field writer remain below the repository's 50 non-Javadoc source-line guideline.
- An ArchUnit rule prevents replacement-based `String.getBytes(Charset)` calls from returning to `TerminalPayloadEncoder`.

## RED evidence

- Feature scenario: `Reject a non-ASCII intent commitment before encoding a signing terminal payload`.
- Before the production change, `"a".repeat(63) + "é"` was replacement-encoded as ASCII and a payload was returned instead of an `IOException`.
- Command: `mvn -B -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeyAuditCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test`.
- Result: 48 scenarios; 47 passed, 1 failed at the new rejection assertion. Log SHA-256: `11f40b59871f1c3b7d2e0e0c85c688dbeb59100cf4f2387ebdd5869f5a539709`.
- The new architecture rule also failed before implementation, identifying all three replacement-encoding call sites in `TerminalPayloadEncoder`. Log SHA-256: `5529c1473f3cebff532525afe465312bca30631298f23b56ef1358f1d55965ed`.

## GREEN evidence

- Focused KMS key-audit Cucumber runner: 48 scenarios / 724 steps passed. Log SHA-256: `fc849492aa5a871d0bdd7570f5ec165dcf531200d53d02c385bfc0342a7c1b58`.
- Architecture rules: 55 tests passed, including the strict-ASCII encoder boundary. Log SHA-256: `82a02792de0f889baa30427db9d76abc2ac7660906573e15d37d169c4fbfb6d3`.
- Full Maven reactor: all 23 projects passed with `mvn -B test -DskipITs=false`. Log SHA-256: `c1dd82e976cda9166a7316cafe2fc8073bcd8d91128b060f90b16b0f85b09a23`.
- Applicable partial-acceptance observation: the KMS key-audit partial runner recorded 43 passed, 0 failed, 2 undefined, and 78 filtered. Across the observational profile: 143 passed, 0 failed, 473 undefined, 16 errors, and 544 filtered. Undefined glue and tolerated errors remain observability gaps, not promotion evidence. Report SHA-256: `749917ed160a8a5d786bb1c6ab0452e0fa5841b5c951eaa3edb795e1b574bf1e`.
- Refreshed requirement matrix is reproducible and reports 234 scenario definitions, 496 expanded cases, and 22 partial runners. Output SHA-256: `6cb7b46acb83367d4334f6e908a2711263f7e65a3a7e62c43b2b2455a4462c94`.
- `TerminalPayloadEncoder` has no replacement-based UTF-8/ASCII `String.getBytes` calls. `git diff --check` and `git diff --cached --check` passed.

## Status and remaining debt

- No requirement status was promoted. The KMS audit requirement remains `@partial`.
- This slice does not replace the manually encoded journal format with a standards-based parser/encoder and does not close the tracked D-008 serialization debt. Signing-journal durability, runtime exposure, and other partial requirements remain outside this evidence.
