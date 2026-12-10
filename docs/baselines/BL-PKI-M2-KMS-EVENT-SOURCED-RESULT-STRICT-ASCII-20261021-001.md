# BL-PKI-M2-KMS-EVENT-SOURCED-RESULT-STRICT-ASCII-20261021-001

## Scope and ownership

- Requirement trace: ADR 0011; `REQ-KMS-KEY-AUDIT-002` and `REQ-KMS-KEY-AUDIT-010` in `features/kms/key-audit.feature`. Both remain `@partial`; this receipt does not promote either requirement.
- Owner: `trust-engine-kms-journal-es` infrastructure codecs.
- Added bounded strict-ASCII decoding for the persisted intent commitment, operation-kind token, signing-scheme token, and failure-code token. `ResultEncoder` now strictly encodes the failure-code token as well.
- Valid protocol fields preserve the existing bytes, field order, bounds, and journal versions. Malformed non-ASCII bytes fail at the ASCII parser boundary before a request binding or result is returned.
- Added Gherkin examples for malformed commitment, operation-kind, signing-scheme, and failure-code fields, plus architecture rules against replacement decoding/encoding. Manual journal codecs remain D-008 debt and now carry explicit replacement TODO markers.

## RED evidence

- Architecture baseline before the new rules: 57 rules passed.
- Architecture RED: the new decoder and result-encoder rules failed against replacement-based codec calls (`TerminalPayloadDecoder`, `ResultDecoder`, and `ResultEncoder`). Command: `mvn -B -pl trust-engine-architecture-tests -am -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false test`.
- Cucumber RED: 50 scenarios / 748 steps; 48 scenarios and 746 steps passed, while both malformed-ASCII scenarios failed because the decoders returned generic `Unknown operation kind` / `Unknown failure code` instead of rejecting the bytes as malformed ASCII. Log: `/tmp/pi-bash-d9663385ff3911a4.log`, SHA-256 `1e80fa2f4cdeae0cb85a99ff500a3b4a241ea4a8eee8472b84d4765d5406a72c`.

## GREEN evidence

- Focused key-audit Cucumber runner: 52 scenarios / 772 steps passed. Log: `/tmp/pki-kms-key-audit-cucumber-20261021-kms-journal-strict-ascii.log`, SHA-256 `d3728de2c5477096b86596c89182f1f05fa69de13242eb2840c68f8aeb9af2dc`.
- Architecture suite: 60/60 tests passed, including strict decoder and encoder rules. Log: `/tmp/pki-architecture-20261021-kms-journal-strict-ascii.log`, SHA-256 `5bafd2dd5d314e7a962c5ffcf84c89e1a8fa38693843475b07991c502d30aa5e`.
- Full reactor: all 23 projects passed with `mvn -B test -DskipITs=false`. Log: `/tmp/pki-full-maven-20261021-kms-journal-strict-ascii.log`, SHA-256 `73b114b1bb5d5d7057a2ebe13875e3ed8247257339e719a6c619554a66eb73a5`.
- Partial acceptance remains observational: 148 passed, 0 failed, 488 undefined, 16 errors, and 544 filtered. The key-audit partial runner observed 47 passed and 2 undefined. Report: `/tmp/pki-partial-acceptance-report-20261021-kms-journal-strict-ascii.log`, SHA-256 `42b6e3439c6e3eaccf2454ea2605d66cb3ec07147b6dcdce34d2261fe8fcd50d`.
- Requirement matrix regenerated twice with identical output: 237 scenario definitions / 501 expanded cases. SHA-256 `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a`. Requirements remain `@partial`.

## Audit boundary and remaining debt

- `SigningOperationId` enforces a canonical Base64URL alphabet; operation-kind and signing-scheme tokens come from closed enums; the remaining `FrameConstants` US-ASCII encodings are fixed ASCII literals. These are invariant-valued fields, not unchecked decoded input, and their existing byte layout is unchanged.
- No OCSP, CRL, PKI ACL, authentication, endpoint, or requirement-status change is included. The custom event-sourced journal remains a manual format pending the D-008 parser/encoder replacement.
