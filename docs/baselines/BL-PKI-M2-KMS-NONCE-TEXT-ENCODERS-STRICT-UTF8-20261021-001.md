# KMS Nonce Authority v1 — Shared Strict Text Encoding — 2026-10-21

## Scope and requirement trace

The immutable Nonce Authority v1 path now shares `NonceAuthorityTextEncoder`, which uses `CharsetEncoder` with malformed and unmappable input set to `REPORT`:

- `NonceCodec` strictly encodes KeyHandle UTF-8 and enforces the existing 1–255-byte authority-field bound. Its US-ASCII format constants use the same strict encoder.
- `NonceAuthoritySerializer` strictly encodes directory-name KeyHandle UTF-8 and enforces the 1–255-byte digest-input bound. Its directory/state-name domains use strict US-ASCII. The existing unsigned-u16 length and SHA-256 inputs, directory basename, immutable format bytes, and checksums are unchanged for valid input.

Four Gherkin cases under partial `REQ-KMS-ENCRYPTION-005` cover exact multi-byte authority bytes and round-trip, malformed UTF-16 rejection at authority encoding, exact multi-byte directory digest, and malformed UTF-16 rejection before directory hashing. ArchUnit rules prohibit replacement-based `String.getBytes(Charset)` in both production serializers. No requirement status changed; `REQ-KMS-ENCRYPTION-005` remains `@partial`.

`KeyHandle` retains its domain UTF-8 guard because other admission/serialization paths still require independent evidence. These changes cover only the two Nonce Authority v1 paths. Hand-written binary/path/state formats remain TODO-marked D-008 debt; no general serialization-compliance, migration, or broader allocator guarantee is claimed.

## RED/GREEN and verification evidence

- **Baseline before the directory slice:** `KmsNonceAllocationCucumberTest` passed with the prior authority-only cases (76 Cucumber cases, 0 failures/errors, 37 skipped); the architecture suite passed 44/44. See `/tmp/pki-nonce-codec-strict-utf8-final-cucumber.log` and `/tmp/pki-nonce-codec-strict-utf8-final-architecture.log` in the companion `BL-PKI-M2-KMS-NONCE-AUTHORITY-STRICT-UTF8-20261021-001` receipt.
- **RED architecture:** the new serializer rule found four replacement-encoding sites in `NonceAuthoritySerializer`; 45 rules ran, 1 failed. Log: `/tmp/pki-nonce-directory-strict-utf8-red-architecture.log`, SHA-256 `d773b012ef64778f874dff51f6f7be59dcb087ccc70d5519e27ce37fa5a56450`.
- **RED malformed-text behavior:** while the directory boundary used replacement UTF-8 encoding, the malformed UTF-16 scenario failed because no `IOException` was raised; 78 Cucumber cases, 1 failure, 37 skipped. Log: `/tmp/pki-nonce-directory-malformed-utf16-red-cucumber.log`, SHA-256 `d740afc6afaf7ef38f45bf78821b802396a4f87d944dad5b0b4fb13ca1d3b82c`.
- **GREEN focused behavior:** `KmsNonceAllocationCucumberTest` passed all four new Nonce Authority text cases; 78 Cucumber cases, 0 failures/errors, 37 skipped; Maven summary 44 tests, 0 failures/errors, 3 skipped. Log: `/tmp/pki-nonce-text-encoders-final-cucumber.log`, SHA-256 `fdf747cfa43cdc7f860782d1bfb13002a10b38934570060171db3cd12511c023`.
- **GREEN architecture:** `ArchitectureRulesTest` passed 45/45. Log: `/tmp/pki-nonce-text-encoders-final-architecture.log`, SHA-256 `706e8b1de7b71aadadb01f3255cbb7dea6bf67f14ccd05add405084696859694`.
- **Partial-runner verification:** 22 planned runners, 0 stale or missing. Log: `/tmp/pki-nonce-text-encoders-partial-runner-verify.log`, SHA-256 `45d627f83003b1de489438d97ef64c56d1d8197a8bcb52e475c0c61a4c70744f`.
- **Full reactor:** `mvn -B test -DskipITs=false` passed; `ArchitectureRulesTest` passed 45/45. Log: `/tmp/pki-full-maven-20261021-kms-nonce-text-encoders.log`, SHA-256 `3dbdd1db10991248877096dc3013e30fcb33d53ecb5e644f0c37d19adedd771a`.
- **Partial acceptance profile:** build succeeded and remains observational: 135 passed, 0 failed, 446 undefined, 16 errors, and 544 filtered. `KmsNonceAllocationPartialScenario` observed 41 passes, including all four new cases; the profile's 16 errors and undefined cases remain non-promotion evidence. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-nonce-text-encoders.log`, SHA-256 `92ab58c313806df8c20e69dc935c22a746bb92bc60f3dbaabe61e66c23effee5`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-nonce-text-encoders.log`, SHA-256 `040a0af810b4494deaa02e8e199425f5b9d1c292ff30b07cd0239db3d7d859a4`.

The current matrix records 20 feature files, 224 scenario definitions, 486 expanded cases, and 22 partial runners; six pre-existing implemented declarations still lack executed evidence and no dormant suite was found. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-nonce-text-encoders.txt`, SHA-256 `af164b76f62003606604070d21304fdc9aaf49d001bd5bef62c7fb7685f18bda`. `git diff --check` passed. This receipt records only strict UTF-8/ASCII encoding on the immutable authority and directory-namespace paths; it does not remove domain validation, close D-008, or promote `REQ-KMS-ENCRYPTION-005`.
