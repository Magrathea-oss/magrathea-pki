# KMS KeyHandle Application Admission Port — 2026-10-21

## Scope and decision

**Current reconciliation (2026-10-21):** This receipt describes the intermediate admission-port slice when the domain constructor still enforced the 255-byte UTF-8 bound. After auditing the production construction paths, the bound was removed from domain `KeyHandle` while strict infrastructure admission and parser bounds were retained. See `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001` for the follow-up RED/GREEN evidence and current boundary status.

This bounded slice moves raw textual KeyHandle admission in `KmsKeyHandler` behind an application-owned `KeyHandleAdmissionPort`. The infrastructure `StrictUtf8KeyHandleAdmissionAdapter` applies strict UTF-8 encoding and the existing 1–255-byte bound before returning the PKI-independent KMS `KeyHandle`. The adapter reuses the infrastructure `KeyHandleCodec`; malformed UTF-16, empty tokens, and over-limit byte sequences are mapped to the application-owned `KeyHandleAdmissionException` without echoing the input.

The boundary classifications are:

- `KeyHandle`: KMS domain identity/value object; still retains its existing constructor checks in this slice.
- `KeyHandleAdmissionPort`: application inbound boundary contract for untrusted raw text.
- `StrictUtf8KeyHandleAdmissionAdapter` / `KeyHandleCodec`: KMS infrastructure encoding and admission implementation.
- `KmsKeyHandler`: inbound adapter delegates raw path tokens to the port before the get, destroy, sign, and verify use cases.

At the time of this intermediate slice, the domain constructor still repeated the byte-bound check; the follow-up receipt documents its later removal after parser and serializer path validation. No endpoint bean or route was wired or exposed; runtime KMS APIs remain deferred pending trusted authentication and authorization. No requirement status was changed.

## Requirement trace and semantic evidence

The scenarios in `features/kms/key-handle-admission.feature` trace to `REQ-KMS-ENCRYPTION-001`, which remains `@partial`. They verify exact preservation at 255 strict UTF-8 bytes and typed rejection for 256 bytes, malformed high/low UTF-16 surrogates, and an empty token. The feature is separate from the seven-glue AES feature so its partial validation mode does not multiply D-019 undefined observations across unrelated runner glue roots. No feature text is duplicated.

## RED/GREEN evidence

- **RED:** Added `kms_handler_admits_raw_key_handle_through_application_port` to `ArchitectureRulesTest`. Before the production change it failed, identifying all four raw `new KeyHandle(keyId)` calls in get, destroy, sign, and verify. Log: `/tmp/pki-keyhandle-admission-architecture-red.log`, SHA-256 `cf26a7a2229b96d4325ca149b34c482b2d044e265e4df1525be790e7347b4d65`.
- **GREEN architecture:** `ArchitectureRulesTest` passed 31/31. Log: `/tmp/pki-keyhandle-admission-architecture-green.log`, SHA-256 `9d49b96be2ea7aa9cd366ecd2be78c3080af75ac36c688b412c14f4250b63fbb`.
- **Focused Gherkin:** `KmsKeyHandleAdmissionCucumberTest` passed 5 scenarios / 24 steps; the existing `KmsCanonicalEncryptionCucumberTest` passed 3 scenarios / 48 steps. Log: `/tmp/pki-keyhandle-admission-cucumber-final.log`, SHA-256 `eb8e3cf6310207e8663c8d68a09bf0461f18d305877c8d4fe90a7d5ae0864ec5`.
- **Full reactor:** `mvn -B test -DskipITs=false` passed all 23 reactor projects. Log: `/tmp/pki-full-maven-20261021-kms-key-handle-admission-final.log`, SHA-256 `19fd16e66ff20f3ce3ead7591536c28abdd299846ecb0e1a1ccff8a8bcfd211f`.
- **Partial profile:** The profile completed with 119 passed, 389 undefined, 16 errors, no failed examples, and 536 filtered. This is not a green acceptance gate or promotion evidence. The new `KmsKeyHandleAdmissionPartialScenario` passed all five selected cases. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-key-handle-admission-final.log`, SHA-256 `fb160b4f3641524575dc85540b80699f8203c8888b67b0191174aac47c1791a8`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-key-handle-admission-final.log`, SHA-256 `1cfba93b81e99db983f94044161dc3b8c87889a4b8c429b83aaaa30e9fc1b815`.
- **Inventory:** 20 feature files, 194 unique requirement IDs, 209 scenario definitions, and 468 expanded cases. The 22 partial runners are current with no stale or missing files. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-key-handle-admission-final.txt`, SHA-256 `249adf96bcb10fe03bf84a101fcf76ed9f360cb7ecb19f0a686f8ba7b05b7cb6`; runner verification: `/tmp/pki-keyhandle-admission-runner-verify-final.log`, SHA-256 `b0356696e34a395ed7fd402b9bffe5f7ebf0e2ceac9c3bac062c6f1540c03bd1`.
- **Whitespace check:** `git diff --check` and explicit trailing-whitespace checks for all new/generated files passed.

The full architecture/domain audit, remaining KMS serialization/parser checks, and the `SigningRequestBinding` UTF-8 boundary remain open.
