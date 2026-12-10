# KMS Key-Audit Serializer Strict UTF-8 — 2026-10-21

## Scope and requirement trace

`KeyAuditRecordSerializer` now has one strict UTF-8 encoder for all textual fields in both ordinary key-audit frames and AES key-use frames. It rejects malformed UTF-16 using a JDK encoder configured with `CodingErrorAction.REPORT`, while preserving the existing 1–1024-byte field bounds and the exact encoded bytes for valid Unicode. The previous helper used replacement encoding; duplicate strict/permissive helpers have been consolidated. A new ArchUnit rule prevents reintroducing `String.getBytes(Charset)` replacement encoding in this serializer.

The slice traces to `REQ-KMS-KEY-AUDIT-003`, `REQ-KMS-KEY-AUDIT-005`, `REQ-KMS-ENCRYPTION-007`, and ADR 0014 / D-M2-01. Existing Gherkin scenarios for malformed destruction caller and operation identities exercise the strict outbox path; no Gherkin or requirement-status changes were needed. This does not resolve D-008: the audit frame parser/encoder remains manual and its entry points are marked for future replacement as required by repository policy.

## RED/GREEN and verification evidence

- **RED architecture:** The new `key_audit_serializer_uses_strict_utf8_encoder` rule failed because `KeyAuditRecordSerializer.utf8` called `String.getBytes(Charset)`. Log: `/tmp/pki-key-audit-serializer-strict-utf8-architecture-red.log`, SHA-256 `c8f93c7f0f9d6fbc8dbb6cc44c6afe82b72f4cd0f096acae3321e857d7673f80`.
- **GREEN architecture:** `ArchitectureRulesTest` passed 35/35. Log: `/tmp/pki-key-audit-serializer-strict-utf8-architecture-green.log`, SHA-256 `aca57e3dfc6cf677bebfe2635341709ab9a9685617a12ac69743a99c596f9ebd`.
- **Focused Gherkin:** `KmsKeyAuditCucumberTest` passed 33 scenarios / 559 steps, including malformed destruction caller and operation-identity rejection before append. Log: `/tmp/pki-key-audit-serializer-strict-utf8-cucumber-green.log`, SHA-256 `837e17c0a15b1a9af7734fd299d254524723a2603fc0a7cad05091cfaae5d4b1`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects; `ArchitectureRulesTest` passed 35/35. Log: `/tmp/pki-full-maven-20261021-kms-key-audit-serializer-strict-utf8.log`, SHA-256 `f1ec0fd3f9e059fea7500e937e1b9c2a481fd81700713842683566f6ae6d9eca`.
- **Partial profile:** 122 passed, 395 undefined, 16 errors, no failed examples, and 544 filtered. It remains observational, not a green gate. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-key-audit-serializer-strict-utf8.log`, SHA-256 `980d50c36a95365ea9b1066a4c62e2be0e3005fcf6e86f64c6d6b3aa60f081e7`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-key-audit-serializer-strict-utf8.log`, SHA-256 `8ead1a62c3079e30794e00f700e1749e54d95af4888bf9c38cf73f4ce40dc217`.
- **Requirements/runner inventory:** 20 feature files, 194 unique requirement IDs, 214 scenario definitions, 473 expanded cases; six implemented declarations still lack executed evidence. ADR 0022 verification found 22 current partial runners with none stale or missing. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-key-audit-serializer-strict-utf8.txt`, SHA-256 `1d37238f210d19313ba77d09c8cfd99be4168c2f656cd65277fc7e97cf710315`; runner verification: `/tmp/pki-partial-runner-verify-20261021-kms-key-audit-serializer-strict-utf8.log`, SHA-256 `9500e84c436697a9f7f4d49619db4654c13fea8e99eee1365f6f2773a2c4aa44`.

No requirement status changed and no endpoint was exposed. `git diff --check` and relevant artifact whitespace checks passed.
