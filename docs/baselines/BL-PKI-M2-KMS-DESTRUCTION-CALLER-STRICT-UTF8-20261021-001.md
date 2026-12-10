# KMS Destruction-Audit Caller Identity Strict UTF-8 — 2026-10-21

## Scope and requirement trace

`KeyAuditRecordSerializer.encodeFrame` now strict-encodes the destruction-event caller identity with the existing 1–512 UTF-8-byte bound instead of replacement-encoding malformed UTF-16. `RestrictedLocalKeyAuditOutboxAdapter` invokes the serializer before append selection, so malformed caller input fails before the durable outbox changes. Valid UTF-8 bytes and the v1–v3 audit framing remain unchanged. The serializer's manual format implementation remains a separate D-008 issue; the relevant encode/decode entry points are explicitly marked for future format-parser/encoder replacement as required by repository policy.

The slice traces to `REQ-KMS-KEY-AUDIT-003` and ADR 0014 / D-M2-01. Its scenario uses the same `@implemented-and-validated` status already declared for this requirement; no existing requirement status was changed or promoted.

## RED/GREEN and verification evidence

- **RED Gherkin:** Before the production change, an unpaired high surrogate was replacement-encoded and the audit event was accepted. `KmsKeyAuditCucumberTest`: 33 scenarios (32 passed, 1 failed), 559 steps (556 passed, 2 skipped, 1 failed). Log: `/tmp/pki-destruction-caller-utf8-red.log`, SHA-256 `4391a53a7e3db0071c0985982d768e92fd9f22993c6d637ab804843597d45553`.
- **GREEN focused Gherkin:** `KmsKeyAuditCucumberTest` passed 33 scenarios / 559 steps. Log: `/tmp/pki-destruction-caller-utf8-green.log`, SHA-256 `e007054243aef16fff4c92e879d1099dbb9dcde0d4a733cd7b75fb2cd5346ae3`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects; `ArchitectureRulesTest` passed 34/34. Log: `/tmp/pki-full-maven-20261021-kms-destruction-caller-utf8.log`, SHA-256 `07df61e567bd6392a4749e9e64f0a6bd1b3feb2962e1df679c4b0291e9eca3b0`.
- **Partial profile:** 122 passed, 395 undefined, 16 errors, no failed examples, and 544 filtered. The profile remains observational and is not a green gate. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-destruction-caller-utf8.log`, SHA-256 `8d7ce908b19cdae4b42d80dbb2d25564cb33f292aba9e3d5c97870a9d7e1a79f`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-destruction-caller-utf8.log`, SHA-256 `8ead1a62c3079e30794e00f700e1749e54d95af4888bf9c38cf73f4ce40dc217`.
- **Requirements/runner inventory:** 20 feature files, 194 unique requirement IDs, 214 scenario definitions, 473 expanded cases; six `@implemented-and-validated` declarations still lack executed evidence. ADR 0022 verification found 22 current partial runners with none stale or missing. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-destruction-caller-utf8.txt`, SHA-256 `1d37238f210d19313ba77d09c8cfd99be4168c2f656cd65277fc7e97cf710315`; runner verification: `/tmp/pki-partial-runner-verify-20261021-kms-destruction-caller-utf8.log`, SHA-256 `9500e84c436697a9f7f4d49619db4654c13fea8e99eee1365f6f2773a2c4aa44`.

No endpoint was exposed. `git diff --check` and relevant artifact whitespace checks passed.
