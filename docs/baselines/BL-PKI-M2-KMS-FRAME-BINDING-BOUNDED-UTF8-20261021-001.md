# KMS Frame-Binding Bounded UTF-8 Encoding — 2026-10-21

## Scope and requirement trace

The event-sourcing infrastructure `FrameBinding` now obtains `SigningRequestBinding` caller identity and KeyHandle bytes through `WireHelper.boundedUtf8`, with the approved 512-byte and 255-byte field limits, before building the request-binding HMAC input. For valid inputs, the canonical UTF-8 bytes are unchanged. Invalid, empty, or over-limit text now fails at this infrastructure boundary; the existing `SigningRequestBinding` domain check remains in place.

This slice traces to `REQ-KMS-KEY-AUDIT-002` and ADR 0014. It adds no Gherkin scenario or requirement-status change; existing audited-signing Gherkin continues to exercise valid canonical HMAC/retry behavior. Other production paths—including the application binding factory and restricted-local journal—remain under audit.

## RED/GREEN and verification evidence

- **RED architecture guard:** Added `kms_frame_binding_uses_bounded_utf8_encoding`, requiring `FrameBinding` to call the strict infrastructure helper. Before the production change, `ArchitectureRulesTest` failed 1/33 because the class did not use `WireHelper.boundedUtf8`. Log: `/tmp/pki-frame-binding-utf8-architecture-red-final.log`, SHA-256 `8ee0c54f07edfbd3cd9216acd6905e9817d13c7221d10b8f2692df57f7154172`.
- **GREEN architecture:** `ArchitectureRulesTest` passed 33/33. Log: `/tmp/pki-frame-binding-utf8-architecture-green.log`, SHA-256 `3df93c4a9f0eb2152e264a217537d8dfec13a66e32f74cbc6201c74a3201b802`.
- **Focused Gherkin:** `KmsKeyAuditCucumberTest` passed 31 scenarios / 534 steps; `KmsKeyHandleAdmissionCucumberTest` passed 6 scenarios / 28 steps. Log: `/tmp/pki-frame-binding-utf8-cucumber-green.log`, SHA-256 `8beddc634f047674155a95b149a95eb035550ef8eefa1ac9b26008cd0bf64162`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects with `ArchitectureRulesTest` 33/33. Log: `/tmp/pki-full-maven-20261021-kms-frame-binding-bounded-utf8.log`, SHA-256 `64d37ad690622e0a7604a2ce847c0aee8e07dfed30e97d19fa848185f1553400`.
- **Partial profile:** 122 passed, 395 undefined, 16 errors, no failed examples, and 536 filtered. The profile remains observational and is not a green gate. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-frame-binding-bounded-utf8.log`, SHA-256 `1478b12ce8c4df2de96e78f29baf835bc90894d7f6b355e4b500f8e8b8e821a6`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-frame-binding-bounded-utf8.log`, SHA-256 `0f5a4806cb333c6f944efe29d8784a1a88eba0ef13b1ce7c488dcdb6c61fbfe6`.

No endpoint was wired or exposed; no requirement was promoted. `git diff --check` and relevant artifact whitespace checks passed.
