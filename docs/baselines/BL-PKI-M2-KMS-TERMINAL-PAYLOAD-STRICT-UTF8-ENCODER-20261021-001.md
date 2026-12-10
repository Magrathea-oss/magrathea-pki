# KMS Terminal-Payload Strict UTF-8 Encoding — 2026-10-21

## Scope and requirement trace

`REQ-KMS-KEY-AUDIT-002` remains `@partial`. `WireHelper.boundedUtf8` now encodes with the JDK UTF-8 encoder configured to report malformed/unmappable input instead of silently substituting replacement bytes. `TerminalPayloadEncoder` uses this bounded helper for persisted caller-identity and KeyHandle fields before writing their length-prefixed values. Valid UTF-8 values retain their exact bytes; empty and over-limit fields remain rejected.

This is a strict field-admission refinement, not resolution of the signing-journal serialization-delegation violation. `FrameBinding`, the application binding factory, and the restricted-local journal codec still contain separate string-to-byte paths. `SigningRequestBinding` keeps its domain-level check; no requirement was promoted.

## RED/GREEN and verification evidence

- **RED:** Added a Cucumber scenario providing an unpaired high surrogate. Before the change, `String.getBytes(UTF_8)` silently produced replacement bytes and the expected `IOException` was absent. The audit runner had 30 passing scenarios and this one failing. Log: `/tmp/pki-terminal-caller-encoder-utf8-red.log`, SHA-256 `96049e231c6671cb586e8e298a98accc006cfcfcaae5d264f1c49dc422cf52e8`.
- **GREEN:** `KmsKeyAuditCucumberTest` passed 31 scenarios / 534 steps; `KmsKeyHandleAdmissionCucumberTest` passed 6 scenarios / 28 steps. Log: `/tmp/pki-terminal-caller-encoder-utf8-green.log`, SHA-256 `d0b24ed112e08f32d5a38c80d478808e037e233b6c327c82bbe37dc882c39fd0`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects; `ArchitectureRulesTest` passed 32/32. Log: `/tmp/pki-full-maven-20261021-kms-terminal-caller-utf8-encoder-strict.log`, SHA-256 `6dc621c985e8f697cdb727218e2ec078890d792ec183e598599aee8c32fc9f6f`.
- **Partial profile:** 122 passed, 395 undefined, 16 errors, no failed examples, and 536 filtered. The broad key-audit partial runner passes this scenario; narrower glue roots also select it and add undefined steps. This remains an observational, non-green gate (D-019), with no requirement promotion. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-terminal-caller-utf8-encoder-strict.log`, SHA-256 `6b91566c9b3d0ba981bb775552499a65d03d96d4e1c68ee4a14035cfb8778261`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-terminal-caller-utf8-encoder-strict.log`, SHA-256 `0f5a4806cb333c6f944efe29d8784a1a88eba0ef13b1ce7c488dcdb6c61fbfe6`.
- **Inventory:** 20 feature files, 194 unique requirement IDs, 212 scenario definitions, 471 expanded cases; 22 partial runners verify current. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-terminal-caller-utf8-encoder-strict.txt`, SHA-256 `6b06d01d09477d4f6e349b5d0562f4a26c3ccd1d3c36252c1f2601338519c11d`; runner verification: `/tmp/pki-partial-runner-verify-20261021-kms-terminal-caller-utf8-encoder-strict.log`, SHA-256 `9500e84c436697a9f7f4d49619db4654c13fea8e99eee1365f6f2773a2c4aa44`.

`git diff --check` and whitespace checks passed.
