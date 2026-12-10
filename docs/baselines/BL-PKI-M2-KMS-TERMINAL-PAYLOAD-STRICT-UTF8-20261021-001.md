# KMS Terminal-Payload Strict UTF-8 Decoding — 2026-10-21

## Scope and requirement trace

`REQ-KMS-ENCRYPTION-001` remains `@partial`. The new scenario in `features/kms/key-handle-admission.feature` verifies that a persisted signing-terminal payload with malformed UTF-8 in its KeyHandle field is rejected rather than silently decoded with U+FFFD replacement.

`WireHelper.readBoundedUtf8` now uses the JDK UTF-8 decoder with malformed and unmappable input set to `REPORT`, returning an `IOException` on invalid wire bytes. `TerminalPayloadDecoder` uses that helper for the KeyHandle field and rejects an empty KeyHandle locally. Caller-identity decoding is outside this slice. This is one parser-path refinement only; `KeyHandle` still performs its own UTF-8 byte check, and other serializers/parsers must be audited before that domain check can be removed.

## RED/GREEN evidence

- **RED:** Added the Cucumber scenario and a valid legacy terminal-payload fixture containing the invalid byte sequence `C3 28` in the KeyHandle field. Before production changes the decoder returned a binding containing a replacement character, so the expected typed parse failure was absent. Five existing admission scenarios passed; the new scenario failed. Log: `/tmp/pki-terminal-keyhandle-utf8-red.log`, SHA-256 `bacd69966006f78c88b04bc9bc42a4e4646aeaa9445f8bdaf1a7193a2d394e98`.
- **GREEN:** `KmsKeyHandleAdmissionCucumberTest` passed 6 scenarios / 28 steps, including exact 255-byte admission, rejection of over-limit/malformed raw tokens, and malformed persisted-field rejection. Log: `/tmp/pki-terminal-keyhandle-utf8-green-final.log`, SHA-256 `3101a2add1179b672ec2b722ebe9ca88e748ce5997f1907ac37e4cd78f5c49d6`.
- **Full root:** `mvn -B test -DskipITs=false` passed all 23 reactor projects; `ArchitectureRulesTest` passed 32/32. Log: `/tmp/pki-full-maven-20261021-kms-keyhandle-terminal-payload-strict-utf8-final.log`, SHA-256 `037f3ee3919d2d6346631701f2875bae1233d4705e59017e1b154dca3a7b939b`.
- **Partial profile:** 120 passed, 389 undefined, 16 errors, no failed examples, and 536 filtered. This remains an observational, non-green acceptance gate and promotes no status. Maven log: `/tmp/pki-partial-acceptance-20261021-kms-keyhandle-terminal-payload-strict-utf8-final.log`, SHA-256 `32c925bd8dcaca08eeb783865ad3cb29cab6e423caa116bcee41598f516152df`; report: `/tmp/pki-partial-acceptance-report-20261021-kms-keyhandle-terminal-payload-strict-utf8-final.log`, SHA-256 `d60bf824212a0e881268237daa73834d9fc9f209716a4979ad8ce7d3036290dc`.
- **Inventory:** 20 feature files, 194 unique requirement IDs, 210 scenario definitions, and 469 expanded cases. All 22 partial runners verify current. Matrix: `/tmp/pki-requirement-matrix-20261021-kms-keyhandle-terminal-payload-strict-utf8-final.txt`, SHA-256 `0a69292d4ce3ca832ecff1e79d04a2f858eac95c8cf48bb91caae3f172b37894`; runner verification: `/tmp/pki-partial-runner-verify-20261021-kms-keyhandle-terminal-payload-strict-utf8-final.log`, SHA-256 `28669ab4d29bedcb52e4dbfc90d47c55eb24dad6de795677b647e5713170a565`. `git diff --check` and artifact whitespace checks passed.

No runtime API was wired or exposed. The broader KeyHandle parser/serializer audit and `SigningRequestBinding` domain UTF-8 check remain open.
