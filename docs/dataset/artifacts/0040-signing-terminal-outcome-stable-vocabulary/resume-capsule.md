# Resume capsule — 0040 signing terminal outcome vocabulary

- Current implementation commit/tree: `83f7bf61f259ecb71c5e70b1f7a0bc87b7db344d` / `ffaf1439abb39af131d692ad389c427628d14d91`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `006`, `007`, `008`
- Behavior: exact closed `SUCCESS` / `FAILURE` / `OUTCOME_UNCERTAIN` terminal vocabulary, same-spelling wire tokens, and null-safe case/whitespace-sensitive lookup; uncertain outcome does not imply retry safety
- Owner: `spec-driven`
- Source hashes: enum `7a5e47577a707d19220ada72d8476188bd666c005a644549ea21237f1c4e7f06`; specification `766be0d0ef1c5df54bd1be72828818156d9b020d43733576989097d54a2e0d6f`
- Last verified: sealed selected 1/1, full KMS 27/27, installed Maven domain test exit 0, zero pending; exact-worktree Surefire XML 27/27; independent static commit/patch/hash validation passed
- Last failure: JavaSpec-generated empty enum compilation RED with 20 diagnostics. Earlier wrong-directory baseline exit 127, wrong-profile baseline exit 64, wrong describe option exit 64, and absent RED reports are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_6EoHsAvgti8xRcsc6qnZ8k9l|fc_06bb6887ba0c55fa016a5669d056108197bb2ff119bcad7efd`, exact output `Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningTerminalOutcome.java`
- Replay prerequisite: from a pristine archive first run `mvn -pl trust-engine-kms-domain test` to generate ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningTerminalOutcomeSpecSupport.java`, then run direct selected and full JavaSpec replay; dataset-writer replay is not claimed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Partition: `kms-signing-operation-identity`; co-partition with episodes 0035 through 0039
- Allowed files: `SigningTerminalOutcome.java`, its JavaSpec, ignored validation output, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay not performed under workflow ownership; four pre-existing installed agent-contract policy-text failures; no RL/preference/evaluation artifact; no result payload, failure code, state transition, release eligibility, retry behavior, event, journal, application, or infrastructure behavior
- Next: parent delegates read-only review of episode 0040 to `dataset-curator`; any further terminal-result or coordination behavior requires a separate authorized slice.
