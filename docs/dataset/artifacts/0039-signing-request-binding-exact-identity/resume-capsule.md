# Resume capsule — 0039 exact signing request binding identity

- Current implementation commit/tree: `859287d3d8e45c37f7bc111780b56ad97e7f31b1` / `875c0ec9d544d6b2fcfbd35f0aecaa5cba4b47bd`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `REQ-KMS-KEY-AUDIT-007`, `REQ-KMS-KEY-AUDIT-008`, `REQ-KMS-KEY-AUDIT-009`
- Behavior: immutable exact six-component audited `signContent` identity; exact record equality/hash; no normalization or derived data; stable non-echoing typed invalid-construction rejection for null components and blank or >512-byte UTF-8 caller identity
- Owner: `spec-driven`
- Source hashes: exception `3ca369c4dd9cdf14d72572f8d3aab37fcc0db832766063525d7645656dcf8d32`; record `9dfc394c16ed3bd1bfa844116b97cb2ca4f7d70eb431bad5f1076933c4cb8b85`; specification `b5e8c4d45642d04b15eca246284ad735976a722bf80cf5e3e594d14655c7f5c0`
- Last verified: sealed selected 1/1, full KMS 26/26, installed Maven module 26 tests plus JavaSpec 26/26, zero pending; independent static commit/patch/hash validation passed
- Last failure: JavaSpec-generated record assertion RED because invalid construction was accepted. Earlier no-profile Java 8 baseline failure and absent structural dry-run report are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_L9gMVUeFsxrb7lXdx0s5mgw6|fc_0c2e4e4e7e98fe9d016a5661dc363081919812566bb72231a2`, exact output `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningRequestBinding.java`
- Replay prerequisite: from a pristine archive first run `mvn -pl trust-engine-kms-domain verify` to generate ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningRequestBindingSpecSupport.java`, then run direct selected, subject, and domain JavaSpec replay; dataset-writer replay is not claimed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Partition: `kms-signing-operation-identity`; co-partition with episodes 0035, 0036, 0037, and 0038
- Allowed files: the SigningRequestBinding record, its behavior-coupled typed exception, its JavaSpec, ignored validation output, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay not performed under workflow ownership; four pre-existing installed agent-contract policy-text failures; no RL/preference/evaluation artifact; no HMAC, content handling, conflict classification, state, event, journal, application, or infrastructure behavior
- Next: parent delegates read-only review of episode 0039 to `dataset-curator`; HMAC computation, conflict handling, and durable coordination require separate authorized slices.
