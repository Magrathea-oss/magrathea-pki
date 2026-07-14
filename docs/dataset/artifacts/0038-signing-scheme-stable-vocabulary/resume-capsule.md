# Resume capsule — 0038 stable signing scheme vocabulary

- Current implementation commit/tree: `2828df8a5ce1a62d1f860fae36466b4b796f42b0` / `f3bbfdefb9e959ce36ce2e8a267b9dffd0b42421`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `REQ-KMS-KEY-AUDIT-007`, `REQ-KMS-KEY-AUDIT-008`, `REQ-KMS-KEY-AUDIT-009`
- Behavior: `SigningScheme` contains only `SHA_256_WITH_ECDSA`, exposes exact stable token `SHA_256_WITH_ECDSA`, and provides exact case/whitespace-sensitive null-safe `Optional` lookup
- Owner: `spec-driven`
- Source hashes: enum `8e53674d5a991eac7f2810fd11ac6209fbe19d6f5db930e4526b697549e7e5fb`; specification `4fbf3f5dd535986b6825cf1ad55415aff836ceab878bb40d4c6f8124f0f4a4b5`
- Last verified: sealed selected 1/1, full subject 1/1, full KMS JavaSpec 25/25, installed Maven module 25/25, zero pending; independent static commit/patch/hash validation passed
- Last failure: JavaSpec-generated empty enum compilation RED with nine missing-constant or missing-finder diagnostics. Earlier wrong-directory and no-profile setup failures and absent RED reports are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_3GSvQTmsilVCOa6Rs4ZuoydO|fc_0b9eacd596f93983016a5659ce88188195a9c2d84da59d9109`, exact output `Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningScheme.java`
- Replay prerequisite: from a pristine archive first run `mvn -pl trust-engine-kms-domain verify` to generate ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningSchemeSpecSupport.java`, then run direct selected, subject, and domain JavaSpec replay; dataset-writer replay is not claimed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Partition: `kms-signing-operation-identity`; co-partition with episodes 0035, 0036, and 0037
- Allowed files: the SigningScheme enum, its JavaSpec, ignored validation output, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay not performed under workflow ownership; four pre-existing installed agent-contract policy-text failures; no RL/preference/evaluation artifact; no application mapping, additional algorithm, request binding, HMAC, signing execution, state machine, journal, event, application, or infrastructure behavior
- Next: parent delegates read-only review of episode 0038 to `dataset-curator`; broader request binding or algorithm support requires a separate authorized pure-domain slice.
