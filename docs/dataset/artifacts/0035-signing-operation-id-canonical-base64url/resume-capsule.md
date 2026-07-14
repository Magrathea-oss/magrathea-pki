# Resume capsule — 0035 canonical signing operation identity

- Current implementation commit/tree: `2c634fe5c4f6d3f1076dc79e47e3acb78ad0bbee` / `94cb8937458f076d1c880a3a3c5b4c191e7acb50`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `REQ-KMS-KEY-AUDIT-007`, `REQ-KMS-KEY-AUDIT-008`, `REQ-KMS-KEY-AUDIT-009`
- Behavior: `SigningOperationId` accepts only exact canonical unpadded 22-character ASCII base64url encodings of 16 bytes, preserves exact token/value semantics, and raises a non-echoing typed `INVALID_SIGNING_OPERATION_ID` failure for invalid input
- Owner: `spec-driven`
- Source hashes: exception `be668234b2b99835ff2ad1a369c47b873d714b8b7c6965df4090fd57e42e0ffb`; identity `2f761754c3e74e5a9f04dfbc0d4bbca24b8dd91fd37e685ac6b87760e252060b`; specification `db8ae19077587fb85f93e8f229785984972a9896b4376c2a1f6ae89d904811eb`
- Last verified: sealed selected 1/1, full KMS JavaSpec 22/22, installed Maven success before and after commit, zero pending; independent static commit/patch/hash validation passed
- Last failure: generated-skeleton compilation RED because `InvalidSigningOperationIdException` was absent. Earlier wrong-path/profile setup failures, missing RED report, and missing Maven wrapper are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_cGPLH7TiPCJFufzaWp33fTIF|fc_0ab579188459cd82016a563b396d608191be289568693b6965`, exact output `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningOperationId.java`
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Allowed files: the two signing production files, the one JavaSpec, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay blocked by workflow ownership enforcement; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; no request binding, HMAC, coordinator, journal, persistence, use case, replay, adapter, or provider behavior
- Next: parent delegates read-only review of episode 0035 to `dataset-curator`; any coordinator or request-binding behavior is a separate authorized slice.
