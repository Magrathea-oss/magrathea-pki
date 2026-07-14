# Resume capsule — 0042 signing failure result code-only

- Current implementation commit/tree: `d3ed8ccf9ce393a5ba3cd2f12f43bb3d600f1aec` / `f18bc02edb8e46647536def26396cda0c989f655`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-006`, `007`, `008`, `010`
- Behavior: immutable one-component definite-provider-failure result; only `SIGNING_PROVIDER_FAILURE`; exact stable wire token/lookup; null-safe unknown lookup; fixed non-echoing null-construction failure; `FAILURE`; exact record value semantics; no signature or arbitrary details by shape
- Owner: `spec-driven`
- Source hashes: code `a4d3122c3f156394a28fe002de46fa4e361bef6160bee7351e621cbd01617c58`; result `f252c43b2f54e45fc29806de16e571b013d300bcfea2493b47a28230c41d12bf`; specification `726fc3f2bc07bc7ebbf7e09bdb1090c80ba9e1e50713f022cef27277b8510138`
- Last verified: sealed selected 1/1, full KMS 29/29, Maven module verify 29 tests plus JavaSpec 29/29, zero pending; independent static commit/patch/hash/semantics validation passed
- Last failure: JavaSpec-generated record compilation RED because `SigningFailureCode` was absent with one outcome stub. Before structural RED, an inline enum argument caused `AMBIGUOUS_RECORD_COMPONENT_NAME`; binding the same value to local variable `code` preserved behavior and enabled generation.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_3ABS0ctfxsevUYonVo8Tq7aR|fc_00d601ef8bc02faa016a56978f3a088191a334381b2ff315bd`, exact output `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningFailureResult.java`
- Replay prerequisite: from a pristine archive first run `mvn -pl trust-engine-kms-domain verify` to generate ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningFailureResultSpecSupport.java`, then run direct selected/full JavaSpec replay; dataset-writer replay is not claimed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Partition: `kms-signing-operation-identity`; co-partition with episodes 0035 through 0041
- Allowed files: `SigningFailureCode.java`, `SigningFailureResult.java`, its JavaSpec, ignored validation output, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay not performed under workflow ownership; four pre-existing installed agent-contract policy-text failures; no RL/preference/evaluation artifact; no signature payload, provider detail, free-form parameters, uncertain result, transition, event, journal, replay, application, or infrastructure behavior
- Next: parent delegates read-only review of episode 0042 to `dataset-curator`; any further terminal-result or coordination behavior requires a separate authorized slice.
