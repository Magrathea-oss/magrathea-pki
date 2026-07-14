# Resume capsule — 0037 opaque signing request fingerprint

- Current implementation commit/tree: `8f6705375f3bf3a9b5132c3f96ddc97ed4307097` / `245f247774e4cb8382a41462512f86762f0027d2`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-009`, `REQ-KMS-KEY-AUDIT-010`
- Behavior: `SigningRequestFingerprint` accepts exactly 32 opaque bytes, defensively copies input/output, uses content equality/hash semantics, and rejects invalid input with stable typed non-echoing `INVALID_SIGNING_REQUEST_FINGERPRINT`
- Owner: `spec-driven`
- Source hashes: record `7baa69e1abafa00d42f89756a7e5b7ef6fd1e8eaab97c98b5028ea56c0053639`; typed failure `3cdabb9fccdbd6d4d9cf8e4119f933611493e66df084ce24b1c9197cfc9bb341`; specification `e80f720dc889b5b73b478d3649616005a3576d20161de54ad9748aa71ec71c32`
- Last verified: sealed selected 1/1, full KMS JavaSpec 24/24, installed Maven module 24/24, zero pending; independent static commit/patch/hash validation passed
- Last failure: JavaSpec-generated record compilation RED because `InvalidSigningRequestFingerprintException` and the approved `bytes()` accessor were absent. Earlier wrong-directory and no-profile setup failures, absent RED reports, and the missing Maven wrapper are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_hWodCSJGrVorme2z27dx25pS|fc_0d1d62f0caa604be016a564fdc45788193b93a12c01d6c0a1f`, exact output `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningRequestFingerprint.java`
- Reconstruction disclosure: the post-commit generated-spec hash action is explicitly reconstructed, excluded from the causal candidate, and not used as contemporaneous pre-edit hash evidence
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- Partition: `kms-signing-operation-identity`; co-partition with `0035-signing-operation-id-canonical-base64url` and `0036-signing-operation-kind-sign-content`
- Allowed files: the fingerprint record, typed failure, its JavaSpec, and `docs/dataset/**`
- Unresolved: independent curator review; dataset-writer runtime replay not performed under workflow ownership; four pre-existing installed agent-contract policy-text failures; no RL/preference/evaluation artifact; no HMAC computation, content acceptance, digest/correlation identifier, request binding, coordinator, journal, application, or infrastructure behavior
- Next: parent delegates read-only review of episode 0037 to `dataset-curator`; request binding or HMAC computation requires a separate authorized pure-domain slice.
