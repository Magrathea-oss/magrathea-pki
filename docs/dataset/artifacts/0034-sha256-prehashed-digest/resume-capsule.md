# Resume capsule — 0034 SHA-256 prehashed digest

- Current implementation commit/tree: `5b4f2ff0ac2513733e99b03dc30b7b88001522ba` / `8215f779dcb107304c3526ae0189496cb2183ab8`
- Requirement: `REQ-KMS-SIGNING-007`
- Behavior: `Sha256PrehashedDigest` accepts exactly 32 bytes, rejects other lengths with `InvalidDigestLengthException`, defensively copies arrays, and has content-based equality/hash semantics
- Owner: `spec-driven`
- Source hashes: exception `a81bb0f09056eaa2fd726632ddb1b6b9b3a7c958b89d63893f0062ac9a4ace94`; digest `ed5b18c3e5c60cf066a643197dfd438fec73481b22197e7a6e820c4fc137cfd3`; specification `df3a2ab6d9cfce862fff87ffaaa37b3f0329c4eb18ea7bfc3d4cbb77ce61d393`
- Last verified: selected 1/1, full KMS JavaSpec 21/21, Maven module 21 tests, zero pending; independent exact-commit replay passed
- Last failure: first candidate GREEN failed because generic JavaSpec array matching used reference equality; specification-only `Arrays.equals` correction passed. Earlier wrong-path/profile/report-directory setup failures and absent RED reports are disclosed.
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_M1cbSfmGTMpV3tiygdlIL8d0|fc_053846a198065784016a55dde319d88191b103498641cc2991`, exact output `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/Sha256PrehashedDigest.java`
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c…63d5`
- Allowed files: the two signing production files, the one JavaSpec, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; no signPrehashed, use case, adapter, provider, or additional digest algorithm
- Next: parent delegates read-only review of episode 0034 to `dataset-curator`; any signing operation is a separate authorized slice.
