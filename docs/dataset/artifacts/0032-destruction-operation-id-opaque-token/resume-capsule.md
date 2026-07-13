# Resume capsule — 0032 DestructionOperationId opaque token

- Current implementation commit/tree: `d24d660ffe46c7695a0caca388d971d40877527e` / `c2bea629f0c69d7bc1714830754546d31b9462c9`
- Requirement/decision: `REQ-KMS-KEY-LIFECYCLE-007`, ADR 0010
- Behavior: `DestructionOperationId` is an immutable Java record preserving the exact supplied opaque token and rejecting null
- Owner: `spec-driven`
- Source hashes: production `c0bdb542da31bdfe16193150fd51f4f61386abe22de791b28c18bda1ca1ba69b`; specification `b837a6cd3e6d802445bafb40f203b2a028c65a3c08b614a4ab40f61eef58fdf6`
- Last verified: selected 1/1, subject 1/1, domain 19/19, Maven module verify, zero pending; independent exact-commit replay passed
- Last failure: generated record accepted null instead of throwing `NullPointerException`; wrong-path/default-profile incidents and absent structural-RED report are disclosed
- Production creation: `JAVASPEC_RUN_GENERATE`, tool call `call_7DnpFGZabMaWBbsa7TTHP2RZ|fc_008d167a85dacd8b016a5531f7fc0881918f034ab7907e9e34`, exact generated path `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/DestructionOperationId.java`
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: direct runtime `e18c268c…63d5`; delegation metadata/handoff `58f9fb4f…776b`; mismatch disclosed
- Allowed files: `DestructionOperationId.java`, `DestructionOperationIdSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; sealed tool-registry metadata mismatch; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; allocation, uniqueness, idempotency/retry association, use cases, persistence, audit, tombstones, providers, and full destruction completion remain outside this slice
- Next: parent delegates read-only review of episode 0032 to `dataset-curator`; any broader behavior requires a separate authorized slice.
