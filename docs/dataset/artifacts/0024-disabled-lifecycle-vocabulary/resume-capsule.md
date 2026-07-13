# Resume capsule — 0024 DISABLED lifecycle vocabulary

- Current implementation commit/tree: `4a64bd1f6ff2e7cf761041f54570b6a5ae071cbb` / `1a955f09afd0e89b1237cdcd5cece25baa63c083`
- Requirement: `REQ-KMS-KEY-LIFECYCLE-006`; decisions: ADR 0003/0006/0007/0009
- Behavior: `KeyLifecycleState.DISABLED` has exact token `DISABLED` and participates in the existing exact case/whitespace-sensitive lookup
- Owner: `spec-driven`
- Source hashes: enum `9e46a4ad…14f6f`; specification `1c03c73b…f4ff`
- Last verified: selected 1/1, subject 5/5, domain 11/11, Maven 11/11, zero pending; exact-final-commit replay passed
- Last failure: meaningful compile RED could not resolve `KeyLifecycleState.DISABLED`; the absent compile-RED report and earlier wrong-directory fingerprint are disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: `KeyLifecycleState.java`, `KeyLifecycleStateSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; disable transition, metadata, orchestration, persistence, audit, and sign-denial behavior remain outside this slice
- Next: parent delegates read-only review of episode 0024 to `dataset-curator`; any transition or denial behavior requires a separate authorized slice.
