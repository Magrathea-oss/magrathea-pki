# Resume capsule — 0027 destruction lifecycle vocabulary

- Current implementation commit/tree: `73762df0d12da2ecb435a7d247623dc029d6af28` / `5f887685432f3269c35aca4b97d792dcf208c087`
- Requirement: `REQ-KMS-KEY-LIFECYCLE-007`; decision: ADR 0010
- Behavior: `KeyLifecycleState` exposes `DESTROYING` and `DESTROYED` as one terminal destruction protocol vocabulary with matching exact wire tokens and existing case/whitespace-sensitive lookup
- Owner: `spec-driven`
- Source hashes: enum `7e9a547c…46e4`; specification `75d8e5eb…03c80`
- Last verified: selected 1/1, KeyLifecycleState 7/7, domain 14/14, sealed Maven module 14/14, zero pending; independent selected/subject/domain replay passed
- Last failure: meaningful compile RED could not resolve `DESTROYING` or `DESTROYED`; no RED JSON report was emitted because compilation aborted
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: `KeyLifecycleState.java`, `KeyLifecycleStateSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; transitions, metadata/tombstones, operation identity, use cases, persistence, audit, adapters, physical sanitization, and full scenario completion remain outside this slice
- Next: parent delegates read-only review of episode 0027 to `dataset-curator`; any destruction transition or orchestration behavior requires a separate authorized slice.
