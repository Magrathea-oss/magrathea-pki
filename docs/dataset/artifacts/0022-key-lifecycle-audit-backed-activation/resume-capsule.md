# Resume capsule — 0022 key-lifecycle audit-backed activation

- Current implementation commit/tree: `a1583791fbb9410d02ea285b946f9c6a328ce6e6` / `06f6a94bdd1edbd6ec8c50477d811729964d60cc`
- Requirements: `REQ-KMS-PLAINTEXT-CUSTODY-010`, `REQ-KMS-PLAINTEXT-CUSTODY-011`, `REQ-KMS-PLAINTEXT-CUSTODY-012`; ADR 0008/0009
- Behavior: `PENDING_AUDIT.completeAuditBackedActivation()` returns `ENABLED`; `ENABLED` throws `KeyLifecycleTransitionRejectedException`
- Owner: `spec-driven`
- Source hashes: state `ab25d844…951b`; typed error `d2957101…71b`; spec `ce72a979…1013`
- Last verified: selected 1/1, subject 4/4, domain 9/9, Maven module 9 tests, zero pending; exact final-commit replay passed
- Last failure: meaningful compile RED lacked the transition and typed error; command/transport incidents are disclosed and non-behavioral
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: the state enum, behavior-local typed error, state specification, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator failures in unchanged `AGENTS.md`; no RL/preference/evaluation artifact; durable three-phase orchestration remains outside this domain slice
- Next: parent delegates read-only review of episode 0022 to `dataset-curator`; any broader behavior requires a separate slice.
