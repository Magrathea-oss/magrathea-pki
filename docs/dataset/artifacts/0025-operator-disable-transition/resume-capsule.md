# Resume capsule — 0025 operator disable transition

- Current implementation commit/tree: `a20aa0fb99155c0c363a880e52ae4e5cb6794838` / `c48d4439afd770885ca331e867dc5a3e91a0f60c`
- Requirement: `REQ-KMS-KEY-LIFECYCLE-006`; decisions: ADR 0006/0007
- Behavior: `completeOperatorDisable()` maps `ENABLED` to `DISABLED`; `PENDING_AUDIT` and `DISABLED` reject with the existing typed transition exception
- Owner: `spec-driven`
- Source hashes: enum `a741d44f…35361`; specification `520d2667…002bc`
- Last verified: selected 1/1, subject 6/6, domain 12/12, Maven module exit 0, zero pending; exact-final-commit replay passed
- Last failure: meaningful compile RED could not resolve `completeOperatorDisable()`; absent compile-RED report, earlier wrong-directory fingerprint, and missing Maven wrapper are disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: `KeyLifecycleState.java`, `KeyLifecycleStateSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; metadata copying, orchestration, persistence, audit, sign denial, re-enable, and destroy remain outside this slice
- Next: parent delegates read-only review of episode 0025 to `dataset-curator`; any metadata or adapter behavior requires a separate authorized slice.
