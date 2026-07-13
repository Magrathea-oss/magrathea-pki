# Resume capsule — 0030 KeyMetadata begin terminal destruction

- Current implementation commit/tree: `cbfceb232b76181e1401197aff261e11c0c0246a` / `0ae97d548883e3d2ea72a309fc374488d8f2a64b`
- Requirement/decision: `REQ-KMS-KEY-LIFECYCLE-007`, ADR 0010
- Behavior: `KeyMetadata.beginTerminalDestruction()` returns a distinct `DESTROYING` snapshot from `ENABLED` or `DISABLED`, preserving algorithm, usages, label, origin, and createdAt; legality delegates to `KeyLifecycleState`, retaining typed rejection for `PENDING_AUDIT`, `DESTROYING`, and `DESTROYED`
- Owner: `spec-driven`
- Source hashes: metadata `24f1e0ad…20ca`; specification `b7c44225…d3`
- Last verified: selected 1/1, KeyMetadata 4/4, domain 17/17, Maven module 17/17, zero pending; independent exact-commit replay passed
- Last failure: meaningful compile RED could not resolve `KeyMetadata.beginTerminalDestruction()` at either invocation site; wrong-directory launcher fingerprint and absent compile-RED report are disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: `KeyMetadata.java`, `KeyMetadataSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; destruction completion, operation identity, orchestration, persistence, provider destruction, tombstones, audit, retries/reconciliation, sanitization, and full requirement completion remain outside this slice
- Next: parent delegates read-only review of episode 0030 to `dataset-curator`; any broader behavior requires a separate authorized slice.
