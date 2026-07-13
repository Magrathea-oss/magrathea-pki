# Resume capsule — 0031 KeyMetadata complete terminal destruction

- Current implementation commit/tree: `b79fbe958af97b3efd7db9f832cd790aa81462fc` / `8989c91945ff9e4e00bd7716c98dcb7b6e5cfcb4`
- Requirement/decision: `REQ-KMS-KEY-LIFECYCLE-007`, ADR 0010
- Behavior: `KeyMetadata.completeTerminalDestruction()` returns a distinct `DESTROYED` snapshot only from `DESTROYING`, preserving algorithm, usages, label, origin, and createdAt; legality delegates to `KeyLifecycleState`, retaining typed rejection for `ENABLED`, `PENDING_AUDIT`, `DISABLED`, and `DESTROYED`
- Owner: `spec-driven`
- Source hashes: metadata `c96cb781…a16`; specification `15908377…bac`
- Last verified: selected 1/1, KeyMetadata 5/5, domain 18/18, Maven module verify, zero pending; independent exact-commit replay passed
- Last failure: meaningful compile RED could not resolve `KeyMetadata.completeTerminalDestruction()` at either invocation site; wrong-directory/default-profile baselines and absent compile-RED report are disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Tool registry: direct runtime `67d57e9b…d755`; delegation metadata/handoff `58f9fb4f…776b`; mismatch disclosed
- Allowed files: `KeyMetadata.java`, `KeyMetadataSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; sealed tool-registry metadata mismatch; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; operation identity, orchestration, provider destruction, tombstones, persistence, audit, retries/reconciliation, sanitization, and full requirement completion remain outside this slice
- Next: parent delegates read-only review of episode 0031 to `dataset-curator`; any broader behavior requires a separate authorized slice.
