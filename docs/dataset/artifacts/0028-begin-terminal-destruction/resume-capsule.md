# Resume capsule — 0028 begin terminal destruction

- Current commit: `b9cbc035d3089865090cfe433652686c6212ce7d`
- Current tree: `561d6c4b9900552ee306e56a14f476e7dab54c5e`
- Requirements: `ADR-0010`, `REQ-KMS-KEY-LIFECYCLE-007`
- Owning implementation agent: `spec-driven`
- Behavior: `ENABLED` and `DISABLED` begin terminal destruction as `DESTROYING`; all other current lifecycle states reject with the existing typed transition error.
- Resolved incident: `incident-0005-terminal-destruction-source-state-conflict`
- Production hash: `0289494bf0d0ee166cacffd766f3fb34b796922efd0e7be4764bd84ff00c132f`
- Specification hash: `94157f3dd8d77ef0ef66b1862f427b577ced93e9d42416dd20923348c64fbdce`
- Last verified: selected 1/1, subject 8/8, domain 15/15, sealed module 15/15; independent selected/subject/domain replay passed.
- Last failure: meaningful compile RED could not resolve `beginTerminalDestruction()`; no RED JSON report was emitted.
- JavaSpec: `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Allowed files for this closed slice: the two changed `KeyLifecycleState` files and `docs/dataset/**`.
- Unresolved: independent curator review; four pre-existing contract-policy text warnings; no RL/preference/evaluation output; completion, metadata/tombstones, operation identity, orchestration, persistence, audit, adapters, and sanitization remain outside the slice.
- Next permitted action: parent delegates read-only curator review of episode 0028.
