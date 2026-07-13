# Resume capsule — 0029 complete terminal destruction

- Current commit/tree: `14ba5bed50e4e0a1ccdbaeeba7b92aca8baf08a8` / `2d77f6564695bafb65dde74818ca9ceefcf2e930`.
- Requirements: `ADR-0010`, `REQ-KMS-KEY-LIFECYCLE-007`.
- Owner: `spec-driven`.
- Behavior: only `DESTROYING` completes as `DESTROYED`; all other current states reject with the existing typed error.
- File hashes: `e3f61251f74e4943398cac2b179aac5fd4bbb980f682bd2ae31f1b28b0c8de36`, `9b5745e284e136af86c0c97d339f91d8f3334ff2654560ba5b6f9ed2921d7f43`.
- Last verified: selected 1/1, subject 9/9, domain/module 16/16, zero pending; clean-archive replay passed after Maven support generation.
- Last failure: compile RED could not resolve `completeTerminalDestruction()`; no RED report was emitted.
- JavaSpec: `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Unresolved: curator review; pre-existing contract warning; metadata/tombstones, identity, orchestration, persistence, audit, retries/reconciliation, sanitization, and full requirement completion.
- Next action: parent requests read-only curator review of episode 0029.
