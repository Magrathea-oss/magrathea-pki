# Episode 0030 evidence summary

## Behavior

`KeyMetadata.beginTerminalDestruction()` returns a distinct immutable `DESTROYING` snapshot from either `ENABLED` or `DISABLED`. Algorithm, defensive usage snapshot, label, origin, and exact creation timestamp are preserved, and each source snapshot remains unchanged. Source legality and target-state selection delegate to `KeyLifecycleState.beginTerminalDestruction()`, so `PENDING_AUDIT`, `DESTROYING`, and `DESTROYED` retain the existing typed transition rejection.

This is one atomic metadata-transition behavior. Immutability, preservation, delegation, the permitted source partition, and invalid-source rejection are mechanically coupled outcomes of one operation. The production patch adds one record reconstruction method. It does not add destruction completion, operation identity, application orchestration, persistence, provider destruction, tombstones, audit, retry/reconciliation, sanitization, or broader scenario completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 239 events
- Events SHA-256: `14a5349a79df17cd2fc4b2ecac2c83444b95ee3d6ed145656c1f033469a1d39b`
- Metadata SHA-256: `3804f822f4701eeed83dddb263507fdeb8dbb4d207c6a99b3a0ddda14dc6f143`
- Seal SHA-256: `cf24c179a94cf0522efa0b5c3afc9ca98812bb37b766c04f8baae6d90ccd42da`
- Hash chain: valid through `1799e6578ad5ff13d465699792624921af009a9d27e79e8e001e150e28802294`
- Tool execution pairs: 38 calls / 38 starts / 38 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: KeyMetadata 3/3, zero pending
- Compile RED: `KeyMetadata.beginTerminalDestruction()` was absent at both permitted and rejected invocation sites
- Minimal GREEN: one method reconstructing the record and delegating to `state.beginTerminalDestruction()`
- Final sealed verification: selected 1/1, KeyMetadata 4/4, domain 17/17, Maven module exit 0
- Independent exact-commit replay: selected 1/1, KeyMetadata 4/4, domain 17/17, Maven module 17/17, zero pending

The initial module-relative launcher command ran from the wrong directory and exited 127. The corrected exact launcher fingerprint preceded baseline and all edits. The compile RED emitted no report because compilation aborted; complete compiler output is sealed and the requested report remains absent. The installed agent-contract validator reports four pre-existing repository-policy text failures, so the structured SFT derivation remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
