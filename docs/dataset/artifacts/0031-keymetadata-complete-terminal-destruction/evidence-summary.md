# Episode 0031 evidence summary

## Behavior

`KeyMetadata.completeTerminalDestruction()` returns a distinct immutable `DESTROYED` snapshot only from `DESTROYING`. Algorithm, defensive usage snapshot, label, origin, and exact creation timestamp are preserved, and the source snapshot remains unchanged. Source legality and target-state selection delegate to `KeyLifecycleState.completeTerminalDestruction()`, so `ENABLED`, `PENDING_AUDIT`, `DISABLED`, and `DESTROYED` retain the existing typed transition rejection.

This is one atomic metadata-transition behavior. Immutability, preservation, delegation, the sole permitted source state, and invalid-source rejection are mechanically coupled outcomes of one operation. The production patch adds one record reconstruction method. It does not add operation identity, application orchestration, provider destruction, tombstones, persistence, audit, retries/reconciliation, sanitization, or broader scenario completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 335 events
- Events SHA-256: `92ed9c4d90f1cc54190ce4c693f3a8d53d96d67faf3e720d33c8289d87434400`
- Metadata SHA-256: `520c23eda5c886cb66de2c22cc4cd9afe6355d774d9f1078411eddeab833ec8a`
- Seal SHA-256: `bc38e734ec788e9c5c67cd79a2a57cb8a9320bdec11e0e0d828d43258b1ccd81`
- Hash chain: valid through `c25bb5f3fb0e607fe95cb9e2ff2d4bd987fa78d6bae989cdb54b6f278964c631`
- Tool execution pairs: 54 calls / 54 starts / 54 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

The directly captured runtime event records tool-registry fingerprint `67d57e9b…d755`, while delegation metadata and the implementation handoff record `58f9fb4f…776b`. Both sealed values are retained; the raw record uses the direct runtime value, and SFT promotion remains blocked pending independent review.

## RED/GREEN

- Baseline: domain 17/17, zero pending under Java 21
- Compile RED: `KeyMetadata.completeTerminalDestruction()` was absent at both successful and rejected invocation sites
- Minimal GREEN: one method reconstructing the record and delegating to `state.completeTerminalDestruction()`
- Final sealed verification: selected 1/1, KeyMetadata 5/5, domain 18/18, Maven module exit 0
- Independent exact-commit replay: selected 1/1, KeyMetadata 5/5, domain 18/18, Maven module verify, zero pending

The first baseline command used the wrong directory and exited 127; the next omitted the Java 21 profile and exited 64. The corrected baseline preceded all edits. The compile RED emitted no report because compilation aborted; complete compiler output is sealed and the subsequent read confirms the report is absent. The installed agent-contract validator reports four pre-existing repository-policy text failures. The structured SFT derivation is quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
