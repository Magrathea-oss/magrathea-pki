# Episode 0023 evidence summary

## Behavior

`KeyMetadata.completeAuditBackedActivation()` returns a distinct immutable metadata snapshot in `ENABLED` from a `PENDING_AUDIT` source. It preserves algorithm, usages, label, origin, and the exact original nanosecond-precision `createdAt`, and leaves the source snapshot unchanged. Transition legality and typed invalid-source rejection delegate to `KeyLifecycleState.completeAuditBackedActivation()`.

These assertions are one atomic metadata activation behavior, not a batch: copied fields, new snapshot identity, changed lifecycle state, source immutability, and delegated rejection are mechanically coupled consequences of that operation. No audit persistence, durable phase ordering, application orchestration, key visibility, recovery, reconciliation, list/read behavior, adapters, or full requirement completion is claimed.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 251 events
- Events SHA-256: `f0713563900bdb989549bbc7375987545416a20c75aabba0b12e2fda785b418b`
- Metadata SHA-256: `a2afccf1a13ededfe62ce0d8bec00155b78aaadf58375da4931ca235161a325a`
- Hash chain: valid through `1ab659203d008fd07de98b382f020191ca732a20046929c2fceb67bbad8884b6`
- Tool execution pairs: 40 calls / 40 starts / 40 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Corrected baseline: KeyMetadata 1/1, zero pending
- Compile RED: both metadata activation calls lacked `completeAuditBackedActivation()`
- Minimal GREEN: one method constructs a new metadata record and delegates state transition legality
- Final: selected 1/1, subject 2/2, domain 10/10, Maven module verify, and RefactorKit diagnostics all pass
- Exact-final-commit independent replay passed

Wrong-directory and omitted-Java21-profile baseline attempts are retained before the valid baseline. The compile RED emitted no report because compilation aborted; its full compiler output is sealed. The installed agent-contract validator still reports four pre-existing repository-policy text failures, so SFT remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
