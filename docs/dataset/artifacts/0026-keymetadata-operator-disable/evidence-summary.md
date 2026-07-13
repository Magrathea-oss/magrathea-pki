# Episode 0026 evidence summary

## Behavior

`KeyMetadata.completeOperatorDisable()` returns a distinct immutable metadata snapshot. For an `ENABLED` source, algorithm, usage snapshot, label, origin, and creation timestamp are preserved while the state becomes `DISABLED`. Source legality and target-state selection delegate to `KeyLifecycleState.completeOperatorDisable()`, so `PENDING_AUDIT` and `DISABLED` retain the existing typed transition rejection.

This is one atomic metadata-transition behavior. Immutability, preservation, delegation, and invalid-source rejection are mechanically coupled outcomes of one operation. The production patch adds one record reconstruction method. It does not add use-case orchestration, persistence, audit recording, signing adapters, re-enable, destroy, or broader scenario completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 317 events
- Events SHA-256: `0c0ac366d41b260290770d67077fe114c6e962f72e5335aafe27c34fd7268684`
- Metadata SHA-256: `b2b83d916c4f653aafecf48327999e4c2359089367a160a35187983e14ca8eb2`
- Seal SHA-256: `da4a5d651a91b049cc55bbaee4ab674c788850acbb12b6bb079900fffaff5017`
- Hash chain: valid through `f06b15c06edccd90fd7ca5a1156e4f7893730e5df9d5535007a91bd70fab7137`
- Tool execution pairs: 51 calls / 51 starts / 51 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Corrected baseline: KMS domain 12/12, zero pending
- Compile RED: `KeyMetadata.completeOperatorDisable()` was absent
- Minimal GREEN: one method reconstructing the record and delegating to `state.completeOperatorDisable()`
- Final sealed verification: selected 1/1, KeyMetadata 3/3, domain 13/13, Maven module BUILD SUCCESS with 13 tests and JavaSpec 13/13
- Independent clean replay: Maven generated required support, then module 13/13, selected 1/1, subject 3/3, and domain 13/13 passed at exact commit `94be9f0`

The first baseline command used the wrong working directory and exited 127; the second omitted the Java 21 profile and exited 64. Both preceded the valid 12/12 baseline and are retained. The compile RED emitted no report because compilation aborted; complete compiler output is sealed and the final report inventory records `ABSENT`. A direct JavaSpec attempt in a fresh worktree initially lacked ignored generated support; the normal Maven generation prerequisite resolved it before the successful independent replay. The installed agent-contract validator reports four pre-existing repository-policy text failures, so the structured SFT derivation remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
