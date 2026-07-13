# Episode 0022 evidence summary

## Behavior

`KeyLifecycleState.completeAuditBackedActivation()` returns `ENABLED` from `PENDING_AUDIT` and rejects `ENABLED` with `KeyLifecycleTransitionRejectedException`. These are the complete source cases for one transition over the current lifecycle vocabulary.

The typed error is mechanically part of this behavior: it lets callers distinguish a lifecycle-transition rejection from unrelated illegal-state failures. No metadata copying, durable audit ordering, application orchestration, visibility, persistence, recovery, reconciliation, adapter, quarantine, or other transition behavior is included or claimed.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 226 events
- Events SHA-256: `934e2305e5f59ef202f2862d8bbffb974dea3a09971be7a8bc84bc15a06bc241`
- Hash chain: valid through `0b6b8c4004efdfc0fb477f0a76fb238d4eb4f452c46775919998e1573a75cbb7`
- Tool execution pairs: 40 starts / 40 ends; every observation has its exact preceding assistant call
- One post-commit `wiki_observe` call was unstarted after a provider WebSocket failure and is not behavior evidence
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: subject 3/3 and module 8 tests
- Compile RED: missing transition method and typed exception
- GREEN: guarded transition plus behavior-local typed rejection
- Final: selected 1/1, subject 4/4, domain 9/9, Maven module 9 tests, zero pending
- Exact final-commit replay passed

Wrong-directory help and missing compile-RED report incidents are retained and correctly classified. The installed agent-contract validator also reports four pre-existing `AGENTS.md` policy-text failures; that file is unchanged from the implementation base and outside dataset-writer scope. Raw curation remains `BEHAVIOR_VERIFIED`, but SFT promotion stays blocked pending independent review and contract-baseline resolution. No RL, preference, or evaluation artifact exists.
