# Episode 0045 evidence summary

## Behavior

`SigningOperationState` preserves exact `SigningRequestBinding` and closed `SigningTerminalResult` identity through `RESERVED → INTENT_COMMITTED → TERMINAL_RESULT_COMMITTED → TERMINAL_AUDIT_COMMITTED`. Release remains ineligible until terminal audit. Every skip, repeat, replacement, backward transition, null result, or structurally inconsistent state fails closed with fixed non-echoing `INVALID_SIGNING_OPERATION_TRANSITION`.

No persistence, recovery crash classification, replay decision, audit event, provider, application, or infrastructure behavior is added.

## Trace and RED/GREEN

- RAW_EVENT_STREAM, spec-driven v9; complete exit-0 seal with 407 events.
- Events / metadata / seal SHA-256: `7817d2219779762ac2d06808b161ac11bb52fb47b32d40ced05bf2cbb2dbccee` / `60d7d5688537a41882fdb777cce4112ac905176ac964c4777f00fc3a7bb7bb6a` / `78fc2ffa246eee22579429555815a6edd4a731b1d872ffdd3005e15c6aad879e`.
- Canonical chain valid through `520b4b1749c4ae0127383a31ffbb00ef9f94a3cb1c7d25b1fa4e7c488df1cf0c`; 66 calls/starts/ends pair exactly.
- Derived view: 37 exact pairs / 76 messages; canonical messages SHA-256 `d611c38500607171dd255e75100e12d9ebcc156ed01760fe297ec24c2bd4af6a`.
- Runtime, metadata, and handoff tool-registry fingerprints agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`.
- JavaSpec RC4-dev-4a140c9 JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` was captured before baseline.
- Base subject/spec absent. `describe` created the spec/support only. Two deterministic naming corrections preserved behavior before structural missing-record RED.
- `run --generate` first created the exact record path and emitted `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningOperationState.java`; compilation remained RED.
- Fixture-helper collision correction and exact phase-vocabulary refinement preceded bounded production changes.
- Sealed baseline 31/31, selected 1/1, full 32/32, Maven verify, and zero pending passed. RED report files were absent, but complete sealed RED outputs remain.
- Pristine replay requires `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec commands. Dataset-writer runtime replay is not claimed.

## Recording authorization

The handoff says `datasetRecordingRequested: false`; this remains preserved. Explicit planner delegation and repository policy assigning sealed domain trajectories to dataset-writer authorize recording, so the mismatch is a non-blocking handoff-policy conflict rather than grounds to silently skip evidence.

The privacy-validated view is quarantined for independent curator review and co-partitioned with episodes 0035–0044. No RL, preference, or evaluation artifact exists.
