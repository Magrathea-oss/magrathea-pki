# Episode 0021 evidence summary

## Behavior

`KeyLifecycleState.permitsCryptographicUse()` is true only for `ENABLED` and false for `PENDING_AUDIT`. This is one closed provider-neutral usability rule. Transitions, authorization, visibility, recovery, reconciliation, audit, persistence, and adapters are excluded.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 209 events
- Events SHA-256: `1ca2bcc57685a83b86ae52dce7dcec174b6bc800c4fcd924b5bef6cdc8bf3f7c`
- Hash chain: valid through `5aca882dbabb2c4d6217170dc33ce389164e4b0ae68d0392867649d1f85e60af`
- Tool pairs: 35 / 35 / 35, exact IDs, names, arguments, and order
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline 2/2; compile RED on missing `permitsCryptographicUse()`
- GREEN: one predicate returning `this == ENABLED`
- Final: selected 1/1, subject 3/3, domain 8/8, Maven module exit 0, zero pending
- Independent replay passed

## Incidents and disposition

Wrong-directory help exit 127, default-Java8 exit 64, and missing compile-RED report hash exit 1 are retained and correctly resolved/classified. Raw status is `BEHAVIOR_VERIFIED`; the structured SFT candidate is quarantined for curator review. No RL, preference, or evaluation artifact exists.
