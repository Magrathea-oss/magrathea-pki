# Episode 0020 evidence summary

## Behavior

`KeyLifecycleState.PENDING_AUDIT` has stable enum identity, exact wire token `PENDING_AUDIT`, and participates in the existing exact lookup semantics. Transitions, usability, recovery, reconciliation, audit, application, persistence, and adapters are excluded.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 263 events
- Events SHA-256: `ef7547009897ade9819348b62476385d26eb890fda9c800e3273343c4702e28d`
- Hash chain: valid through `b00b815c3d57d5454bdab902d1ae92ed85d1a9d2964974640f3a16bbccdfabd8`
- Tool pairs: 42 assistant calls / 42 starts / 42 ends, exact IDs, names, arguments, and order
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: existing subject 1/1
- RED: selected example failed compilation because `PENDING_AUDIT` was absent
- GREEN change: one enum constant with exact token
- Final: selected 1/1, subject 2/2, KMS domain 7/7, Maven module exit 0, zero pending
- Detached replay: same final results

## Incidents and semantic preservation

The trace discloses a wrong-directory exit 127 and an unfiltered Java 8 profile exit 64. Corrected module-directory and explicit Java 21 commands passed before final claims.

The prior exact set assertion was necessarily closed-world (`Set.of("ENABLED")`). It was replaced with an ENABLED-membership assertion only because the approved behavior expands the vocabulary. Every substantive ENABLED and lookup contract assertion remains, including exact case/whitespace rejection. The final rename only clarifies that preserved contract. This is not a weakened existing semantic or an independent batched behavior.

## Disposition

Raw episode is `BEHAVIOR_VERIFIED`. The structured SFT-derived candidate remains quarantined for independent dataset-curator review. No RL, preference, or evaluation artifact exists.
