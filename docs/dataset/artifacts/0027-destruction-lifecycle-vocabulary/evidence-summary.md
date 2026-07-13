# Episode 0027 evidence summary

## Behavior

`KeyLifecycleState` exposes `DESTROYING` and `DESTROYED` as the two stable identities of one terminal destruction protocol. Each has a matching wire token and participates in the existing exact case- and whitespace-sensitive lookup contract.

This is one atomic protocol-vocabulary behavior. Both identities are mechanically necessary to represent the ADR-approved in-progress and terminal phases. The production patch only extends the enum constant list. It does not add transitions, metadata/tombstones, operation identity, use cases, persistence, audit, adapters, physical sanitization, or broader scenario completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 236 events
- Events SHA-256: `bb3d4fb72dddd0ffeca653b8c5e110ef1b4fc707c5d608234a23bd0d3952e8b4`
- Metadata SHA-256: `a2f850df722b5a375979af6d678c3a2c6df36a1e831688462d4a5a844faff04a`
- Seal SHA-256: `80370ebff1d71315d002764bc4f46c565532ba6b38269ede9a1596419e21b814`
- Hash chain: valid through `1345a742c7da70c358a238690996254ff95e1f3998c3154afcaf655cc90f34a6`
- Tool execution pairs: 53 calls / 53 starts / 53 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: KeyLifecycleState 6/6, zero pending
- Compile RED: `DESTROYING` and `DESTROYED` were absent
- Minimal GREEN: two enum constants with matching tokens; lookup logic unchanged
- Sealed verification: selected 1/1, KeyLifecycleState 7/7, domain 14/14, Maven BUILD SUCCESS with 14 tests and JavaSpec 14/14
- Independent replay: selected 1/1, subject 7/7, and domain 14/14 passed at exact commit `73762df`

The compile RED emitted no report because compilation aborted; complete compiler output is sealed. Runtime ownership enforcement blocked dataset-writer from repeating the Maven domain command, so the sealed complete module gate is retained while independent JavaSpec replay corroborates selected, subject, and domain behavior. The installed agent-contract validator reports four pre-existing repository-policy text failures. The structured SFT derivation remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
