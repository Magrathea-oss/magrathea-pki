# Evidence summary — 0029 complete terminal destruction

## Decision

`ACCEPTED_RAW` as a V2 `RAW_EVENT_STREAM` JavaSpec episode. The structured SFT view is quarantined pending independent `dataset-curator` review. No RL, preference, or evaluation output was emitted.

## Behavior

`completeTerminalDestruction()` maps only `DESTROYING` to `DESTROYED`. `ENABLED`, `PENDING_AUDIT`, `DISABLED`, and `DESTROYED` reject through the existing typed transition error.

## Evidence

- Complete exit-0 trace with 227 events and a valid 227-link canonical hash chain.
- Exact 36/36/36 assistant-call/start/end pairing.
- Pre-baseline JavaSpec launcher version, selected JAR, and SHA-256 captured.
- Baseline 8/8; meaningful compile RED; GREEN 1/1, 9/9, 16/16, module 16/16, zero pending.
- Exact two-file commit `14ba5bed50e4e0a1ccdbaeeba7b92aca8baf08a8`, tree `2d77f6564695bafb65dde74818ca9ceefcf2e930`.
- Clean-archive Maven and exact launcher replay passed after normal generation of ignored JavaSpec support.

The installed agent-contract validator retains four pre-existing repository-policy text failures as a non-blocking governance warning.
