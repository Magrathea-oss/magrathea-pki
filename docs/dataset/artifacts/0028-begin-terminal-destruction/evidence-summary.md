# Episode 0028 evidence summary

## Behavior

`KeyLifecycleState.beginTerminalDestruction()` advances `ENABLED` and `DISABLED` to `DESTROYING`. `PENDING_AUDIT`, `DESTROYING`, and `DESTROYED` reject through the existing `KeyLifecycleTransitionRejectedException`. This is one closed source-state transition table for ADR-0010 and REQ-KMS-KEY-LIFECYCLE-007.

## Trace and chronology

- Trace: `eeebc272-3a95-45b1-bed7-ff745f5e6408` (`RAW_EVENT_STREAM`, `spec-driven`, prompt `bdd-java-spec-driven-v9`).
- Seal: complete, exit 0, 262 events, canonical hash chain ending `fa4b0ce3…40e48`.
- Structured tools: 41 assistant calls, 41 starts, and 41 ends with identical IDs.
- Pre-baseline launcher: JavaSpec `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b…84ba6`.
- Existing subject continuation: no repeated `describe` or `run --generate` required.
- Baseline: 7/7, zero pending.
- RED: compile failure because `beginTerminalDestruction()` was absent; no JSON report was emitted.
- GREEN: selected 1/1, subject 8/8, domain 15/15, module 15 tests and JavaSpec 15/15, zero pending.

## Scope and replay

The implementation commit `b9cbc035d3089865090cfe433652686c6212ce7d` changes exactly the authorized production enum and its JavaSpec. Independent exact-final replay passed launcher, selected, subject, domain, ancestry, hashes, patch, and scope checks. The pre-existing untracked `.ide/` tree is excluded.

## Incident resolution and curation

The slice resolves the prompt conflict captured by `incident-0005-terminal-destruction-source-state-conflict`: ADR-0010 permits both `ENABLED` and `DISABLED` as normal destruction sources. The historical incident is preserved and an append-only resolution overlay records the corrected behavior.

Behavior is verified. The structured SFT view remains quarantined pending independent `dataset-curator` review. No RL, preference, or evaluation artifact was emitted. Four pre-existing installed agent-contract policy-text failures remain a non-blocking external governance warning.
