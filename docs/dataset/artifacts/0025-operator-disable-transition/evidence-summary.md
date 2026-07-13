# Episode 0025 evidence summary

## Behavior

`KeyLifecycleState.completeOperatorDisable()` completes one pure-domain operator-disable transition. `ENABLED` returns `DISABLED`; `PENDING_AUDIT` and `DISABLED` reject with the existing `KeyLifecycleTransitionRejectedException` and source-to-target message.

This is one atomic transition behavior. The success and both typed rejections form the complete transition table over the current source-state vocabulary. The production patch adds one guarded method. It does not add metadata copying, application orchestration, persistence, audit recording, sign-denial adapters, re-enable, destroy, or broader scenario completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 299 events
- Events SHA-256: `f778483a35fe99bb9b45fd66b949a0589d0d97ae8d3b6007945c0a7d555f737d`
- Metadata SHA-256: `a427ceecba8a16d7ded3022fdd4002096a1f9f127ec143183b12ae11b7505f74`
- Seal SHA-256: `b9ab49a52dae63e3b9a469d6054e298e55182396b1a7d65d838ab71f59be9fde`
- Hash chain: valid through `f2749c8cd6ea80e4de5943df315759a614c07110b52459b534b3ed11ddec89d6`
- Tool execution pairs: 48 calls / 48 starts / 48 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: KeyLifecycleState 5/5, zero pending
- Compile RED: `completeOperatorDisable()` was absent for all three referenced states
- Minimal GREEN: one ENABLED guard, return DISABLED, and existing typed rejection
- Final sealed verification: selected 1/1, subject 6/6, domain 12/12, Maven module exit 0, and zero production stubs
- Independent exact-final-commit replay: selected 1/1, subject 6/6, domain 12/12, Maven module exit 0

The initial wrong-directory fingerprint and absent Maven wrapper commands are retained and corrected. The compile RED emitted no report because compilation aborted; its complete compiler output is sealed, and the later combined hash command's exit 1 is disclosed. The installed agent-contract validator reports four pre-existing repository-policy text failures, so the structured SFT derivation remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
