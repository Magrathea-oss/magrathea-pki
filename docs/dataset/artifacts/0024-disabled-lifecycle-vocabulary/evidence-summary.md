# Episode 0024 evidence summary

## Behavior

`KeyLifecycleState.DISABLED` is a stable pure-domain vocabulary identity with exact wire token `DISABLED`. It participates in the existing exact lookup contract: the exact token resolves, while lowercase and leading/trailing whitespace variants do not.

This is one atomic vocabulary behavior. Identity, token, exact lookup success, and case/whitespace rejection are coupled observations of the same enum member. The production patch adds only `DISABLED("DISABLED")`. It does not add a disable transition, metadata mutation, orchestration, persistence, audit behavior, signing denial adapter, or broader lifecycle completion.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 263 events
- Events SHA-256: `3ed5a1dd355e271f7e92c2fdfd25827b9a94957d4a5ac254fe5229438eaa58ee`
- Metadata SHA-256: `6fae66414d3b842e843fbfc9a9d08cfbfa493de375f42c2c730732733d0164d1`
- Seal SHA-256: `759cf807cc13acaa1d095ff5541c4448769055cf79b539348c31f71757e48f0e`
- Hash chain: valid through `5a868d6f3a76c3ab3bd9020cbc768f5595b70e6620713e11388298b8f2fa7a0f`
- Tool execution pairs: 47 calls / 47 starts / 47 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## RED/GREEN

- Baseline: KeyLifecycleState 4/4, zero pending
- Compile RED: `KeyLifecycleState.DISABLED` was absent
- Minimal GREEN: one enum constant with exact token
- Final sealed verification: selected 1/1, subject 5/5, domain 11/11, Maven 11/11, zero pending and zero changed-file stubs
- Independent exact-final-commit replay: selected 1/1, subject 5/5, domain 11/11, Maven 11/11

The initial wrong-directory fingerprint command is retained and corrected before baseline. The compile RED emitted no report because compilation aborted; its complete compiler output is sealed, and the later combined hash command's exit 1 is disclosed. The installed agent-contract validator reports four pre-existing repository-policy text failures, so SFT remains quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
