# Episode 0040 evidence summary

## Behavior

`SigningTerminalOutcome` defines the complete initial pure-domain terminal-result vocabulary: `SUCCESS`, `FAILURE`, and `OUTCOME_UNCERTAIN`. Each value exposes an explicit same-spelling stable wire token. Lookup is null-safe and exact: case and whitespace variants remain unknown. `SUCCESS` means the exact signature result is durably known; `FAILURE` means a definite provider failure produced no signature; `OUTCOME_UNCERTAIN` means provider effect and result cannot be established and does not imply retry safety.

This is one atomic vocabulary behavior. It does not add result payloads, failure codes, state transitions, release eligibility, retry behavior, events, journals, application, or infrastructure logic.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 305 events
- Events SHA-256: `8b48ce1485b59e94fe678e2ecb68ac3b484698d72339f3ff46d529ea254341f8`
- Metadata SHA-256: `471ed522e6887f27fbeb396c9f1897ff06f5694b9332fe013034fb3b67161eca`
- Seal SHA-256: `f953e441fbd9dede38617696af7459e5e69d289e6346e72488e4b82dad136aa5`
- Hash chain: valid through `82c8ab6e7e4c0f63178f574c13385a7391352733a915adbe25cf72703108f4ca`
- Tool execution pairs: 49 calls / 49 starts / 49 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from the base tree.
- A wrong-directory baseline exited 127; the corrected no-profile command selected Java 8 and exited 64; the authoritative Java 21 baseline passed 26/26 with zero pending before authoring.
- A describe invocation with the run-only profile option exited 64 without authoring. Correct `javaspec describe` then generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit.
- Selected run and generation dry-run reported the missing enum and exact target path, exited 1, and wrote no production.
- `javaspec run --generate` first created `SigningTerminalOutcome.java`, emitted the exact `Generated enum skeleton:` path, and remained compilation RED with 20 missing vocabulary/token diagnostics. No RED JSON report was emitted.
- The bounded vocabulary/lookup edit initially omitted the `Optional` import; an immediate source read found the omission and a second bounded edit corrected it before any GREEN execution.
- Final sealed verification: selected 1/1, full KMS JavaSpec 27/27, installed Maven domain test exit 0, zero pending. Exact-worktree ignored Surefire XML sums to 27/27.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningTerminalOutcomeSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain test` before direct selected or full JavaSpec replay.
- Independent dataset-writer validation passed seal, chain, exact tool pairing, ancestry, scope, source hashes, patch, and generated reports. Runtime replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and is co-partitioned with episodes 0035–0039 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
